import { bytesToHex } from '@noble/hashes/utils.js';
import {
  createExperimentalNobleProvider,
  decryptVault,
  encryptVault,
  signFile,
  verifySignedFile,
  exportKeyContainer,
  importKeyContainer,
  inspectVault,
  hashFile,
} from '../crypto';
import type {
  FileMetadata,
  KeyHandle,
  OperationOptions,
  TransactionalSink,
} from '../crypto';
import { randomBytes } from '../crypto/bytes';
import {
  transaction,
  writeOutput,
  commitOutput,
} from '../crypto/formats/common';
import { CryptoError } from '../crypto/errors';
import { discardOutput } from '../crypto/verification';
import type { VerificationReport } from '../crypto/verification';
import { clearRequestSecrets, parseWorkerRequest, requestId } from './protocol';
import type {
  WorkerKey,
  WorkerRequest,
  WorkerResponse,
  WorkerResponseBody,
} from './protocol';

type Post = (message: WorkerResponse, transfer?: ArrayBuffer[]) => void;
interface Job {
  id: string;
  controller: AbortController;
  sequence: number;
  committing: boolean;
  failure?: CryptoError;
  pending?: { sequence: number; settle: (error?: CryptoError) => void };
}

export function createCryptoWorkerHost(deliver: Post) {
  function post(message: WorkerResponseBody, transfer?: ArrayBuffer[]) {
    deliver({ version: 1, ...message }, transfer);
  }
  const provider = createExperimentalNobleProvider();
  const keys = new Map<string, KeyHandle>();
  const usedIds = new Set<string>();
  let active: Job | undefined;
  let disposed = false;

  function getKey(id: string): KeyHandle {
    const key = keys.get(id);
    if (!key) throw new CryptoError('INVALID_KEY');
    return key;
  }
  function storeKey(key: KeyHandle): WorkerKey {
    const id = bytesToHex(randomBytes(16));
    if (keys.has(id)) throw new CryptoError('PROVIDER_FAILED');
    keys.set(id, key);
    return {
      id,
      algorithm: key.algorithm,
      kind: key.kind,
      fingerprint: bytesToHex(provider.fingerprint(key)),
    };
  }
  function clearKeys() {
    for (const key of keys.values()) provider.destroyKey(key);
    keys.clear();
  }
  function register(material: KeyHandle[], id: string): void {
    try {
      post({ id, type: 'keys', keys: material.map(storeKey) });
    } catch (error) {
      for (const key of material) {
        for (const [storedId, stored] of keys)
          if (stored === key) keys.delete(storedId);
        provider.destroyKey(key);
      }
      throw error;
    }
  }
  function exchange(
    job: Job,
    message:
      | { type: 'chunk'; bytes: ArrayBuffer }
      | { type: 'commit'; metadata: FileMetadata },
  ): Promise<void> {
    return new Promise((resolve, reject) => {
      const sequence = job.sequence++;
      let settled = false;
      function settle(error?: CryptoError) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        job.controller.signal.removeEventListener('abort', abort);
        delete job.pending;
        if (error) reject(error);
        else resolve();
      }
      function abort() {
        settle(new CryptoError('OPERATION_CANCELLED'));
      }
      const timer = setTimeout(() => {
        settle(new CryptoError('ACK_TIMEOUT'));
      }, 30_000);
      job.pending = { sequence, settle };
      if (!job.committing) {
        job.controller.signal.addEventListener('abort', abort, { once: true });
        if (job.controller.signal.aborted) {
          abort();
          return;
        }
      }
      try {
        post(
          { id: job.id, sequence, ...message },
          message.type === 'chunk' ? [message.bytes] : [],
        );
      } catch {
        settle(new CryptoError('OUTPUT_FAILED'));
      }
    });
  }

  function sink(job: Job): TransactionalSink {
    return {
      async write(bytes) {
        await exchange(job, {
          type: 'chunk',
          bytes: new Uint8Array(bytes).buffer,
        });
      },
      async commit(metadata) {
        job.committing = true;
        await exchange(job, { type: 'commit', metadata });
      },
      abort() {
        post({ id: job.id, type: 'abort' });
        return Promise.resolve();
      },
    };
  }

  async function execute(
    request: Exclude<WorkerRequest, { type: 'cancel' | 'ack' }>,
    job: Job,
  ) {
    const options: OperationOptions = {
      signal: job.controller.signal,
      onProgress(progress) {
        post({ id: job.id, type: 'progress', progress });
      },
      onAuthenticated(metadata) {
        post({ id: job.id, type: 'authenticated', metadata });
      },
    };
    async function report(value: VerificationReport) {
      const bytes = new TextEncoder().encode(JSON.stringify(value, null, 2));
      const output = sink(job),
        metadata = {
          filename: 'pqvault-verification.json',
          size: bytes.length,
        };
      await transaction(output, async () => {
        await writeOutput(output, bytes, options);
        await commitOutput(output, metadata, options);
      });
      post({ id: job.id, type: 'complete', metadata });
    }
    switch (request.type) {
      case 'hash':
        await report(
          await hashFile(
            request.file,
            request.algorithm,
            request.expected,
            options,
          ),
        );
        return;
      case 'inspect':
        await report(await inspectVault(request.file, options));
        return;
      case 'signature-report': {
        const metadata = await verifySignedFile(
          request.file,
          provider,
          getKey(request.key),
          discardOutput,
          options,
        );
        await report({
          version: 1,
          kind: 'signature',
          status: 'signature-valid',
          algorithm: 'ML-DSA-65',
          size: metadata.size,
        });
        return;
      }
      case 'import-container': {
        if (keys.size + 2 > 32) throw new CryptoError('RESOURCE_LIMIT');
        const material = await importKeyContainer(
          provider,
          request.file,
          request.password ? new Uint8Array(request.password) : undefined,
          options.signal,
        );
        register(material, job.id);
        return;
      }
      case 'export-container': {
        const key = getKey(request.key);
        const auth = request.credential;
        if (auth && (auth.mode !== 'password' || !auth.profile))
          throw new CryptoError('INVALID_MESSAGE');
        const protection =
          auth?.mode === 'password' && auth.profile
            ? { password: new Uint8Array(auth.password), profile: auth.profile }
            : undefined;
        const blob = await exportKeyContainer(
          provider,
          key,
          protection,
          options.signal,
        );
        const output = sink(job);
        const metadata = {
          filename: `pqvault-${key.algorithm.toLowerCase()}-${key.kind === 'private' ? 'private-protected' : 'public'}.pqvkey`,
          size: blob.size,
        };
        await transaction(output, async () => {
          await writeOutput(
            output,
            new Uint8Array(await blob.arrayBuffer()),
            options,
          );
          await commitOutput(output, metadata, options);
        });
        post({ id: job.id, type: 'complete', metadata });
        return;
      }
      case 'generate':
      case 'import': {
        const count =
          request.type === 'import' && request.encoding === 'public' ? 1 : 2;
        if (keys.size + count > 32) throw new CryptoError('RESOURCE_LIMIT');
        let material: KeyHandle[];
        if (request.type === 'generate') {
          const pair = provider.generateKeyPair(request.algorithm);
          material = [pair.publicKey, pair.privateKey];
        } else if (request.encoding === 'seed') {
          const pair = provider.importPrivateSeed(
            request.algorithm,
            new Uint8Array(request.bytes),
          );
          material = [pair.publicKey, pair.privateKey];
        } else {
          material = [
            provider.importPublicKey(
              request.algorithm,
              new Uint8Array(request.bytes),
            ),
          ];
        }
        register(material, job.id);
        return;
      }
      case 'destroy':
        provider.destroyKey(getKey(request.key));
        keys.delete(request.key);
        break;
      case 'clear':
        clearKeys();
        break;
      case 'export-public': {
        const key = getKey(request.key);
        if (key.kind !== 'public') throw new CryptoError('INVALID_KEY');
        const bytes = provider.exportKey(key).bytes.buffer;
        post({ id: job.id, type: 'public-key', bytes }, [bytes]);
        return;
      }
      case 'encrypt': {
        const auth = request.credential;
        let metadata: FileMetadata;
        if (auth.mode === 'kem') {
          metadata = await encryptVault(
            request.file,
            request.filename,
            { mode: 'kem', provider, key: getKey(auth.key) },
            sink(job),
            options,
          );
        } else {
          if (!auth.profile) throw new CryptoError('INVALID_MESSAGE');
          const operation = encryptVault(
            request.file,
            request.filename,
            {
              mode: 'password',
              password: new Uint8Array(auth.password),
              profile: auth.profile,
            },
            sink(job),
            options,
          );
          new Uint8Array(auth.password).fill(0);
          metadata = await operation;
        }
        post({ id: job.id, type: 'complete', metadata });
        return;
      }
      case 'decrypt':
      case 'authenticate': {
        const auth = request.credential;
        const credential =
          auth.mode === 'kem'
            ? { mode: 'kem' as const, provider, key: getKey(auth.key) }
            : {
                mode: 'password' as const,
                password: new Uint8Array(auth.password),
              };
        const operation = decryptVault(
          request.file,
          credential,
          request.type === 'authenticate' ? discardOutput : sink(job),
          options,
        );
        if (auth.mode === 'password') new Uint8Array(auth.password).fill(0);
        const metadata = await operation;
        if (request.type === 'authenticate') {
          await report({
            version: 1,
            kind: 'authentication',
            status: 'authenticated',
            algorithm: 'AES-256-GCM',
            size: metadata.size,
          });
          return;
        }
        post({ id: job.id, type: 'complete', metadata });
        return;
      }
      case 'sign': {
        const metadata = await signFile(
          request.file,
          request.filename,
          provider,
          getKey(request.key),
          request.suite,
          sink(job),
          options,
        );
        post({ id: job.id, type: 'complete', metadata });
        return;
      }
      case 'verify': {
        const metadata = await verifySignedFile(
          request.file,
          provider,
          getKey(request.key),
          sink(job),
          options,
        );
        post({ id: job.id, type: 'complete', metadata });
        return;
      }
    }
    post({ id: job.id, type: 'complete' });
  }

  return Object.freeze({
    async handle(value: unknown): Promise<void> {
      const id = requestId(value);
      let job: Job | undefined;
      try {
        if (disposed) throw new CryptoError('CAPABILITY_UNAVAILABLE');
        const request = parseWorkerRequest(value);
        if (request.type === 'ack' || request.type === 'cancel') {
          if (!active || active.id !== request.id)
            throw new CryptoError('INVALID_MESSAGE');
          if (request.type === 'cancel') {
            if (active.committing)
              post({
                id: request.id,
                type: 'cancel-rejected',
                code: 'COMMIT_IN_PROGRESS',
              });
            else active.controller.abort();
          } else {
            if (!active.pending || active.pending.sequence !== request.sequence)
              throw new CryptoError('INVALID_MESSAGE');
            active.pending.settle(
              request.ok ? undefined : new CryptoError('OUTPUT_FAILED'),
            );
          }
          return;
        }
        if (usedIds.has(request.id)) throw new CryptoError('INVALID_MESSAGE');
        if (active) throw new CryptoError('BUSY');
        if (usedIds.size >= 4096) throw new CryptoError('RESOURCE_LIMIT');
        usedIds.add(request.id);
        job = {
          id: request.id,
          controller: new AbortController(),
          sequence: 0,
          committing: false,
        };
        active = job;
        await execute(request, job);
      } catch (error) {
        const failure =
          error instanceof CryptoError
            ? error
            : new CryptoError('PROVIDER_FAILED');
        if (!job && active && id === active.id && failure.code !== 'BUSY') {
          active.failure = failure;
          active.pending?.settle(failure);
          active.controller.abort();
        } else {
          post({ id, type: 'error', code: job?.failure?.code ?? failure.code });
        }
      } finally {
        clearRequestSecrets(value);
        if (job && active === job) active = undefined;
      }
    },
    dispose(): void {
      disposed = true;
      active?.pending?.settle(new CryptoError('OPERATION_CANCELLED'));
      active?.controller.abort();
      clearKeys();
    },
  });
}
