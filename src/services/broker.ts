import { createCryptoWorker } from '../workers/client';
import { parseWorkerResponse } from '../workers/protocol';
import type { WorkerRequestBody, WorkerKey } from '../workers/protocol';
import type { OperationProgress, FileMetadata } from '../crypto/formats/common';
import { CryptoError } from '../crypto/errors';
import type { CryptoErrorCode } from '../crypto/errors';

type WithoutId<T> = T extends { id: string } ? Omit<T, 'id'> : never;
export type Command = Exclude<
  WithoutId<WorkerRequestBody>,
  { type: 'ack' | 'cancel' }
>;
export interface BrokerResult {
  blob?: Blob;
  keys?: WorkerKey[];
  metadata?: FileMetadata;
}

export class CryptoBroker {
  private worker: Worker | undefined;
  private serial = 0;
  private current:
    | {
        id: string;
        kind: Command['type'];
        blob: Blob | undefined;
        metadata: FileMetadata | undefined;
        sequence: number;
        authenticated: boolean;
        committed: boolean;
        needsAuthentication: boolean;
        chunks: ArrayBuffer[];
        size: number;
        resolve: (result: BrokerResult) => void;
        reject: (error: CryptoError) => void;
        progress: (value: OperationProgress) => void;
        timer: ReturnType<typeof setTimeout>;
      }
    | undefined;
  private fail(code: CryptoErrorCode) {
    const job = this.current;
    this.current = undefined;
    if (job) {
      clearTimeout(job.timer);
      for (const chunk of job.chunks) new Uint8Array(chunk).fill(0);
      job.chunks = [];
      job.reject(new CryptoError(code));
    }
    this.worker?.terminate();
    this.worker = undefined;
  }
  run(
    command: Command,
    onProgress: (progress: OperationProgress) => void = () => undefined,
  ): Promise<BrokerResult> {
    if (this.current) return Promise.reject(new CryptoError('BUSY'));
    if (!this.worker) {
      this.worker = createCryptoWorker();
      this.worker.onerror = () => {
        this.fail('PROVIDER_FAILED');
      };
      this.worker.onmessageerror = () => {
        this.fail('INVALID_MESSAGE');
      };
      this.worker.onmessage = (event: MessageEvent<unknown>) => {
        try {
          const message = parseWorkerResponse(event.data),
            job = this.current;
          if (!job || message.id !== job.id)
            throw new CryptoError('INVALID_MESSAGE');
          switch (message.type) {
            case 'error':
              this.fail(message.code);
              return;
            case 'progress':
              job.progress(message.progress);
              return;
            case 'authenticated':
              if (
                !job.needsAuthentication ||
                job.authenticated ||
                job.committed
              )
                throw new CryptoError('INVALID_MESSAGE');
              job.authenticated = true;
              return;
            case 'abort':
              for (const chunk of job.chunks) new Uint8Array(chunk).fill(0);
              job.chunks = [];
              job.size = 0;
              return;
            case 'chunk':
              if (
                job.committed ||
                message.sequence !== job.sequence++ ||
                (job.needsAuthentication && !job.authenticated)
              )
                throw new CryptoError('INVALID_MESSAGE');
              job.size += message.bytes.byteLength;
              if (job.size > 64 * 1024 * 1024)
                throw new CryptoError('RESOURCE_LIMIT');
              job.chunks.push(message.bytes);
              this.worker?.postMessage({
                version: 1,
                id: job.id,
                type: 'ack',
                sequence: message.sequence,
                ok: true,
              });
              return;
            case 'commit':
              if (
                job.committed ||
                message.sequence !== job.sequence++ ||
                (job.needsAuthentication && !job.authenticated) ||
                message.metadata.size < 0
              )
                throw new CryptoError('INVALID_MESSAGE');
              job.committed = true;
              job.metadata = message.metadata;
              job.blob = new Blob(job.chunks, {
                type: 'application/octet-stream',
              });
              for (const chunk of job.chunks) new Uint8Array(chunk).fill(0);
              job.chunks = [];
              this.worker?.postMessage({
                version: 1,
                id: job.id,
                type: 'ack',
                sequence: message.sequence,
                ok: true,
              });
              return;
            case 'keys':
              if (
                !['generate', 'import', 'import-container'].includes(
                  job.kind,
                ) ||
                job.sequence !== 0
              )
                throw new CryptoError('INVALID_MESSAGE');
              clearTimeout(job.timer);
              this.current = undefined;
              job.resolve({ keys: message.keys });
              return;
            case 'complete': {
              if (
                !job.committed &&
                job.kind !== 'clear' &&
                job.kind !== 'destroy'
              )
                throw new CryptoError('INVALID_MESSAGE');
              const blob = job.blob;
              for (const chunk of job.chunks) new Uint8Array(chunk).fill(0);
              clearTimeout(job.timer);
              this.current = undefined;
              job.resolve(
                blob && job.metadata ? { blob, metadata: job.metadata } : {},
              );
              return;
            }
            default:
              throw new CryptoError('INVALID_MESSAGE');
          }
        } catch (error) {
          this.fail(
            error instanceof CryptoError ? error.code : 'PROVIDER_FAILED',
          );
        }
      };
    }
    const worker = this.worker,
      id = `op_${String(++this.serial)}`;
    return new Promise((resolve, reject) => {
      this.current = {
        id,
        kind: command.type,
        blob: undefined,
        metadata: undefined,
        sequence: 0,
        authenticated: false,
        committed: false,
        needsAuthentication:
          command.type === 'decrypt' ||
          command.type === 'verify' ||
          command.type === 'authenticate' ||
          command.type === 'signature-report',
        chunks: [],
        size: 0,
        resolve,
        reject,
        progress: onProgress,
        timer: setTimeout(() => {
          this.fail('ACK_TIMEOUT');
        }, 300_000),
      };
      const transfer: ArrayBuffer[] = [];
      if ('password' in command) transfer.push(command.password);
      if ('credential' in command && command.credential.mode === 'password')
        transfer.push(command.credential.password);
      if ('bytes' in command) transfer.push(command.bytes);
      try {
        worker.postMessage({ version: 1, id, ...command }, transfer);
      } catch {
        for (const bytes of transfer)
          if (bytes.byteLength) new Uint8Array(bytes).fill(0);
        this.fail('PROVIDER_FAILED');
      }
    });
  }
  clear(): void {
    this.fail('OPERATION_CANCELLED');
  }
}

export function safeDownloadName(name: string): string {
  const clean = Array.from(name, (character) => {
    const point = character.codePointAt(0) ?? 0;
    return point < 32 || point === 127 ? '_' : character;
  })
    .slice(0, 60)
    .join('')
    .replace(/[/\\<>:"|?*]/g, '_')
    .replace(/[. ]+$/g, '');
  return !clean || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(clean)
    ? 'pqvault-output.bin'
    : clean;
}
