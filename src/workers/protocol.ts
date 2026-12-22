import { ARGON2_PROFILES } from '../crypto/kdf/argon2id';
import type { Argon2Profile } from '../crypto/kdf/argon2id';
import { CRYPTO_ERROR_CODES, CryptoError } from '../crypto/errors';
import type { CryptoErrorCode } from '../crypto/errors';
import type { KeyAlgorithm } from '../crypto/providers/types';
import type { FileMetadata, OperationProgress } from '../crypto/formats/common';
import {
  encodeName,
  MAX_CONTAINER_BYTES,
  MAX_FILE_BYTES,
  MAX_OUTPUT_CHUNK,
  MAX_SIGNED_BYTES,
} from '../crypto/formats/common';
import type { SignatureSuite } from '../crypto/formats/signed';

type Credential =
  | { mode: 'password'; password: ArrayBuffer; profile?: Argon2Profile }
  | { mode: 'kem'; key: string };
export type WorkerRequestBody =
  | { id: string; type: 'generate'; algorithm: KeyAlgorithm }
  | {
      id: string;
      type: 'import';
      algorithm: KeyAlgorithm;
      encoding: 'public' | 'seed';
      bytes: ArrayBuffer;
    }
  | { id: string; type: 'destroy'; key: string }
  | { id: string; type: 'export-public'; key: string }
  | { id: string; type: 'clear' }
  | {
      id: string;
      type: 'hash';
      file: Blob;
      algorithm: 'SHA-256' | 'SHA-384' | 'SHA-512';
      expected: string;
    }
  | { id: string; type: 'inspect'; file: Blob }
  | { id: string; type: 'authenticate'; file: Blob; credential: Credential }
  | { id: string; type: 'signature-report'; file: Blob; key: string }
  | { id: string; type: 'import-container'; file: Blob; password?: ArrayBuffer }
  | {
      id: string;
      type: 'export-container';
      key: string;
      credential?: Credential;
    }
  | { id: string; type: 'cancel' }
  | { id: string; type: 'ack'; sequence: number; ok: boolean }
  | {
      id: string;
      type: 'encrypt';
      file: Blob;
      filename: string;
      credential: Credential;
    }
  | { id: string; type: 'decrypt'; file: Blob; credential: Credential }
  | {
      id: string;
      type: 'sign';
      file: Blob;
      filename: string;
      key: string;
      suite: SignatureSuite;
    }
  | { id: string; type: 'verify'; file: Blob; key: string };
export type WorkerRequest = WorkerRequestBody & { version: 1 };

export interface WorkerKey {
  id: string;
  algorithm: KeyAlgorithm;
  kind: 'public' | 'private';
  fingerprint: string;
}

export type WorkerResponseBody =
  | { id: string | null; type: 'error'; code: CryptoErrorCode }
  | { id: string; type: 'progress'; progress: OperationProgress }
  | { id: string; type: 'authenticated'; metadata: FileMetadata }
  | { id: string; type: 'chunk'; sequence: number; bytes: ArrayBuffer }
  | { id: string; type: 'commit'; sequence: number; metadata: FileMetadata }
  | { id: string; type: 'abort' }
  | { id: string; type: 'complete'; metadata?: FileMetadata }
  | { id: string; type: 'keys'; keys: WorkerKey[] }
  | { id: string; type: 'public-key'; bytes: ArrayBuffer }
  | { id: string; type: 'cancel-rejected'; code: 'COMMIT_IN_PROGRESS' };
export type WorkerResponse = WorkerResponseBody & { version: 1 };

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object')
    throw new CryptoError('INVALID_MESSAGE');
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null)
    throw new CryptoError('INVALID_MESSAGE');
  if (Object.keys(value).length > 8) throw new CryptoError('INVALID_MESSAGE');
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (
    Object.values(descriptors).some((entry) => !Object.hasOwn(entry, 'value'))
  )
    throw new CryptoError('INVALID_MESSAGE');
  return value as Record<string, unknown>;
}
function fields(value: Record<string, unknown>, names: string[]): void {
  const actual = Object.keys(value);
  if (
    actual.length !== names.length ||
    actual.some((name) => !names.includes(name))
  )
    throw new CryptoError('INVALID_MESSAGE');
}
function identifier(value: unknown): string {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(value))
    throw new CryptoError('INVALID_MESSAGE');
  return value;
}
function algorithm(value: unknown): KeyAlgorithm {
  if (value !== 'ML-KEM-768' && value !== 'ML-DSA-65')
    throw new CryptoError('INVALID_MESSAGE');
  return value;
}
function buffer(value: unknown, min: number, max: number): ArrayBuffer {
  if (
    !(value instanceof ArrayBuffer) ||
    value.byteLength < min ||
    value.byteLength > max
  )
    throw new CryptoError('INVALID_MESSAGE');
  try {
    new Uint8Array(value, 0, 0);
  } catch {
    throw new CryptoError('INVALID_MESSAGE');
  }
  return value;
}
function file(value: unknown, maximum: number): Blob {
  if (!(value instanceof Blob) || value.size > maximum)
    throw new CryptoError('INVALID_MESSAGE');
  return value;
}
function filename(value: unknown): string {
  if (typeof value !== 'string' || value.length > 255)
    throw new CryptoError('INVALID_MESSAGE');
  return value;
}
function credential(value: unknown, encrypting: boolean): Credential {
  const data = object(value);
  if (data.mode === 'kem') {
    fields(data, ['mode', 'key']);
    return { mode: 'kem', key: identifier(data.key) };
  }
  fields(
    data,
    encrypting ? ['mode', 'password', 'profile'] : ['mode', 'password'],
  );
  if (data.mode !== 'password') throw new CryptoError('INVALID_MESSAGE');
  const password = buffer(data.password, 1, 1024);
  if (!encrypting) return { mode: 'password', password };
  if (
    typeof data.profile !== 'string' ||
    !Object.hasOwn(ARGON2_PROFILES, data.profile)
  )
    throw new CryptoError('INVALID_MESSAGE');
  return { mode: 'password', password, profile: data.profile as Argon2Profile };
}

export function requestId(value: unknown): string | null {
  try {
    return identifier(object(value).id);
  } catch {
    return null;
  }
}

export function clearRequestSecrets(value: unknown): void {
  // Only inspect bounded known input buffers; never walk arbitrary object graphs.
  try {
    const data = object(value);
    if (
      data.type === 'import' &&
      data.encoding === 'seed' &&
      data.bytes instanceof ArrayBuffer &&
      data.bytes.byteLength > 0 &&
      data.bytes.byteLength <= 64
    ) {
      new Uint8Array(data.bytes).fill(0);
    }
    if (
      data.type === 'import-container' &&
      data.password instanceof ArrayBuffer &&
      data.password.byteLength > 0 &&
      data.password.byteLength <= 1024
    )
      new Uint8Array(data.password).fill(0);
    if (
      data.type === 'encrypt' ||
      data.type === 'decrypt' ||
      data.type === 'authenticate' ||
      data.type === 'export-container'
    ) {
      if (!data.credential) return;
      const auth = object(data.credential);
      if (
        auth.password instanceof ArrayBuffer &&
        auth.password.byteLength > 0 &&
        auth.password.byteLength <= 1024
      )
        new Uint8Array(auth.password).fill(0);
    }
  } catch (error) {
    if (!(error instanceof CryptoError)) throw error;
    // Invalid message shapes have no validated secret buffer to own.
  }
}

function parseRequestBody(value: unknown): WorkerRequestBody {
  const data = object(value);
  const id = identifier(data.id);
  switch (data.type) {
    case 'generate':
      fields(data, ['id', 'type', 'algorithm']);
      return { id, type: data.type, algorithm: algorithm(data.algorithm) };
    case 'hash':
      fields(data, ['id', 'type', 'file', 'algorithm', 'expected']);
      if (
        typeof data.expected !== 'string' ||
        data.expected.length > 128 ||
        (data.algorithm !== 'SHA-256' &&
          data.algorithm !== 'SHA-384' &&
          data.algorithm !== 'SHA-512')
      )
        throw new CryptoError('INVALID_MESSAGE');
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_FILE_BYTES),
        algorithm: data.algorithm,
        expected: data.expected,
      };
    case 'inspect':
      fields(data, ['id', 'type', 'file']);
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_CONTAINER_BYTES),
      };
    case 'signature-report':
      fields(data, ['id', 'type', 'file', 'key']);
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_SIGNED_BYTES),
        key: identifier(data.key),
      };
    case 'import-container': {
      const supplied = Object.hasOwn(data, 'password');
      fields(
        data,
        supplied ? ['id', 'type', 'file', 'password'] : ['id', 'type', 'file'],
      );
      const input = file(data.file, 65536);
      return supplied
        ? {
            id,
            type: data.type,
            file: input,
            password: buffer(data.password, 1, 1024),
          }
        : { id, type: data.type, file: input };
    }
    case 'export-container': {
      const supplied = Object.hasOwn(data, 'credential');
      fields(
        data,
        supplied ? ['id', 'type', 'key', 'credential'] : ['id', 'type', 'key'],
      );
      return supplied
        ? {
            id,
            type: data.type,
            key: identifier(data.key),
            credential: credential(data.credential, true),
          }
        : { id, type: data.type, key: identifier(data.key) };
    }
    case 'import': {
      fields(data, ['id', 'type', 'algorithm', 'encoding', 'bytes']);
      const algo = algorithm(data.algorithm);
      if (data.encoding !== 'public' && data.encoding !== 'seed')
        throw new CryptoError('INVALID_MESSAGE');
      const size =
        data.encoding === 'public'
          ? algo === 'ML-KEM-768'
            ? 1184
            : 1952
          : algo === 'ML-KEM-768'
            ? 64
            : 32;
      return {
        id,
        type: data.type,
        algorithm: algo,
        encoding: data.encoding,
        bytes: buffer(data.bytes, size, size),
      };
    }

    case 'destroy':
    case 'export-public':
      fields(data, ['id', 'type', 'key']);
      return { id, type: data.type, key: identifier(data.key) };
    case 'clear':
    case 'cancel':
      fields(data, ['id', 'type']);
      return { id, type: data.type };
    case 'ack':
      fields(data, ['id', 'type', 'sequence', 'ok']);
      if (
        typeof data.sequence !== 'number' ||
        !Number.isSafeInteger(data.sequence) ||
        data.sequence < 0 ||
        data.sequence > 2050 ||
        typeof data.ok !== 'boolean'
      )
        throw new CryptoError('INVALID_MESSAGE');
      return { id, type: data.type, sequence: data.sequence, ok: data.ok };
    case 'encrypt':
      fields(data, ['id', 'type', 'file', 'filename', 'credential']);
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_FILE_BYTES),
        filename: filename(data.filename),
        credential: credential(data.credential, true),
      };
    case 'decrypt':
    case 'authenticate':
      fields(data, ['id', 'type', 'file', 'credential']);
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_CONTAINER_BYTES),
        credential: credential(data.credential, false),
      };
    case 'sign':
      fields(data, ['id', 'type', 'file', 'filename', 'key', 'suite']);
      if (data.suite !== 1 && data.suite !== 2)
        throw new CryptoError('INVALID_MESSAGE');
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_SIGNED_BYTES),
        filename: filename(data.filename),
        key: identifier(data.key),
        suite: data.suite,
      };
    case 'verify':
      fields(data, ['id', 'type', 'file', 'key']);
      return {
        id,
        type: data.type,
        file: file(data.file, MAX_SIGNED_BYTES),
        key: identifier(data.key),
      };
    default:
      throw new CryptoError('INVALID_MESSAGE');
  }
}

export function parseWorkerRequest(value: unknown): WorkerRequest {
  const data = object(value);
  if (data.version !== 1) throw new CryptoError('INVALID_MESSAGE');
  const body = { ...data };
  delete body.version;
  return { version: 1, ...parseRequestBody(body) };
}

function boundedInteger(value: unknown, maximum: number): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > maximum
  )
    throw new CryptoError('INVALID_MESSAGE');
  return value;
}
function metadata(value: unknown): FileMetadata {
  const data = object(value);
  fields(data, ['filename', 'size']);
  const name = filename(data.filename);
  encodeName(name);
  return { filename: name, size: boundedInteger(data.size, MAX_FILE_BYTES) };
}
function workerKey(value: unknown): WorkerKey {
  const data = object(value);
  fields(data, ['id', 'algorithm', 'kind', 'fingerprint']);
  const id = identifier(data.id);
  if (
    !/^[0-9a-f]{32}$/.test(id) ||
    (data.kind !== 'public' && data.kind !== 'private') ||
    typeof data.fingerprint !== 'string' ||
    !/^[0-9a-f]{96}$/.test(data.fingerprint)
  )
    throw new CryptoError('INVALID_MESSAGE');
  return {
    id,
    algorithm: algorithm(data.algorithm),
    kind: data.kind,
    fingerprint: data.fingerprint,
  };
}
function responseBody(value: unknown): WorkerResponseBody {
  const data = object(value);
  if (data.type === 'error') {
    fields(data, ['id', 'type', 'code']);
    const id = data.id === null ? null : identifier(data.id);
    for (const code of CRYPTO_ERROR_CODES)
      if (code === data.code) return { id, type: 'error', code };
    throw new CryptoError('INVALID_MESSAGE');
  }
  const id = identifier(data.id);
  switch (data.type) {
    case 'chunk':
      fields(data, ['id', 'type', 'sequence', 'bytes']);
      return {
        id,
        type: data.type,
        sequence: boundedInteger(data.sequence, 2050),
        bytes: buffer(data.bytes, 0, MAX_OUTPUT_CHUNK),
      };
    case 'commit':
      fields(data, ['id', 'type', 'sequence', 'metadata']);
      return {
        id,
        type: data.type,
        sequence: boundedInteger(data.sequence, 2050),
        metadata: metadata(data.metadata),
      };
    case 'authenticated':
      fields(data, ['id', 'type', 'metadata']);
      return { id, type: data.type, metadata: metadata(data.metadata) };
    case 'complete':
      if (Object.hasOwn(data, 'metadata')) {
        fields(data, ['id', 'type', 'metadata']);
        return { id, type: data.type, metadata: metadata(data.metadata) };
      }
      fields(data, ['id', 'type']);
      return { id, type: data.type };
    case 'abort':
      fields(data, ['id', 'type']);
      return { id, type: data.type };
    case 'cancel-rejected':
      fields(data, ['id', 'type', 'code']);
      if (data.code !== 'COMMIT_IN_PROGRESS')
        throw new CryptoError('INVALID_MESSAGE');
      return { id, type: data.type, code: data.code };
    case 'keys':
      fields(data, ['id', 'type', 'keys']);
      if (
        !Array.isArray(data.keys) ||
        data.keys.length < 1 ||
        data.keys.length > 2
      )
        throw new CryptoError('INVALID_MESSAGE');
      return { id, type: data.type, keys: Array.from(data.keys, workerKey) };
    case 'public-key': {
      fields(data, ['id', 'type', 'bytes']);
      const bytes = buffer(data.bytes, 1184, 1952);
      if (bytes.byteLength !== 1184 && bytes.byteLength !== 1952)
        throw new CryptoError('INVALID_MESSAGE');
      return { id, type: data.type, bytes };
    }
    case 'progress': {
      fields(data, ['id', 'type', 'progress']);
      const item = object(data.progress);
      fields(item, ['phase', 'completed', 'total']);
      const phases = [
        'deriving',
        'encrypting',
        'authenticating',
        'decrypting',
        'signing',
        'verifying',
        'writing',
        'hashing',
      ] as const;
      const total = boundedInteger(item.total, MAX_CONTAINER_BYTES);
      const completed = boundedInteger(item.completed, total);
      for (const phase of phases)
        if (phase === item.phase)
          return { id, type: data.type, progress: { phase, completed, total } };
      throw new CryptoError('INVALID_MESSAGE');
    }
    default:
      throw new CryptoError('INVALID_MESSAGE');
  }
}

export function parseWorkerResponse(value: unknown): WorkerResponse {
  try {
    const data = object(value);
    if (data.version !== 1) throw new CryptoError('INVALID_MESSAGE');
    const body = { ...data };
    delete body.version;
    return { version: 1, ...responseBody(body) };
  } catch (error) {
    if (error instanceof CryptoError) throw new CryptoError('INVALID_MESSAGE');
    throw error;
  }
}
