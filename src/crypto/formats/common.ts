import { checkBytes, MAX_CHUNK_BYTES, MAX_INPUT_BYTES } from '../bytes';
import type { Bytes } from '../bytes';
import { checkCancelled, CryptoError } from '../errors';

export const MAX_FILE_BYTES = 1024 * 1024 * 1024;
export const MAX_HEADER_BYTES = 65536;
export const MAX_SIGNED_BYTES = MAX_INPUT_BYTES;
export const SIGNATURE_BYTES = 3309;
export const MAX_CONTAINER_BYTES =
  MAX_FILE_BYTES + MAX_HEADER_BYTES + 1025 * 26 + 266;
export const MAX_OUTPUT_CHUNK = MAX_CHUNK_BYTES + 26;
export const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export interface FileMetadata {
  readonly filename: string;
  readonly size: number;
}

export interface OperationProgress {
  readonly phase:
    | 'deriving'
    | 'encrypting'
    | 'authenticating'
    | 'decrypting'
    | 'signing'
    | 'verifying'
    | 'writing'
    | 'hashing';
  readonly completed: number;
  readonly total: number;
}

export interface OperationOptions {
  readonly signal?: AbortSignal;
  readonly onProgress?: (progress: OperationProgress) => void;
  readonly onAuthenticated?: (metadata: FileMetadata) => void;
}

// write borrows its buffer until the promise settles. commit must atomically
// publish staged output; abort must discard it. No output is a completed file
// before commit. Filesystem implementations must disclose disk staging.
export interface TransactionalSink {
  write(bytes: Bytes): Promise<void>;
  commit(metadata: FileMetadata): Promise<void>;
  abort(): Promise<void>;
}

export function wipe(bytes: Uint8Array | undefined): void {
  if (bytes && bytes.byteLength > 0) bytes.fill(0);
}

export class Reader {
  private offset = 0;
  private readonly view: DataView;
  constructor(private readonly bytes: Bytes) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  take(length: number): Bytes {
    if (
      !Number.isSafeInteger(length) ||
      length < 0 ||
      length > this.bytes.length - this.offset
    ) {
      throw new CryptoError('INVALID_CONTAINER');
    }
    const output = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return output;
  }
  u8(): number {
    const offset = this.offset;
    this.take(1);
    return this.view.getUint8(offset);
  }
  u16(): number {
    const offset = this.offset;
    this.take(2);
    return this.view.getUint16(offset);
  }
  u32(): number {
    const offset = this.offset;
    this.take(4);
    return this.view.getUint32(offset);
  }
  u64(maximum: number): number {
    const offset = this.offset;
    this.take(8);
    const value = this.view.getBigUint64(offset);
    if (value > BigInt(maximum)) throw new CryptoError('RESOURCE_LIMIT');
    return Number(value);
  }
  end(): void {
    if (this.offset !== this.bytes.length)
      throw new CryptoError('INVALID_CONTAINER');
  }
}

export class Writer {
  readonly bytes: Bytes;
  private readonly view: DataView;
  private offset = 0;
  constructor(length: number) {
    this.bytes = new Uint8Array(length);
    this.view = new DataView(this.bytes.buffer);
  }
  put(bytes: Uint8Array): this {
    if (bytes.length > this.bytes.length - this.offset)
      throw new CryptoError('INVALID_INPUT');
    this.bytes.set(bytes, this.offset);
    this.offset += bytes.length;
    return this;
  }
  u8(value: number): this {
    return this.put(Uint8Array.of(value));
  }
  u16(value: number): this {
    this.view.setUint16(this.offset, value);
    this.offset += 2;
    return this;
  }
  u32(value: number): this {
    this.view.setUint32(this.offset, value);
    this.offset += 4;
    return this;
  }
  u64(value: number): this {
    this.view.setBigUint64(this.offset, BigInt(value));
    this.offset += 8;
    return this;
  }
  finish(): Bytes {
    if (this.offset !== this.bytes.length)
      throw new CryptoError('INVALID_INPUT');
    return this.bytes;
  }
}

export function requireEqual(actual: Uint8Array, expected: Uint8Array): void {
  if (
    actual.length !== expected.length ||
    !actual.every((value, index) => value === expected[index])
  ) {
    throw new CryptoError('INVALID_CONTAINER');
  }
}

export function decodeName(bytes: Uint8Array): string {
  checkBytes(bytes, 0, 255);
  try {
    return decoder.decode(bytes);
  } catch {
    throw new CryptoError('INVALID_CONTAINER');
  }
}

export function encodeName(name: string): Bytes {
  if (typeof name !== 'string' || name.length > 255)
    throw new CryptoError('INVALID_INPUT');
  const bytes = encoder.encode(name);
  checkBytes(bytes, 0, 255);
  if (decoder.decode(bytes) !== name) throw new CryptoError('INVALID_INPUT');
  return bytes;
}

export function snapshot(input: Blob, maximum: number): Blob {
  if (!(input instanceof Blob)) throw new CryptoError('INVALID_INPUT');
  // Blob's immutable snapshot is reused for both decryption passes.
  const source = Blob.prototype.slice.call(input);
  if (source.size > maximum) throw new CryptoError('RESOURCE_LIMIT');
  return source;
}

export async function readRange(
  input: Blob,
  offset: number,
  length: number,
  signal?: AbortSignal,
): Promise<Bytes> {
  checkCancelled(signal);
  if (
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    !Number.isSafeInteger(length) ||
    length < 0 ||
    length > MAX_OUTPUT_CHUNK ||
    offset > input.size - length
  ) {
    throw new CryptoError('INVALID_CONTAINER');
  }
  let bytes: Bytes;
  try {
    bytes = new Uint8Array(
      await input.slice(offset, offset + length).arrayBuffer(),
    );
  } catch {
    throw new CryptoError('IO_FAILED');
  }
  if (signal?.aborted) {
    wipe(bytes);
    checkCancelled(signal);
  }
  if (bytes.length !== length) {
    wipe(bytes);
    throw new CryptoError('IO_FAILED');
  }
  return bytes;
}

export function progress(
  options: OperationOptions,
  phase: OperationProgress['phase'],
  completed: number,
  total: number,
): void {
  checkCancelled(options.signal);
  options.onProgress?.({ phase, completed, total });
  checkCancelled(options.signal);
}

export async function writeOutput(
  sink: TransactionalSink,
  bytes: Bytes,
  options: OperationOptions,
): Promise<void> {
  checkCancelled(options.signal);
  try {
    await sink.write(bytes);
  } catch (error) {
    if (error instanceof CryptoError) throw error;
    throw new CryptoError('OUTPUT_FAILED');
  }
  checkCancelled(options.signal);
}

export async function commitOutput(
  sink: TransactionalSink,
  metadata: FileMetadata,
  options: OperationOptions,
): Promise<FileMetadata> {
  checkCancelled(options.signal);
  // Once atomic commit starts, cancellation cannot truthfully promise rollback.
  try {
    await sink.commit(metadata);
  } catch (error) {
    if (error instanceof CryptoError) throw error;
    throw new CryptoError('OUTPUT_FAILED');
  }
  return metadata;
}

export async function transaction<T>(
  sink: TransactionalSink,
  action: () => Promise<T>,
): Promise<T> {
  try {
    return await action();
  } catch (error) {
    try {
      await sink.abort();
    } catch {
      throw new CryptoError('OUTPUT_FAILED');
    }
    if (error instanceof CryptoError) throw error;
    throw new CryptoError('PROVIDER_FAILED');
  }
}

export function createMemorySink() {
  let chunks: Bytes[] = [];
  let size = 0;
  let state: 'open' | 'committed' | 'aborted' = 'open';
  let result: Blob | undefined;
  const sink: TransactionalSink = {
    write(bytes) {
      checkBytes(bytes, 0, MAX_OUTPUT_CHUNK);
      if (state !== 'open')
        return Promise.reject(new CryptoError('OUTPUT_FAILED'));
      if (size + bytes.length > MAX_INPUT_BYTES)
        return Promise.reject(new CryptoError('RESOURCE_LIMIT'));
      chunks.push(new Uint8Array(bytes));
      size += bytes.length;
      return Promise.resolve();
    },
    commit() {
      if (state !== 'open')
        return Promise.reject(new CryptoError('OUTPUT_FAILED'));
      result = new Blob(chunks, { type: 'application/octet-stream' });
      for (const chunk of chunks) wipe(chunk);
      chunks = [];
      state = 'committed';
      return Promise.resolve();
    },
    abort() {
      if (state === 'committed')
        return Promise.reject(new CryptoError('OUTPUT_FAILED'));
      for (const chunk of chunks) wipe(chunk);
      chunks = [];
      result = undefined;
      state = 'aborted';
      return Promise.resolve();
    },
  };
  return Object.freeze({
    sink,
    result(): Blob {
      if (state !== 'committed' || !result)
        throw new CryptoError('OUTPUT_FAILED');
      return result;
    },
  });
}
