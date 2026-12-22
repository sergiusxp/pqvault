import { CryptoError } from './errors';

export type Bytes = Uint8Array<ArrayBuffer>;
export const MAX_INPUT_BYTES = 64 * 1024 * 1024;
export const MAX_CHUNK_BYTES = 1024 * 1024;

function readCrypto(): Crypto | undefined {
  return globalThis.crypto;
}

function readSubtle(crypto: Crypto | undefined): SubtleCrypto | undefined {
  return crypto?.subtle;
}

export function checkBytes(value: Uint8Array, min: number, max: number): void {
  if (
    !(value instanceof Uint8Array) ||
    !(value.buffer instanceof ArrayBuffer) ||
    value.byteLength < min ||
    value.byteLength > max
  ) {
    throw new CryptoError('INVALID_INPUT');
  }
}

export function copyBytes(value: Uint8Array, min: number, max = min): Bytes {
  checkBytes(value, min, max);
  return new Uint8Array(value);
}

export function randomBytes(length: number): Bytes {
  if (!Number.isSafeInteger(length) || length < 1 || length > 65536) {
    throw new CryptoError('INVALID_INPUT');
  }
  const crypto = readCrypto();
  if (typeof crypto?.getRandomValues !== 'function') {
    throw new CryptoError('CAPABILITY_UNAVAILABLE');
  }
  return crypto.getRandomValues(new Uint8Array(length));
}

export function webCrypto(): SubtleCrypto {
  const subtle = readSubtle(readCrypto());
  if (typeof subtle?.importKey !== 'function') {
    throw new CryptoError('CAPABILITY_UNAVAILABLE');
  }
  return subtle;
}
