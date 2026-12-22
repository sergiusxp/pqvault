import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { checkBytes, MAX_CHUNK_BYTES } from '../bytes';
import type { Bytes } from '../bytes';
import { checkCancelled, CryptoError } from '../errors';

export type HashAlgorithm = 'SHA-256' | 'SHA-384' | 'SHA-512';

function instantiate(algorithm: HashAlgorithm) {
  switch (algorithm) {
    case 'SHA-256':
      return sha256.create();
    case 'SHA-384':
      return sha384.create();
    case 'SHA-512':
      return sha512.create();
    default:
      throw new CryptoError('UNSUPPORTED_ALGORITHM');
  }
}

export function createIncrementalHash(algorithm: HashAlgorithm) {
  const hash = instantiate(algorithm);
  let finished = false;
  let total = 0;
  function checkActive() {
    if (finished) throw new CryptoError('INVALID_INPUT');
  }
  return Object.freeze({
    update(bytes: Uint8Array): void {
      checkActive();
      checkBytes(bytes, 0, MAX_CHUNK_BYTES);
      if (total + bytes.byteLength > 1024 * 1024 * 1024) {
        throw new CryptoError('RESOURCE_LIMIT');
      }
      total += bytes.byteLength;
      hash.update(bytes);
    },
    digest(): Bytes {
      checkActive();
      finished = true;
      try {
        return hash.digest();
      } finally {
        hash.destroy();
      }
    },
    destroy(): void {
      hash.destroy();
      finished = true;
    },
  });
}

export async function hashChunks(
  algorithm: HashAlgorithm,
  chunks: AsyncIterable<Uint8Array>,
  signal?: AbortSignal,
): Promise<Bytes> {
  const hash = createIncrementalHash(algorithm);
  try {
    checkCancelled(signal);
    for await (const chunk of chunks) {
      checkCancelled(signal);
      hash.update(chunk);
    }
    checkCancelled(signal);
    return hash.digest();
  } finally {
    hash.destroy();
  }
}
