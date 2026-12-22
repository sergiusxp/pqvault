import { bytesToHex } from '@noble/hashes/utils.js';
import { MAX_CHUNK_BYTES } from './bytes';
import { CryptoError } from './errors';
import { createIncrementalHash } from './hashing/sha2';
import type { HashAlgorithm } from './hashing/sha2';
import {
  MAX_FILE_BYTES,
  progress,
  readRange,
  snapshot,
  wipe,
} from './formats/common';
import type { OperationOptions, TransactionalSink } from './formats/common';

export interface VerificationReport {
  version: 1;
  kind: 'hash' | 'structure' | 'authentication' | 'signature';
  status:
    | 'calculated'
    | 'match'
    | 'mismatch'
    | 'structure-valid-unauthenticated'
    | 'authenticated'
    | 'signature-valid';
  algorithm: string;
  size: number;
  digest?: string;
  expected?: string;
}

export const discardOutput: TransactionalSink = {
  write() {
    return Promise.resolve();
  },
  commit() {
    return Promise.resolve();
  },
  abort() {
    return Promise.resolve();
  },
};

function hashLength(algorithm: HashAlgorithm): number {
  switch (algorithm) {
    case 'SHA-256':
      return 64;
    case 'SHA-384':
      return 96;
    case 'SHA-512':
      return 128;
    default:
      throw new CryptoError('UNSUPPORTED_ALGORITHM');
  }
}

export async function hashFile(
  input: Blob,
  algorithm: HashAlgorithm,
  expected = '',
  options: OperationOptions = {},
): Promise<VerificationReport> {
  const length = hashLength(algorithm);
  if (
    expected &&
    !new RegExp(`^[0-9a-fA-F]{${String(length)}}$`).test(expected)
  )
    throw new CryptoError('INVALID_INPUT');
  const source = snapshot(input, MAX_FILE_BYTES),
    hash = createIncrementalHash(algorithm);
  try {
    for (let offset = 0; offset < source.size; offset += MAX_CHUNK_BYTES) {
      const bytes = await readRange(
        source,
        offset,
        Math.min(MAX_CHUNK_BYTES, source.size - offset),
        options.signal,
      );
      try {
        hash.update(bytes);
      } finally {
        wipe(bytes);
      }
      progress(
        options,
        'hashing',
        Math.min(offset + MAX_CHUNK_BYTES, source.size),
        source.size,
      );
    }
    progress(options, 'hashing', source.size, source.size);
    const digest = bytesToHex(hash.digest());
    return {
      version: 1,
      kind: 'hash',
      algorithm,
      size: source.size,
      digest,
      ...(expected ? { expected: expected.toLowerCase() } : {}),
      status: expected
        ? digest === expected.toLowerCase()
          ? 'match'
          : 'mismatch'
        : 'calculated',
    };
  } finally {
    hash.destroy();
  }
}
