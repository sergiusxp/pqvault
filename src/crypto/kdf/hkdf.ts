import { concatBytes } from '@noble/hashes/utils.js';
import { copyBytes, webCrypto } from '../bytes';
import type { Bytes } from '../bytes';
import { CryptoError } from '../errors';

export async function hkdfSha384(
  input: Uint8Array,
  saltInput: Uint8Array,
  infoInput: Uint8Array,
  outputBytes: number,
): Promise<Bytes> {
  if (
    !Number.isSafeInteger(outputBytes) ||
    outputBytes < 1 ||
    outputBytes > 64
  ) {
    throw new CryptoError('INVALID_INPUT');
  }
  const salt = copyBytes(saltInput, 0, 1024);
  const info = copyBytes(infoInput, 0, 1024);
  const ikm = copyBytes(input, 1, 1024);
  try {
    const key = await webCrypto().importKey('raw', ikm, 'HKDF', false, [
      'deriveBits',
    ]);
    return new Uint8Array(
      await webCrypto().deriveBits(
        { name: 'HKDF', hash: 'SHA-384', salt, info },
        key,
        outputBytes * 8,
      ),
    );
  } finally {
    ikm.fill(0);
  }
}

const domains = {
  'file-stream-v1': 'PQVault/file/v1/stream',
  'private-key-wrap-v1': 'PQVault/private-key/v1/wrap',
} as const;

export async function deriveOperationKey(
  input: Uint8Array,
  salt: Uint8Array,
  purpose: keyof typeof domains,
  headerDigest: Uint8Array,
): Promise<Bytes> {
  if (!Object.hasOwn(domains, purpose)) {
    throw new CryptoError('UNSUPPORTED_ALGORITHM');
  }
  const kdfSalt = copyBytes(salt, 32);
  const digest = copyBytes(headerDigest, 48);
  const ikm = copyBytes(input, 32);
  try {
    return await hkdfSha384(
      ikm,
      kdfSalt,
      concatBytes(new TextEncoder().encode(domains[purpose]), digest),
      32,
    );
  } finally {
    ikm.fill(0);
  }
}
