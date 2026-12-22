import { bytesToHex } from '@noble/hashes/utils.js';
import { copyBytes, MAX_CHUNK_BYTES, randomBytes, webCrypto } from '../bytes';
import type { Bytes } from '../bytes';
import { CryptoError } from '../errors';

const nonces = new WeakMap<CryptoKey, Set<string>>();

export async function importAes256Key(raw: Uint8Array): Promise<CryptoKey> {
  const bytes = copyBytes(raw, 32);
  try {
    const key = await webCrypto().importKey('raw', bytes, 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ]);
    nonces.set(key, new Set());
    return key;
  } finally {
    bytes.fill(0);
  }
}

function checkKey(key: CryptoKey): Set<string> {
  const used = nonces.get(key);
  if (!used) throw new CryptoError('INVALID_KEY');
  return used;
}

export async function encryptAesGcm(
  key: CryptoKey,
  input: Uint8Array,
  associatedData: Uint8Array,
): Promise<{ nonce: Bytes; ciphertext: Bytes }> {
  const used = checkKey(key);
  const aad = copyBytes(associatedData, 0, 65536);
  const plaintext = copyBytes(input, 0, MAX_CHUNK_BYTES);
  try {
    if (used.size >= 1024) throw new CryptoError('RESOURCE_LIMIT');
    const nonce = randomBytes(12);
    const id = bytesToHex(nonce);
    if (used.has(id)) throw new CryptoError('PROVIDER_FAILED');
    // Reserve before awaiting: an encryption failure must not make a nonce reusable.
    used.add(id);
    const ciphertext = await webCrypto().encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      plaintext,
    );
    return { nonce, ciphertext: new Uint8Array(ciphertext) };
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptAesGcm(
  key: CryptoKey,
  input: Uint8Array,
  nonceInput: Uint8Array,
  associatedData: Uint8Array,
): Promise<Bytes> {
  checkKey(key);
  const ciphertext = copyBytes(input, 16, MAX_CHUNK_BYTES + 16);
  const nonce = copyBytes(nonceInput, 12);
  const aad = copyBytes(associatedData, 0, 65536);
  try {
    return new Uint8Array(
      await webCrypto().decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        key,
        ciphertext,
      ),
    );
  } catch (error) {
    if (error instanceof DOMException && error.name === 'OperationError') {
      throw new CryptoError('AUTHENTICATION_FAILED');
    }
    throw error;
  }
}
