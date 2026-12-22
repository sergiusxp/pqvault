import { concatBytes } from '@noble/hashes/utils.js';
import { checkBytes, copyBytes, MAX_CHUNK_BYTES, webCrypto } from '../bytes';
import type { Bytes } from '../bytes';
import { CryptoError } from '../errors';
import { encoder, Reader, wipe, Writer } from './common';

export const RECORD_PREFIX_BYTES = 10;
export const MAX_CONTENT_RECORDS = 1024;
const domain = encoder.encode('PQVault/file/v1/record');

export function recordPrefix(
  index: number,
  type: number,
  last: boolean,
  ciphertextLength: number,
): Bytes {
  return new Writer(10)
    .u32(index)
    .u8(type)
    .u8(last ? 1 : 0)
    .u32(ciphertextLength)
    .finish();
}

export function parseRecordPrefix(bytes: Bytes) {
  checkBytes(bytes, RECORD_PREFIX_BYTES, RECORD_PREFIX_BYTES);
  const reader = new Reader(bytes);
  const index = reader.u32();
  const type = reader.u8();
  const last = reader.u8();
  const length = reader.u32();
  if (
    index > MAX_CONTENT_RECORDS ||
    ![1, 2].includes(type) ||
    last > 1 ||
    length < 16 ||
    length > MAX_CHUNK_BYTES + 16
  )
    throw new CryptoError('INVALID_CONTAINER');
  return { index, type, last: last === 1, length };
}

// STREAM-BE32 composition only. AES-GCM itself is exclusively Web Crypto.
// The state owns the next index; an encryption failure permanently closes it.
export async function createRecordCipher(
  raw: Uint8Array,
  noncePrefixInput: Uint8Array,
  digestInput: Uint8Array,
  direction: 'encrypt' | 'decrypt',
) {
  const noncePrefix = copyBytes(noncePrefixInput, 7);
  const digest = copyBytes(digestInput, 48);
  const material = copyBytes(raw, 32);
  let key: CryptoKey | undefined;
  try {
    key = await webCrypto().importKey('raw', material, 'AES-GCM', false, [
      direction,
    ]);
  } finally {
    wipe(material);
  }
  let next = 0;
  let closed = false;
  let active = false;
  return Object.freeze({
    async record(prefix: Bytes, input: Bytes): Promise<Bytes> {
      if (closed || active || !key) throw new CryptoError('INVALID_INPUT');
      active = true;
      try {
        const fields = parseRecordPrefix(prefix);
        if (
          fields.index !== next ||
          (next === 0 &&
            (fields.type !== 1 ||
              fields.last ||
              fields.length < 27 ||
              fields.length > 282)) ||
          (next > 0 && fields.type !== 2) ||
          (next > 0 &&
            !fields.last &&
            fields.length !== MAX_CHUNK_BYTES + 16) ||
          (next === MAX_CONTENT_RECORDS && !fields.last) ||
          input.length !== fields.length - (direction === 'encrypt' ? 16 : 0)
        ) {
          throw new CryptoError('INVALID_CONTAINER');
        }
        checkBytes(
          input,
          0,
          MAX_CHUNK_BYTES + (direction === 'decrypt' ? 16 : 0),
        );
        const nonce = new Writer(12)
          .put(noncePrefix)
          .u32(next)
          .u8(fields.last ? 1 : 0)
          .finish();
        next++;
        if (fields.last) closed = true;
        const params = {
          name: 'AES-GCM',
          iv: nonce,
          tagLength: 128,
          additionalData: concatBytes(domain, digest, prefix),
        };
        try {
          return new Uint8Array(
            await webCrypto()[direction](params, key, input),
          );
        } catch (error) {
          if (
            direction === 'decrypt' &&
            error instanceof DOMException &&
            error.name === 'OperationError'
          ) {
            throw new CryptoError('AUTHENTICATION_FAILED');
          }
          throw new CryptoError('PROVIDER_FAILED');
        }
      } catch (error) {
        closed = true;
        throw error;
      } finally {
        active = false;
      }
    },
    destroy() {
      closed = true;
      key = undefined;
      wipe(noncePrefix);
      wipe(digest);
    },
  });
}
