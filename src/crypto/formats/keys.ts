import { sha384 } from '@noble/hashes/sha2.js';
import { copyBytes, randomBytes, webCrypto } from '../bytes';
import type { Bytes } from '../bytes';
import { checkCancelled, CryptoError } from '../errors';
import { ARGON2_PROFILES, deriveArgon2id } from '../kdf/argon2id';
import type { Argon2Profile } from '../kdf/argon2id';
import { deriveOperationKey } from '../kdf/hkdf';
import type { KeyHandle, KeyPair, PqcProvider } from '../providers/types';
import {
  encoder,
  Reader,
  Writer,
  requireEqual,
  readRange,
  snapshot,
  wipe,
} from './common';

const magic = encoder.encode('PQVKEYS\0');
const maximum = 65536;
export interface KeyProtection {
  password: Uint8Array;
  profile: Argon2Profile;
}

async function wrappingKey(
  password: Bytes,
  parameters: Bytes,
  header: Bytes,
  signal?: AbortSignal,
) {
  const reader = new Reader(parameters);
  if (reader.u8() !== 19) throw new CryptoError('UNSUPPORTED_VERSION');
  const m = reader.u32(),
    t = reader.u32(),
    p = reader.u32();
  if (reader.u8() !== 16) throw new CryptoError('INVALID_CONTAINER');
  const salt = reader.take(16),
    hkdfSalt = reader.take(32),
    nonce = reader.take(12);
  reader.end();
  const profile = (Object.keys(ARGON2_PROFILES) as Argon2Profile[]).find(
    (id) => {
      const item = ARGON2_PROFILES[id];
      return item.m === m && item.t === t && item.p === p;
    },
  );
  if (!profile) throw new CryptoError('RESOURCE_LIMIT');
  const derived = await deriveArgon2id(password, salt, profile, signal);
  let raw: Bytes | undefined;
  try {
    raw = await deriveOperationKey(
      derived,
      hkdfSalt,
      'private-key-wrap-v1',
      sha384(header),
    );
    const key = await webCrypto().importKey('raw', raw, 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ]);
    checkCancelled(signal);
    return { key, nonce };
  } finally {
    wipe(derived);
    wipe(raw);
  }
}

export async function exportKeyContainer(
  provider: PqcProvider,
  key: KeyHandle,
  protection?: KeyProtection,
  signal?: AbortSignal,
): Promise<Blob> {
  checkCancelled(signal);
  if (key.kind === 'private' && !protection)
    throw new CryptoError('INVALID_INPUT');
  if (key.kind === 'public' && protection)
    throw new CryptoError('INVALID_INPUT');
  const password = protection
    ? copyBytes(protection.password, 1, 1024)
    : undefined;
  let seed: Bytes | undefined,
    pair: KeyPair | undefined,
    payload: Bytes | undefined;
  try {
    let publicBytes: Bytes;
    if (key.kind === 'private') {
      seed = provider.exportKey(key).bytes;
      pair = provider.importPrivateSeed(key.algorithm, seed);
      publicBytes = provider.exportKey(pair.publicKey).bytes;
    } else publicBytes = provider.exportKey(key).bytes;
    let parameters = new Uint8Array();
    if (protection) {
      if (!Object.hasOwn(ARGON2_PROFILES, protection.profile))
        throw new CryptoError('RESOURCE_LIMIT');
      const { m, t, p } = ARGON2_PROFILES[protection.profile];
      parameters = new Writer(74)
        .u8(19)
        .u32(m)
        .u32(t)
        .u32(p)
        .u8(16)
        .put(randomBytes(16))
        .put(randomBytes(32))
        .put(randomBytes(12))
        .finish();
    }
    const id = key.algorithm === 'ML-KEM-768' ? 1 : 2;
    const header = new Writer(86 + publicBytes.length + parameters.length)
      .put(magic)
      .u16(1)
      .u32(86 + publicBytes.length + parameters.length)
      .u16(id)
      .u8(id)
      .u8(key.kind === 'public' ? 1 : 2)
      .u16(key.kind === 'public' ? 1 : 2)
      .u8(protection ? 1 : 0)
      .u8(0)
      .u64(0)
      .u16(publicBytes.length)
      .put(publicBytes)
      .put(provider.fingerprint(key))
      .u16(parameters.length)
      .put(parameters)
      .u32(seed ? seed.length + 16 : 0)
      .finish();
    if (password && seed) {
      const { key: aes, nonce } = await wrappingKey(
        password,
        parameters,
        header,
        signal,
      );
      payload = new Uint8Array(
        await webCrypto().encrypt(
          {
            name: 'AES-GCM',
            iv: nonce,
            additionalData: header,
            tagLength: 128,
          },
          aes,
          seed,
        ),
      );
    }
    checkCancelled(signal);
    return new Blob(payload ? [header, payload] : [header], {
      type: 'application/octet-stream',
    });
  } finally {
    wipe(password);
    wipe(seed);
    wipe(payload);
    if (pair) {
      provider.destroyKey(pair.privateKey);
      provider.destroyKey(pair.publicKey);
    }
  }
}

export async function importKeyContainer(
  provider: PqcProvider,
  input: Blob,
  passwordInput?: Uint8Array,
  signal?: AbortSignal,
): Promise<KeyHandle[]> {
  const password = passwordInput
    ? copyBytes(passwordInput, 1, 1024)
    : undefined;
  let bytes: Bytes | undefined,
    seed: Bytes | undefined,
    temporary: KeyHandle | undefined,
    pair: KeyPair | undefined;
  try {
    const source = snapshot(input, maximum);
    bytes = await readRange(source, 0, source.size, signal);
    const reader = new Reader(bytes);
    requireEqual(reader.take(8), magic);
    if (reader.u16() !== 1) throw new CryptoError('UNSUPPORTED_VERSION');
    const headerLength = reader.u32(),
      id = reader.u16();
    if ((id !== 1 && id !== 2) || reader.u8() !== id)
      throw new CryptoError('INVALID_CONTAINER');
    const algorithm = id === 1 ? 'ML-KEM-768' : 'ML-DSA-65';
    const kind = reader.u8(),
      encoding = reader.u16(),
      protection = reader.u8();
    if (
      reader.u8() !== 0 ||
      (kind !== 1 && kind !== 2) ||
      encoding !== kind ||
      protection !== (kind === 1 ? 0 : 1)
    )
      throw new CryptoError('INVALID_CONTAINER');
    reader.u64(Number.MAX_SAFE_INTEGER);
    const length = reader.u16();
    if (length !== (id === 1 ? 1184 : 1952))
      throw new CryptoError('INVALID_CONTAINER');
    const publicBytes = reader.take(length),
      fingerprint = reader.take(48);
    if (reader.u16() !== (kind === 1 ? 0 : 74))
      throw new CryptoError('INVALID_CONTAINER');
    const parameters = reader.take(kind === 1 ? 0 : 74);
    const payloadLength = reader.u32();
    if (
      headerLength !== 86 + length + parameters.length ||
      payloadLength !== (kind === 1 ? 0 : (id === 1 ? 64 : 32) + 16)
    )
      throw new CryptoError('INVALID_CONTAINER');
    const payload = reader.take(payloadLength);
    reader.end();
    temporary = provider.importPublicKey(algorithm, publicBytes);
    requireEqual(provider.fingerprint(temporary), fingerprint);
    checkCancelled(signal);
    if (kind === 1) {
      const result = temporary;
      temporary = undefined;
      return [result];
    }
    if (!password) throw new CryptoError('INVALID_INPUT');
    const header = bytes.subarray(0, headerLength);
    const { key, nonce } = await wrappingKey(
      password,
      parameters,
      header,
      signal,
    );
    try {
      seed = new Uint8Array(
        await webCrypto().decrypt(
          {
            name: 'AES-GCM',
            iv: nonce,
            additionalData: header,
            tagLength: 128,
          },
          key,
          payload,
        ),
      );
    } catch {
      throw new CryptoError('AUTHENTICATION_FAILED');
    }
    checkCancelled(signal);
    pair = provider.importPrivateSeed(algorithm, seed);
    requireEqual(provider.exportKey(pair.publicKey).bytes, publicBytes);
    const result = [pair.publicKey, pair.privateKey];
    pair = undefined;
    return result;
  } finally {
    wipe(password);
    wipe(bytes);
    wipe(seed);
    if (temporary) provider.destroyKey(temporary);
    if (pair) {
      provider.destroyKey(pair.publicKey);
      provider.destroyKey(pair.privateKey);
    }
  }
}
