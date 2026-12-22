import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  ARGON2_PROFILES,
  createArgon2Salt,
  createExperimentalNobleProvider,
  createIncrementalHash,
  decryptAesGcm,
  deriveArgon2id,
  deriveOperationKey,
  encryptAesGcm,
  hashChunks,
  hkdfSha384,
  importAes256Key,
} from './index';
import { MAX_CHUNK_BYTES, MAX_INPUT_BYTES, randomBytes } from './bytes';
import type { Argon2Profile, KeyAlgorithm } from './index';

const empty = new Uint8Array();
const message = new TextEncoder().encode('Local-only functional test');
const context = new TextEncoder().encode('PQVault/test/v1');

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Opaque provider keys and separated operations', () => {
  for (const algorithm of ['ML-KEM-768', 'ML-DSA-65'] as const) {
    it(`${algorithm} generates, explicitly exports, imports and destroys isolated keys`, () => {
      const provider = createExperimentalNobleProvider();
      const pair = provider.generateKeyPair(algorithm);
      const second = provider.generateKeyPair(algorithm);
      expect(provider.fingerprint(pair.publicKey)).not.toEqual(
        provider.fingerprint(second.publicKey),
      );
      const seed = provider.exportKey(pair.privateKey);
      expect(seed.encoding).toBe('seed');
      const restored = provider.importPrivateSeed(algorithm, seed.bytes);
      const raw = provider.exportKey(pair.publicKey);
      expect(raw.encoding).toBe('raw-public');
      expect(
        Buffer.from(provider.fingerprint(pair.publicKey)).toString('hex'),
      ).toBe(
        createHash('sha384')
          .update('PQVault/public-key/v1')
          .update(Uint8Array.of(0, algorithm === 'ML-KEM-768' ? 1 : 2, 0, 1))
          .update(raw.bytes)
          .digest('hex'),
      );
      const imported = provider.importPublicKey(algorithm, raw.bytes);
      expect(provider.fingerprint(imported)).toEqual(
        provider.fingerprint(pair.publicKey),
      );
      expect(provider.fingerprint(restored.privateKey)).toEqual(
        provider.fingerprint(pair.publicKey),
      );
      seed.bytes.fill(0);
      raw.bytes.fill(0);
      expect(provider.fingerprint(restored.publicKey)).toEqual(
        provider.fingerprint(pair.publicKey),
      );
      expect(() => provider.exportKey({ algorithm, kind: 'private' })).toThrow(
        'INVALID_KEY',
      );
      expect(() =>
        createExperimentalNobleProvider().exportKey(pair.privateKey),
      ).toThrow('INVALID_KEY');
      provider.destroyKey(pair.privateKey);
      expect(() => provider.exportKey(pair.privateKey)).toThrow(
        'KEY_DESTROYED',
      );
      expect(provider.fingerprint(pair.publicKey)).toEqual(
        provider.fingerprint(restored.publicKey),
      );
      for (const key of [
        pair.publicKey,
        second.publicKey,
        second.privateKey,
        restored.publicKey,
        restored.privateKey,
        imported,
      ]) {
        provider.destroyKey(key);
      }
    });
  }

  it('KEM round trip, implicit rejection and algorithm/kind separation', () => {
    const provider = createExperimentalNobleProvider();
    const kem = provider.generateKeyPair('ML-KEM-768');
    const dsa = provider.generateKeyPair('ML-DSA-65');
    const result = provider.encapsulate(kem.publicKey);
    expect(provider.decapsulate(kem.privateKey, result.ciphertext)).toEqual(
      result.sharedSecret,
    );
    result.ciphertext[0] = (result.ciphertext[0] ?? 0) ^ 1;
    expect(provider.decapsulate(kem.privateKey, result.ciphertext)).not.toEqual(
      result.sharedSecret,
    );
    expect(() => provider.encapsulate(dsa.publicKey)).toThrow('INVALID_KEY');
    expect(() => provider.encapsulate(kem.privateKey)).toThrow('INVALID_KEY');
    expect(() =>
      provider.decapsulate(kem.publicKey, result.ciphertext),
    ).toThrow('INVALID_KEY');
    expect(() =>
      provider.sign(kem.privateKey, message, context, 'ML-DSA-65'),
    ).toThrow('INVALID_KEY');
    expect(() => provider.decapsulate(kem.privateKey, empty)).toThrow(
      'INVALID_INPUT',
    );
    for (const key of [
      kem.publicKey,
      kem.privateKey,
      dsa.publicKey,
      dsa.privateKey,
    ])
      provider.destroyKey(key);
  });

  for (const mode of ['ML-DSA-65', 'HashML-DSA-65-SHA-512'] as const) {
    it(`${mode} binds the exact message, context, suite and supplied public key`, () => {
      const provider = createExperimentalNobleProvider();
      const pair = provider.generateKeyPair('ML-DSA-65');
      const other = provider.generateKeyPair('ML-DSA-65');
      const signature = provider.sign(pair.privateKey, message, context, mode);
      expect(
        provider.verify(pair.publicKey, message, signature, context, mode),
      ).toBe(true);
      expect(
        provider.verify(pair.publicKey, empty, signature, context, mode),
      ).toBe(false);
      expect(
        provider.verify(pair.publicKey, message, signature, empty, mode),
      ).toBe(false);
      expect(
        provider.verify(other.publicKey, message, signature, context, mode),
      ).toBe(false);
      expect(
        provider.verify(
          pair.publicKey,
          message,
          signature,
          context,
          mode === 'ML-DSA-65' ? 'HashML-DSA-65-SHA-512' : 'ML-DSA-65',
        ),
      ).toBe(false);
      expect(() =>
        provider.sign(pair.privateKey, message, new Uint8Array(256), mode),
      ).toThrow('INVALID_INPUT');
      expect(() =>
        provider.sign(
          pair.privateKey,
          new Uint8Array(MAX_INPUT_BYTES + 1),
          context,
          mode,
        ),
      ).toThrow('INVALID_INPUT');
      expect(() =>
        provider.verify(
          pair.publicKey,
          message,
          signature.subarray(1),
          context,
          mode,
        ),
      ).toThrow('INVALID_INPUT');
      for (const key of [
        pair.publicKey,
        pair.privateKey,
        other.publicKey,
        other.privateKey,
      ])
        provider.destroyKey(key);
    });
  }

  it('rejects unsupported algorithms, wrong sizes and noncanonical KEM public encodings', () => {
    const provider = createExperimentalNobleProvider();
    expect(() => provider.generateKeyPair('RSA' as KeyAlgorithm)).toThrow(
      'UNSUPPORTED_ALGORITHM',
    );
    expect(() =>
      provider.importPrivateSeed('ML-DSA-65', new Uint8Array(4032)),
    ).toThrow('INVALID_INPUT');
    expect(() => provider.importPublicKey('ML-DSA-65', empty)).toThrow(
      'INVALID_INPUT',
    );
    expect(() =>
      provider.importPublicKey('ML-KEM-768', new Uint8Array(1184).fill(255)),
    ).toThrow('PROVIDER_FAILED');
  });
});

describe('AES-GCM authenticated output and bounded nonce use', () => {
  it('round-trips authenticated data and rejects modifications without returning plaintext', async () => {
    const raw = randomBytes(32);
    const key = await importAes256Key(raw);
    raw.fill(0);
    expect(key.extractable).toBe(false);
    const first = await encryptAesGcm(key, message, context);
    const second = await encryptAesGcm(key, message, context);
    expect(first.nonce).not.toEqual(second.nonce);
    expect(first.nonce).toHaveLength(12);
    expect(first.ciphertext).toHaveLength(message.length + 16);
    expect(
      await decryptAesGcm(key, first.ciphertext, first.nonce, context),
    ).toEqual(message);
    await expect(
      decryptAesGcm(key, first.ciphertext, first.nonce, empty),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    const changedNonce = first.nonce.slice();
    changedNonce[0] = (changedNonce[0] ?? 0) ^ 1;
    await expect(
      decryptAesGcm(key, first.ciphertext, changedNonce, context),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    await expect(
      decryptAesGcm(
        key,
        first.ciphertext.subarray(0, -1),
        first.nonce,
        context,
      ),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    const wrongKey = await importAes256Key(randomBytes(32));
    await expect(
      decryptAesGcm(wrongKey, first.ciphertext, first.nonce, context),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    first.ciphertext[0] = (first.ciphertext[0] ?? 0) ^ 1;
    await expect(
      decryptAesGcm(key, first.ciphertext, first.nonce, context),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    await expect(importAes256Key(new Uint8Array(16))).rejects.toThrow(
      'INVALID_INPUT',
    );
    await expect(
      encryptAesGcm(key, new Uint8Array(MAX_CHUNK_BYTES + 1), empty),
    ).rejects.toThrow('INVALID_INPUT');
    await expect(
      decryptAesGcm(key, first.ciphertext, new Uint8Array(11), context),
    ).rejects.toThrow('INVALID_INPUT');
    await expect(
      encryptAesGcm(key, empty, new Uint8Array(65537)),
    ).rejects.toThrow('INVALID_INPUT');
    const foreign = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    await expect(encryptAesGcm(foreign, message, context)).rejects.toThrow(
      'INVALID_KEY',
    );
  });

  it('reserves nonces synchronously and rejects RNG repetition, including concurrent calls', async () => {
    const key = await importAes256Key(randomBytes(32));
    vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => {
      if (!(array instanceof Uint8Array))
        throw new Error('Unexpected RNG buffer');
      array.fill(0);
      return array;
    });
    const first = encryptAesGcm(key, message, empty);
    await expect(encryptAesGcm(key, message, empty)).rejects.toThrow(
      'PROVIDER_FAILED',
    );
    await first;
  });

  it('enforces the actual 1024-invocation key cap', async () => {
    const key = await importAes256Key(randomBytes(32));
    for (let count = 0; count < 1024; count++)
      await encryptAesGcm(key, empty, empty);
    await expect(encryptAesGcm(key, empty, empty)).rejects.toThrow(
      'RESOURCE_LIMIT',
    );
  });
});

describe('HKDF operation domain binding', () => {
  it('separates domains, header digests and salts and validates lengths', async () => {
    const secret = randomBytes(32);
    const salt = randomBytes(32);
    const digest = randomBytes(48);
    const file = await deriveOperationKey(
      secret,
      salt,
      'file-stream-v1',
      digest,
    );
    expect(file).toHaveLength(32);
    expect(
      await deriveOperationKey(secret, salt, 'file-stream-v1', digest),
    ).toEqual(file);
    expect(
      await deriveOperationKey(secret, salt, 'private-key-wrap-v1', digest),
    ).not.toEqual(file);
    expect(
      await deriveOperationKey(
        secret,
        randomBytes(32),
        'file-stream-v1',
        digest,
      ),
    ).not.toEqual(file);
    expect(
      await deriveOperationKey(secret, salt, 'file-stream-v1', randomBytes(48)),
    ).not.toEqual(file);
    await expect(
      deriveOperationKey(secret, salt, 'file-stream-v1', empty),
    ).rejects.toThrow('INVALID_INPUT');
    await expect(hkdfSha384(secret, salt, context, 65)).rejects.toThrow(
      'INVALID_INPUT',
    );
    await expect(hkdfSha384(secret, salt, context, 1.5)).rejects.toThrow(
      'INVALID_INPUT',
    );
  });
});

describe('Incremental hashing lifecycle, limits and cancellation', () => {
  it('uses async chunks with backpressure and closes input when cancelled', async () => {
    let closed = false;
    const controller = new AbortController();
    async function* chunks() {
      try {
        yield await Promise.resolve(message);
        controller.abort();
        yield message;
      } finally {
        closed = true;
      }
    }
    await expect(
      hashChunks('SHA-384', chunks(), controller.signal),
    ).rejects.toThrow('OPERATION_CANCELLED');
    expect(closed).toBe(true);
    async function* validChunks() {
      yield await Promise.resolve(message.subarray(0, 3));
      yield message.subarray(3);
    }
    expect(
      Buffer.from(await hashChunks('SHA-512', validChunks())).toString('hex'),
    ).toBe(createHash('sha512').update(message).digest('hex'));
  });

  it('enforces update and total limits without allocating an entire large message', () => {
    const hash = createIncrementalHash('SHA-256');
    expect(() => {
      hash.update(new Uint8Array(MAX_CHUNK_BYTES + 1));
    }).toThrow('INVALID_INPUT');
    const chunk = new Uint8Array(MAX_CHUNK_BYTES);
    for (let count = 0; count < 1024; count++) hash.update(chunk);
    expect(() => {
      hash.update(Uint8Array.of(1));
    }).toThrow('RESOURCE_LIMIT');
    hash.destroy();
    expect(() => {
      hash.update(empty);
    }).toThrow('INVALID_INPUT');
    expect(() => hash.digest()).toThrow('INVALID_INPUT');
    const final = createIncrementalHash('SHA-384');
    final.digest();
    expect(() => final.digest()).toThrow('INVALID_INPUT');
  }, 30_000);
});

describe('Bounded Argon2id profile application', () => {
  it('matches the selected 64 MiB profile and preserves caller input', async () => {
    const password = new TextEncoder().encode('synthetic test password');
    const original = password.slice();
    const salt = createArgon2Salt();
    const result = await deriveArgon2id(
      password,
      salt,
      'argon2id-v19-m64-t3-p1',
    );
    expect(password).toEqual(original);
    expect(result).toHaveLength(32);
    const reference = await argon2idAsync(password, salt, {
      ...ARGON2_PROFILES['argon2id-v19-m64-t3-p1'],
      version: 19,
      dkLen: 32,
    });
    expect(result).toEqual(reference);
    result.fill(0);
    reference.fill(0);
  }, 30_000);

  it('rejects parameters before allocation and releases its busy state after cancellation', async () => {
    const salt = createArgon2Salt();
    await expect(
      deriveArgon2id(message, salt, 'unbounded' as Argon2Profile),
    ).rejects.toThrow('RESOURCE_LIMIT');
    await expect(
      deriveArgon2id(empty, salt, 'argon2id-v19-m64-t3-p1'),
    ).rejects.toThrow('INVALID_INPUT');
    await expect(
      deriveArgon2id(new Uint8Array(1025), salt, 'argon2id-v19-m64-t3-p1'),
    ).rejects.toThrow('INVALID_INPUT');
    await expect(
      deriveArgon2id(message, empty, 'argon2id-v19-m64-t3-p1'),
    ).rejects.toThrow('INVALID_INPUT');
    const controller = new AbortController();
    const running = deriveArgon2id(
      message,
      salt,
      'argon2id-v19-m64-t3-p1',
      controller.signal,
    );
    await expect(
      deriveArgon2id(message, salt, 'argon2id-v19-m64-t3-p1'),
    ).rejects.toThrow('RESOURCE_LIMIT');
    controller.abort();
    await expect(running).rejects.toThrow('OPERATION_CANCELLED');
    const secondController = new AbortController();
    const second = deriveArgon2id(
      message,
      salt,
      'argon2id-v19-m64-t3-p1',
      secondController.signal,
    );
    secondController.abort();
    await expect(second).rejects.toThrow('OPERATION_CANCELLED');
    await expect(
      deriveArgon2id(
        message,
        salt,
        'argon2id-v19-m64-t3-p1',
        controller.signal,
      ),
    ).rejects.toThrow('OPERATION_CANCELLED');
  }, 30_000);
});
