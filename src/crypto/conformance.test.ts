import { afterEach, describe, expect, it, vi } from 'vitest';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import acvp from '../../tests/vectors/nist-acvp.json';
import gcm from '../../tests/vectors/nist-aes-gcm.json';
import hkdf from '../../tests/vectors/hkdf-sha384.json';
import {
  createExperimentalNobleProvider,
  createIncrementalHash,
  decryptAesGcm,
  encryptAesGcm,
  hkdfSha384,
  importAes256Key,
} from './index';

function bytes(object: object, field: string): Uint8Array<ArrayBuffer> {
  const value: unknown = Reflect.get(object, field);
  if (typeof value !== 'string') throw new Error('Malformed test fixture');
  return hexToBytes(value);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Pinned NIST FIPS 203/204 sample correctness cases', () => {
  for (const group of acvp) {
    for (const { input, expected } of group.tests) {
      it(`${group.source} tgId=${String(group.tgId)} tcId=${String(input.tcId)}`, () => {
        const provider = createExperimentalNobleProvider();
        if (group.source === 'ML-KEM-keyGen-FIPS203') {
          const seed = concatBytes(bytes(input, 'd'), bytes(input, 'z'));
          const raw = ml_kem768.keygen(seed);
          expect(raw.publicKey).toEqual(bytes(expected, 'ek'));
          expect(raw.secretKey).toEqual(bytes(expected, 'dk'));
          const pair = provider.importPrivateSeed('ML-KEM-768', seed);
          expect(provider.exportKey(pair.publicKey).bytes).toEqual(
            raw.publicKey,
          );
          provider.destroyKey(pair.privateKey);
          provider.destroyKey(pair.publicKey);
          raw.secretKey.fill(0);
        } else if (group.source === 'ML-KEM-encapDecap-FIPS203') {
          if (group.function === 'encapsulation') {
            const result = ml_kem768.encapsulate(
              bytes(input, 'ek'),
              bytes(input, 'm'),
            );
            expect(result.cipherText).toEqual(bytes(expected, 'c'));
            expect(result.sharedSecret).toEqual(bytes(expected, 'k'));
          } else {
            expect(
              ml_kem768.decapsulate(bytes(input, 'c'), bytes(input, 'dk')),
            ).toEqual(bytes(expected, 'k'));
          }
        } else if (group.source === 'ML-DSA-keyGen-FIPS204') {
          const seed = bytes(input, 'seed');
          const raw = ml_dsa65.keygen(seed);
          expect(raw.publicKey).toEqual(bytes(expected, 'pk'));
          expect(raw.secretKey).toEqual(bytes(expected, 'sk'));
          const pair = provider.importPrivateSeed('ML-DSA-65', seed);
          expect(provider.exportKey(pair.publicKey).bytes).toEqual(
            raw.publicKey,
          );
          provider.destroyKey(pair.privateKey);
          provider.destroyKey(pair.publicKey);
          raw.secretKey.fill(0);
        } else if (group.source === 'ML-DSA-sigGen-FIPS204') {
          // Deterministic entropy is confined to this dependency conformance test.
          const signer =
            group.preHash === 'preHash' ? ml_dsa65.prehash(sha512) : ml_dsa65;
          const signature = signer.sign(
            bytes(input, 'message'),
            bytes(input, 'sk'),
            {
              context: bytes(input, 'context'),
              extraEntropy: group.deterministic ? false : bytes(input, 'rnd'),
            },
          );
          expect(signature).toEqual(bytes(expected, 'signature'));
        } else if (group.source === 'ML-DSA-sigVer-FIPS204') {
          const key = provider.importPublicKey('ML-DSA-65', bytes(input, 'pk'));
          expect(
            provider.verify(
              key,
              bytes(input, 'message'),
              bytes(input, 'signature'),
              bytes(input, 'context'),
              group.preHash === 'preHash'
                ? 'HashML-DSA-65-SHA-512'
                : 'ML-DSA-65',
            ),
          ).toBe(Reflect.get(expected, 'testPassed'));
          provider.destroyKey(key);
        } else {
          throw new Error('Unhandled fixture group');
        }
      });
    }
  }
});

describe('Published symmetric, KDF and SHA-2 correctness vectors', () => {
  for (const vector of gcm) {
    it(`NIST AES-256-GCM PTlen=${vector.PTlen} AADlen=${vector.AADlen}`, async () => {
      const key = await importAes256Key(hexToBytes(vector.Key));
      const nonce = hexToBytes(vector.IV);
      const plaintext = hexToBytes(vector.PT);
      const aad = hexToBytes(vector.AAD);
      const ciphertext = hexToBytes(vector.CT + vector.Tag);
      expect(await decryptAesGcm(key, ciphertext, nonce, aad)).toEqual(
        plaintext,
      );
      vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(
        (array) => {
          if (!(array instanceof Uint8Array))
            throw new Error('Unexpected RNG buffer');
          array.set(nonce);
          return array;
        },
      );
      expect(await encryptAesGcm(key, plaintext, aad)).toEqual({
        nonce,
        ciphertext,
      });
    });
  }

  for (const vector of hkdf) {
    it(`Published HKDF-SHA-384 valid tcId=${String(vector.tcId)}`, async () => {
      expect(
        bytesToHex(
          await hkdfSha384(
            hexToBytes(vector.ikm),
            hexToBytes(vector.salt),
            hexToBytes(vector.info),
            vector.size,
          ),
        ),
      ).toBe(vector.okm);
    });
  }

  it('Web Crypto RFC 5869 A.1 reference (SHA-256, not the SHA-384 adapter)', async () => {
    const key = await crypto.subtle.importKey(
      'raw',
      new Uint8Array(22).fill(0x0b),
      'HKDF',
      false,
      ['deriveBits'],
    );
    const output = await crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: hexToBytes('000102030405060708090a0b0c'),
        info: hexToBytes('f0f1f2f3f4f5f6f7f8f9'),
      },
      key,
      42 * 8,
    );
    expect(bytesToHex(new Uint8Array(output))).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    );
  });

  it('RFC 9106 section 5.3 Argon2id including secret and associated data', async () => {
    const output = await argon2idAsync(
      new Uint8Array(32).fill(1),
      new Uint8Array(16).fill(2),
      {
        version: 19,
        m: 32,
        t: 3,
        p: 4,
        dkLen: 32,
        key: new Uint8Array(8).fill(3),
        personalization: new Uint8Array(12).fill(4),
      },
    );
    expect(bytesToHex(output)).toBe(
      '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    );
  });

  const shaCases = [
    [
      'SHA-256',
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    ],
    [
      'SHA-384',
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    ],
    [
      'SHA-512',
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    ],
  ] as const;
  for (const [algorithm, expected] of shaCases) {
    it(`RFC 6234 ${algorithm} abc, split across updates`, () => {
      const hash = createIncrementalHash(algorithm);
      hash.update(new TextEncoder().encode('a'));
      hash.update(new TextEncoder().encode('bc'));
      expect(bytesToHex(hash.digest())).toBe(expected);
    });
  }
});
