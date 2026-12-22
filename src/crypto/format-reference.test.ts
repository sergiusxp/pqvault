import { expect, it } from 'vitest';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import fixtures from '../../tests/vectors/pqvault-v1.json';

const encode = new TextEncoder();

for (const mode of ['kem', 'password']) {
  it(`independently maps ${mode} fixture bytes to the documented STREAM/Web Crypto transcript`, async () => {
    const vector = fixtures.cases.find((entry) => entry.name === `${mode}-17`);
    if (!vector?.containerHex) throw new Error('Missing fixture');
    const bytes = hexToBytes(vector.containerHex);
    const view = new DataView(bytes.buffer);
    const headerLength = view.getUint32(10);
    const header = bytes.slice(0, headerLength);
    const digest = new Uint8Array(
      await crypto.subtle.digest('SHA-384', header),
    );
    const input =
      mode === 'kem'
        ? ml_kem768.decapsulate(
            header.slice(66),
            ml_kem768.keygen(hexToBytes(fixtures.kemSeed)).secretKey,
          )
        : await argon2idAsync(
            encode.encode(fixtures.passwordUtf8),
            header.slice(78, 94),
            {
              version: 19,
              m: 65536,
              t: 3,
              p: 1,
              dkLen: 32,
            },
          );
    const ikm = await crypto.subtle.importKey('raw', input, 'HKDF', false, [
      'deriveKey',
    ]);
    const key = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-384',
        salt: header.slice(18, 50),
        info: concatBytes(encode.encode('PQVault/file/v1/stream'), digest),
      },
      ikm,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    let offset = headerLength;
    for (let index = 0; index < 2; index++) {
      expect(view.getUint32(offset)).toBe(index);
      expect(bytes[offset + 4]).toBe(index === 0 ? 1 : 2);
      expect(bytes[offset + 5]).toBe(index);
      const length = view.getUint32(offset + 6);
      const nonce = new Uint8Array(12);
      nonce.set(header.slice(50, 57));
      new DataView(nonce.buffer).setUint32(7, index);
      nonce[11] = index;
      const plaintext = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: nonce,
            tagLength: 128,
            additionalData: concatBytes(
              encode.encode('PQVault/file/v1/record'),
              digest,
              bytes.slice(offset, offset + 10),
            ),
          },
          key,
          bytes.slice(offset + 10, offset + 10 + length),
        ),
      );
      if (index === 0) {
        const metadata = new DataView(plaintext.buffer);
        expect(plaintext[0]).toBe(0);
        expect(metadata.getBigUint64(1)).toBe(17n);
        expect(metadata.getUint16(9)).toBe(
          encode.encode(vector.filename).length,
        );
        expect(
          new TextDecoder('utf-8', { fatal: true }).decode(plaintext.slice(11)),
        ).toBe(vector.filename);
      } else {
        expect(plaintext).toEqual(
          Uint8Array.from({ length: 17 }, (_, i) => (i * 13 + 7) & 255),
        );
      }
      plaintext.fill(0);
      offset += 10 + length;
    }
    expect(offset).toBe(bytes.length);
    input.fill(0);
  });
}

for (const suite of [1, 2]) {
  it(`independently verifies suite ${String(suite)} over exact attached header/content`, () => {
    const vector = fixtures.cases.find(
      (entry) => entry.name === `signature-${String(suite)}`,
    );
    if (!vector?.containerHex) throw new Error('Missing fixture');
    const bytes = hexToBytes(vector.containerHex);
    const view = new DataView(bytes.buffer);
    expect(view.getUint16(10)).toBe(suite);
    expect(view.getBigUint64(65)).toBe(17n);
    const headerLength = view.getUint32(13);
    expect(bytes.length).toBe(headerLength + 17 + 3309);
    const pair = ml_dsa65.keygen(hexToBytes(fixtures.dsaSeed));
    const signer = suite === 1 ? ml_dsa65 : ml_dsa65.prehash(sha512);
    expect(
      signer.verify(bytes.slice(-3309), bytes.slice(0, -3309), pair.publicKey, {
        context: encode.encode('PQVault/signed-file/v1'),
      }),
    ).toBe(true);
    pair.secretKey.fill(0);
  });
}
