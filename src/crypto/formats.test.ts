import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { format, resolveConfig } from 'prettier';
import {
  createExperimentalNobleProvider,
  createMemorySink,
  CryptoError,
  decryptVault,
  encryptVault,
  signFile,
  verifySignedFile,
} from './index';
import type {
  DecryptionCredential,
  EncryptionCredential,
  TransactionalSink,
} from './index';
import { MAX_CHUNK_BYTES } from './bytes';
import { MAX_SIGNED_BYTES } from './formats/common';

const provider = createExperimentalNobleProvider();
const kemSeed = Uint8Array.from({ length: 64 }, (_, index) => index);
const dsaSeed = Uint8Array.from({ length: 32 }, (_, index) => index + 64);
const kem = provider.importPrivateSeed('ML-KEM-768', kemSeed);
const dsa = provider.importPrivateSeed('ML-DSA-65', dsaSeed);
const password = new TextEncoder().encode('PUBLIC synthetic fixture password');
const fixtureUrl = new URL(
  '../../tests/vectors/pqvault-v1.json',
  import.meta.url,
);
const updating = process.env.PQVAULT_UPDATE_FIXTURES === '1';
interface Fixture {
  name: string;
  rngStart: number;
  entropy: string[];
  contentBytes: number;
  filename: string;
  containerSha256: string;
  containerHex?: string;
}
interface Fixtures {
  revision: string;
  kemSeed: string;
  dsaSeed: string;
  passwordUtf8: string;
  entropyRule: string;
  plaintextRule: string;
  cases: Fixture[];
}
const fixtures: Fixtures = updating
  ? {
      revision: 'PQVault experimental v1, 2026-12-22',
      kemSeed: bytesToHex(kemSeed),
      dsaSeed: bytesToHex(dsaSeed),
      passwordUtf8: new TextDecoder().decode(password),
      entropyRule:
        'TEST ONLY: getRandomValues bytes are successive counter++ modulo256 starting at rngStart; captured call buffers are entropy.',
      plaintextRule:
        'Byte at offset i is (i * 13 + 7) modulo256. Small cases store full container hex; large cases store exact-output SHA-256 and reproduce full bytes by running this test generator.',
      cases: [],
    }
  : (JSON.parse(readFileSync(fixtureUrl, 'utf8')) as Fixtures);

function content(length: number) {
  return Uint8Array.from({ length }, (_, index) => (index * 13 + 7) & 255);
}
function deterministicEntropy(start: number): string[] {
  const captured: string[] = [];
  let counter = start;
  vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => {
    if (!(array instanceof Uint8Array))
      throw new Error('Unexpected random buffer');
    for (let index = 0; index < array.length; index++)
      array[index] = counter++ & 255;
    captured.push(bytesToHex(array));
    return array;
  });
  return captured;
}
async function bytes(blob: Blob): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await blob.arrayBuffer());
}
function view(array: Uint8Array<ArrayBuffer>) {
  return new DataView(array.buffer, array.byteOffset, array.byteLength);
}
function records(array: Uint8Array<ArrayBuffer>) {
  const result: Uint8Array<ArrayBuffer>[] = [];
  let offset = view(array).getUint32(10);
  while (offset < array.length) {
    const length = view(array).getUint32(offset + 6) + 10;
    result.push(array.slice(offset, offset + length));
    offset += length;
  }
  return result;
}
function failureSink() {
  return {
    write: vi.fn<TransactionalSink['write']>(() => Promise.resolve()),
    commit: vi.fn<TransactionalSink['commit']>(() => Promise.resolve()),
    abort: vi.fn<TransactionalSink['abort']>(() => Promise.resolve()),
  };
}
async function encrypted(
  input: Blob,
  name = 'file.bin',
  credential: EncryptionCredential = {
    mode: 'kem',
    provider,
    key: kem.publicKey,
  },
) {
  const output = createMemorySink();
  await encryptVault(input, name, credential, output.sink);
  return output.result();
}

afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(async () => {
  try {
    if (updating)
      writeFileSync(
        fixtureUrl,
        await format(JSON.stringify(fixtures), {
          ...(await resolveConfig(fixtureUrl)),
          parser: 'json',
        }),
      );
  } finally {
    for (const key of [
      kem.publicKey,
      kem.privateKey,
      dsa.publicKey,
      dsa.privateKey,
    ])
      provider.destroyKey(key);
  }
});

describe('Experimental deterministic encrypted-container vectors', () => {
  const sizes = [
    0,
    1,
    17,
    MAX_CHUNK_BYTES - 1,
    MAX_CHUNK_BYTES,
    MAX_CHUNK_BYTES + 1,
  ];
  for (const [modeIndex, mode] of ['kem', 'password'].entries()) {
    for (const [sizeIndex, length] of sizes.entries()) {
      it(`${mode} size=${String(length)} authenticates the complete file before releasing plaintext`, async () => {
        const name = sizeIndex === 2 ? 'chiavi-🔐-файл.bin' : 'file.bin';
        const source = content(length);
        const start = 17 + (modeIndex * sizes.length + sizeIndex) * 1009;
        const entropy = deterministicEntropy(start);
        const credential: EncryptionCredential =
          mode === 'kem'
            ? { mode: 'kem', provider, key: kem.publicKey }
            : { mode: 'password', password, profile: 'argon2id-v19-m64-t3-p1' };
        const blob = await encrypted(new Blob([source]), name, credential);
        const encoded = await bytes(blob);
        const vector: Fixture = {
          name: `${mode}-${String(length)}`,
          rngStart: start,
          entropy: [...entropy],
          contentBytes: length,
          filename: name,
          containerSha256: createHash('sha256').update(encoded).digest('hex'),
          ...(length <= 17 ? { containerHex: bytesToHex(encoded) } : {}),
        };
        if (updating) fixtures.cases.push(vector);
        else
          expect(vector).toEqual(
            fixtures.cases.find((entry) => entry.name === vector.name),
          );
        let authenticated = false;
        const output = createMemorySink();
        const sink: TransactionalSink = {
          ...output.sink,
          write(chunk) {
            expect(authenticated).toBe(true);
            expect(chunk.length).toBeLessThanOrEqual(MAX_CHUNK_BYTES);
            return output.sink.write(chunk);
          },
        };
        const reading: DecryptionCredential =
          mode === 'kem'
            ? { mode: 'kem', provider, key: kem.privateKey }
            : { mode: 'password', password };
        expect(
          await decryptVault(blob, reading, sink, {
            onAuthenticated(metadata) {
              expect(metadata).toEqual({ filename: name, size: length });
              authenticated = true;
            },
          }),
        ).toEqual({ filename: name, size: length });
        expect(await bytes(output.result())).toEqual(source);
      }, 30_000);
    }
  }
});

describe('Encrypted framing failures never release plaintext', () => {
  it('rejects truncation, corruption, reordering, duplication, extra records and modified headers', async () => {
    const encoded = await bytes(
      await encrypted(new Blob([content(MAX_CHUNK_BYTES + 5)])),
    );
    const header = encoded.slice(0, view(encoded).getUint32(10));
    const [meta, first, final] = records(encoded);
    if (!meta || !first || !final) throw new Error('Missing test record');
    const changed = (offset: number) => {
      const copy = encoded.slice();
      copy[offset] = (copy[offset] ?? 0) ^ 1;
      return new Blob([copy]);
    };
    const mutations = [
      new Blob([encoded.subarray(0, 7)]),
      new Blob([encoded.subarray(0, encoded.length - 1)]),
      new Blob([header, meta, final, first]),
      new Blob([header, meta, first, first, final]),
      new Blob([header, meta, first]),
      new Blob([encoded, Uint8Array.of(0)]),
      new Blob([header, meta, meta, first, final]),
      changed(18),
      changed(50),
      changed(header.length + 4),
      changed(encoded.length - 1),
      changed(header.length + meta.length + 5),
      changed(header.length + meta.length + 6),
    ];
    for (const blob of mutations) {
      const sink = failureSink();
      const authenticated = vi.fn();
      await expect(
        decryptVault(
          blob,
          { mode: 'kem', provider, key: kem.privateKey },
          sink,
          { onAuthenticated: authenticated },
        ),
      ).rejects.toBeInstanceOf(CryptoError);
      expect(sink.write).not.toHaveBeenCalled();
      expect(sink.commit).not.toHaveBeenCalled();
      expect(authenticated).not.toHaveBeenCalled();
      expect(sink.abort).toHaveBeenCalledOnce();
    }
  });

  it('rejects wrong credentials and out-of-policy KDF costs without fallback', async () => {
    const base = await encrypted(new Blob([content(1)]), 'x', {
      mode: 'password',
      password,
      profile: 'argon2id-v19-m64-t3-p1',
    });
    const wrong = failureSink();
    await expect(
      decryptVault(
        base,
        { mode: 'password', password: new TextEncoder().encode('wrong') },
        wrong,
      ),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    expect(wrong.write).not.toHaveBeenCalled();
    const raw = await bytes(base);
    view(raw).setUint32(65, 0xffffffff);
    await expect(
      decryptVault(
        new Blob([raw]),
        { mode: 'password', password },
        failureSink(),
      ),
    ).rejects.toThrow('RESOURCE_LIMIT');
    const kemBlob = await encrypted(new Blob([content(1)]));
    const other = provider.importPrivateSeed(
      'ML-KEM-768',
      new Uint8Array(64).fill(42),
    );
    const sink = failureSink();
    await expect(
      decryptVault(
        kemBlob,
        { mode: 'kem', provider, key: other.privateKey },
        sink,
      ),
    ).rejects.toThrow('AUTHENTICATION_FAILED');
    expect(sink.write).not.toHaveBeenCalled();
    provider.destroyKey(other.publicKey);
    provider.destroyKey(other.privateKey);
  }, 30_000);

  it('rejects unsupported version and fuzz-style byte inputs with bounded parsing', async () => {
    const raw = await bytes(await encrypted(new Blob([])));
    view(raw).setUint16(8, 2);
    await expect(
      decryptVault(
        new Blob([raw]),
        { mode: 'kem', provider, key: kem.privateKey },
        failureSink(),
      ),
    ).rejects.toThrow('UNSUPPORTED_VERSION');
    for (let seed = 0; seed < 100; seed++) {
      const malformed = content(seed * 19);
      const sink = failureSink();
      await expect(
        decryptVault(
          new Blob([malformed]),
          { mode: 'kem', provider, key: kem.privateKey },
          sink,
        ),
      ).rejects.toBeInstanceOf(CryptoError);
      expect(sink.write).not.toHaveBeenCalled();
      expect(sink.commit).not.toHaveBeenCalled();
    }
    const valid = await bytes(await encrypted(new Blob([])));
    for (let offset = 0; offset < 96; offset++) {
      const changed = valid.slice();
      changed[offset] = (changed[offset] ?? 0) ^ 0x80;
      const sink = failureSink();
      await expect(
        decryptVault(
          new Blob([changed]),
          { mode: 'kem', provider, key: kem.privateKey },
          sink,
        ),
      ).rejects.toBeInstanceOf(CryptoError);
      expect(sink.write).not.toHaveBeenCalled();
      expect(sink.commit).not.toHaveBeenCalled();
    }
  });

  it('aborts on cancellation in either pass and on output failure; commit is the cancellation boundary', async () => {
    const blob = await encrypted(new Blob([content(MAX_CHUNK_BYTES + 1)]));
    for (const phase of ['authenticating', 'decrypting'] as const) {
      const controller = new AbortController();
      const sink = failureSink();
      await expect(
        decryptVault(
          blob,
          { mode: 'kem', provider, key: kem.privateKey },
          sink,
          {
            signal: controller.signal,
            onProgress(value) {
              if (value.phase === phase) controller.abort();
            },
          },
        ),
      ).rejects.toThrow('OPERATION_CANCELLED');
      expect(sink.write).not.toHaveBeenCalled();
      expect(sink.commit).not.toHaveBeenCalled();
      expect(sink.abort).toHaveBeenCalledOnce();
      const lateController = new AbortController();
      const staged = createMemorySink();
      await expect(
        decryptVault(
          blob,
          { mode: 'kem', provider, key: kem.privateKey },
          {
            ...staged.sink,
            async write(chunk) {
              await staged.sink.write(chunk);
              lateController.abort();
            },
          },
          { signal: lateController.signal },
        ),
      ).rejects.toThrow('OPERATION_CANCELLED');
      expect(() => staged.result()).toThrow('OUTPUT_FAILED');
    }
    const sink = failureSink();
    sink.write.mockRejectedValueOnce(new Error('synthetic output failure'));
    await expect(
      decryptVault(blob, { mode: 'kem', provider, key: kem.privateKey }, sink),
    ).rejects.toThrow('OUTPUT_FAILED');
    expect(sink.abort).toHaveBeenCalledOnce();
    const controller = new AbortController();
    const committed = failureSink();
    committed.commit.mockImplementation(() => {
      controller.abort();
      return Promise.resolve();
    });
    await expect(
      decryptVault(
        blob,
        { mode: 'kem', provider, key: kem.privateKey },
        committed,
        { signal: controller.signal },
      ),
    ).resolves.toMatchObject({ size: MAX_CHUNK_BYTES + 1 });
    expect(committed.abort).not.toHaveBeenCalled();
  });
});

describe('Signed attached-content format', () => {
  for (const suite of [1, 2] as const) {
    it(`suite ${String(suite)} deterministic transcript, trusted key, exact EOF and tampering`, async () => {
      const start = suite * 2017;
      const entropy = deterministicEntropy(start);
      const output = createMemorySink();
      await signFile(
        new Blob([content(17)]),
        'chiavi-🔐-файл.bin',
        provider,
        dsa.privateKey,
        suite,
        output.sink,
      );
      const raw = await bytes(output.result());
      const vector: Fixture = {
        name: `signature-${String(suite)}`,
        rngStart: start,
        entropy: [...entropy],
        contentBytes: 17,
        filename: 'chiavi-🔐-файл.bin',
        containerSha256: createHash('sha256').update(raw).digest('hex'),
        containerHex: bytesToHex(raw),
      };
      if (updating) fixtures.cases.push(vector);
      else
        expect(vector).toEqual(
          fixtures.cases.find((entry) => entry.name === vector.name),
        );
      const plaintext = createMemorySink();
      let authenticated = false;
      await verifySignedFile(
        output.result(),
        provider,
        dsa.publicKey,
        {
          ...plaintext.sink,
          write(chunk) {
            expect(authenticated).toBe(true);
            return plaintext.sink.write(chunk);
          },
        },
        {
          onAuthenticated() {
            authenticated = true;
          },
        },
      );
      expect(await bytes(plaintext.result())).toEqual(content(17));
      for (const offset of [17, 77, raw.length - 3310, raw.length - 1]) {
        const changed = raw.slice();
        changed[offset] = (changed[offset] ?? 0) ^ 1;
        const sink = failureSink();
        await expect(
          verifySignedFile(new Blob([changed]), provider, dsa.publicKey, sink),
        ).rejects.toBeInstanceOf(CryptoError);
        expect(sink.write).not.toHaveBeenCalled();
        expect(sink.commit).not.toHaveBeenCalled();
      }
      const invalidName = raw.slice();
      invalidName[77] = 0xff;
      await expect(
        verifySignedFile(
          new Blob([invalidName]),
          provider,
          dsa.publicKey,
          failureSink(),
        ),
      ).rejects.toThrow('INVALID_CONTAINER');
      await expect(
        verifySignedFile(
          new Blob([raw, Uint8Array.of(0)]),
          provider,
          dsa.publicKey,
          failureSink(),
        ),
      ).rejects.toThrow('INVALID_CONTAINER');
      const other = provider.importPrivateSeed(
        'ML-DSA-65',
        new Uint8Array(32).fill(8),
      );
      await expect(
        verifySignedFile(
          output.result(),
          provider,
          other.publicKey,
          failureSink(),
        ),
      ).rejects.toThrow('INVALID_SIGNATURE');
      provider.destroyKey(other.publicKey);
      provider.destroyKey(other.privateKey);
    });
  }

  it('rejects over-cap declared content before allocating a transcript and invalid Unicode names', async () => {
    const output = createMemorySink();
    await signFile(new Blob([]), '', provider, dsa.privateKey, 2, output.sink);
    const raw = await bytes(output.result());
    view(raw).setBigUint64(65, BigInt(MAX_SIGNED_BYTES));
    await expect(
      verifySignedFile(new Blob([raw]), provider, dsa.publicKey, failureSink()),
    ).rejects.toThrow('RESOURCE_LIMIT');
    await expect(
      encryptVault(
        new Blob([]),
        '\ud800',
        { mode: 'kem', provider, key: kem.publicKey },
        failureSink(),
      ),
    ).rejects.toThrow('INVALID_INPUT');
    await expect(
      encryptVault(
        new Blob([]),
        '🔐'.repeat(64),
        { mode: 'kem', provider, key: kem.publicKey },
        failureSink(),
      ),
    ).rejects.toThrow('INVALID_INPUT');
  });

  it('accepts exactly 64 MiB total signed output and rejects one additional content byte before writing', async () => {
    const block = new Blob([new Uint8Array(MAX_CHUNK_BYTES)]);
    const size = MAX_SIGNED_BYTES - 77 - 3309;
    const source = new Blob([
      ...Array.from({ length: 63 }, () => block),
      block.slice(0, size - 63 * MAX_CHUNK_BYTES),
    ]);
    let written = 0;
    const sink = failureSink();
    sink.write.mockImplementation((chunk: Uint8Array) => {
      written += chunk.length;
      return Promise.resolve();
    });
    await signFile(source, '', provider, dsa.privateKey, 2, sink);
    expect(written).toBe(MAX_SIGNED_BYTES);
    expect(sink.commit).toHaveBeenCalledOnce();
    const overCap = failureSink();
    await expect(
      signFile(
        new Blob([source, Uint8Array.of(0)]),
        '',
        provider,
        dsa.privateKey,
        2,
        overCap,
      ),
    ).rejects.toThrow('RESOURCE_LIMIT');
    expect(overCap.write).not.toHaveBeenCalled();
  }, 30_000);

  it('enforces the actual memory-sink byte cap and keeps aborted output inaccessible', async () => {
    const output = createMemorySink();
    const block = new Uint8Array(MAX_CHUNK_BYTES);
    for (let index = 0; index < 64; index++) await output.sink.write(block);
    await expect(output.sink.write(Uint8Array.of(0))).rejects.toThrow(
      'RESOURCE_LIMIT',
    );
    expect(() => output.result()).toThrow('OUTPUT_FAILED');
    await output.sink.abort();
    expect(() => output.result()).toThrow('OUTPUT_FAILED');
    const committed = createMemorySink();
    await committed.sink.commit({ filename: '', size: 0 });
    await expect(committed.sink.abort()).rejects.toThrow('OUTPUT_FAILED');
    expect(committed.result().size).toBe(0);
  });
});

it('published small encrypted fixtures expose exact bytes, not a purported independent certification', () => {
  if (!updating) {
    expect(existsSync(fixtureUrl)).toBe(true);
    expect(fixtures.cases).toHaveLength(14);
    for (const entry of fixtures.cases.filter((item) => item.containerHex)) {
      expect(
        createHash('sha256')
          .update(hexToBytes(entry.containerHex ?? ''))
          .digest('hex'),
      ).toBe(entry.containerSha256);
    }
  }
});
