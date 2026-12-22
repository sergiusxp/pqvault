import { describe, expect, it } from 'vitest';
import {
  createMemorySink,
  encryptVault,
  hashFile,
  inspectVault,
} from './index';

describe('honest verification distinctions', () => {
  it('distinguishes calculated, matching and mismatching hashes with strict expected values', async () => {
    const input = new Blob(['abc']);
    const calculated = await hashFile(input, 'SHA-256');
    expect(calculated.digest).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(calculated.status).toBe('calculated');
    if (!calculated.digest) throw new Error('Missing digest');
    expect((await hashFile(input, 'SHA-256', calculated.digest)).status).toBe(
      'match',
    );
    expect((await hashFile(input, 'SHA-256', '0'.repeat(64))).status).toBe(
      'mismatch',
    );
    await expect(hashFile(input, 'SHA-256', 'bad')).rejects.toThrow();
    for (const algorithm of ['SHA-384', 'SHA-512'] as const) {
      expect((await hashFile(new Blob([]), algorithm)).digest?.length).toBe(
        algorithm === 'SHA-384' ? 96 : 128,
      );
    }
    const controller = new AbortController();
    controller.abort();
    await expect(
      hashFile(input, 'SHA-512', '', { signal: controller.signal }),
    ).rejects.toThrow('OPERATION_CANCELLED');
  });
  it('labels structural validation unauthenticated and rejects trailing/truncated records', async () => {
    const output = createMemorySink();
    await encryptVault(
      new Blob(['hello']),
      '',
      {
        mode: 'password',
        password: Uint8Array.of(42),
        profile: 'argon2id-v19-m64-t3-p1',
      },
      output.sink,
    );
    const blob = output.result();
    expect((await inspectVault(blob)).status).toBe(
      'structure-valid-unauthenticated',
    );
    await expect(inspectVault(blob.slice(0, blob.size - 1))).rejects.toThrow();
    await expect(
      inspectVault(new Blob([blob, Uint8Array.of(0)])),
    ).rejects.toThrow();
  });
});
