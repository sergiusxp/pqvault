import { describe, expect, it } from 'vitest';
import {
  CryptoError,
  createExperimentalNobleProvider,
  createMemorySink,
  encryptVault,
  exportKeyContainer,
  importKeyContainer,
  inspectVault,
  signFile,
  verifySignedFile,
} from './index';

describe('bounded deterministic malformed-input corpus', () => {
  it('rejects 384 truncated encrypted, key and signed inputs without committing output', async () => {
    const provider = createExperimentalNobleProvider();
    const kem = provider.importPrivateSeed('ML-KEM-768', new Uint8Array(64));
    const dsa = provider.importPrivateSeed('ML-DSA-65', new Uint8Array(32));
    try {
      const vault = createMemorySink(),
        signed = createMemorySink();
      await encryptVault(
        new Blob(['synthetic']),
        'test.txt',
        { mode: 'kem', provider, key: kem.publicKey },
        vault.sink,
      );
      await signFile(
        new Blob(['synthetic']),
        'test.txt',
        provider,
        dsa.privateKey,
        2,
        signed.sink,
      );
      const key = await exportKeyContainer(provider, kem.publicKey);
      const encrypted = vault.result(),
        signature = signed.result();
      expect((await inspectVault(encrypted)).status).toBe(
        'structure-valid-unauthenticated',
      );
      for (let index = 0; index < 128; index++) {
        await expect(
          inspectVault(
            encrypted.slice(0, Math.floor((index * encrypted.size) / 128)),
          ),
        ).rejects.toBeInstanceOf(CryptoError);
        await expect(
          importKeyContainer(
            provider,
            key.slice(0, Math.floor((index * key.size) / 128)),
          ),
        ).rejects.toBeInstanceOf(CryptoError);
        const output = createMemorySink();
        await expect(
          verifySignedFile(
            signature.slice(0, Math.floor((index * signature.size) / 128)),
            provider,
            dsa.publicKey,
            output.sink,
          ),
        ).rejects.toBeInstanceOf(CryptoError);
        expect(() => output.result()).toThrow();
      }
      const bytes = new Uint8Array(await encrypted.arrayBuffer());
      for (let highByte = 1; highByte <= 32; highByte++) {
        const changed = bytes.slice();
        changed[10] = highByte;
        await expect(inspectVault(new Blob([changed]))).rejects.toBeInstanceOf(
          CryptoError,
        );
      }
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
});
