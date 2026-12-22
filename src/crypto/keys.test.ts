import { describe, expect, it } from 'vitest';
import {
  createExperimentalNobleProvider,
  exportKeyContainer,
  importKeyContainer,
} from './index';

const password = new TextEncoder().encode('PUBLIC synthetic recovery password');
describe('protected key container recovery', () => {
  for (const algorithm of ['ML-KEM-768', 'ML-DSA-65'] as const) {
    it(`recovers ${algorithm} after destroying original handles`, async () => {
      const provider = createExperimentalNobleProvider();
      const original = provider.generateKeyPair(algorithm);
      const expected = provider.exportKey(original.publicKey).bytes;
      const pub = await exportKeyContainer(provider, original.publicKey);
      const protectedKey = await exportKeyContainer(
        provider,
        original.privateKey,
        { password, profile: 'argon2id-v19-m64-t3-p1' },
      );
      const second = await exportKeyContainer(provider, original.privateKey, {
        password,
        profile: 'argon2id-v19-m64-t3-p1',
      });
      expect(new Uint8Array(await protectedKey.arrayBuffer())).not.toEqual(
        new Uint8Array(await second.arrayBuffer()),
      );
      provider.destroyKey(original.publicKey);
      provider.destroyKey(original.privateKey);
      const imported = await importKeyContainer(
        provider,
        protectedKey,
        password,
      );
      const [publicKey, privateKey] = imported;
      const [publicOnly] = await importKeyContainer(provider, pub);
      if (!publicKey || !privateKey || !publicOnly)
        throw new Error('Missing recovered keys');
      expect(provider.exportKey(publicKey).bytes).toEqual(expected);
      expect(provider.exportKey(publicOnly).bytes).toEqual(expected);
      if (algorithm === 'ML-KEM-768') {
        const encapsulated = provider.encapsulate(publicKey);
        expect(
          provider.decapsulate(privateKey, encapsulated.ciphertext),
        ).toEqual(encapsulated.sharedSecret);
      } else {
        const message = Uint8Array.of(1, 2, 3),
          context = new Uint8Array();
        expect(
          provider.verify(
            publicKey,
            message,
            provider.sign(privateKey, message, context, 'ML-DSA-65'),
            context,
            'ML-DSA-65',
          ),
        ).toBe(true);
      }
      await expect(
        importKeyContainer(provider, protectedKey, Uint8Array.of(42)),
      ).rejects.toMatchObject({ code: 'AUTHENTICATION_FAILED' });
      const corrupted = new Uint8Array(await protectedKey.arrayBuffer());
      corrupted[corrupted.length - 1] = (corrupted.at(-1) ?? 0) ^ 1;
      await expect(
        importKeyContainer(provider, new Blob([corrupted]), password),
      ).rejects.toMatchObject({ code: 'AUTHENTICATION_FAILED' });
      for (const offset of [0, 8, 14, 16, 17, 18, 20, 21, 30]) {
        const bytes = new Uint8Array(await protectedKey.arrayBuffer());
        bytes[offset] = 255;
        await expect(
          importKeyContainer(provider, new Blob([bytes]), password),
        ).rejects.toThrow();
      }
      await expect(
        importKeyContainer(
          provider,
          new Blob([protectedKey, Uint8Array.of(0)]),
          password,
        ),
      ).rejects.toThrow();
      await expect(exportKeyContainer(provider, privateKey)).rejects.toThrow();
      const controller = new AbortController();
      controller.abort();
      await expect(
        importKeyContainer(provider, protectedKey, password, controller.signal),
      ).rejects.toMatchObject({ code: 'OPERATION_CANCELLED' });
    });
  }
});
