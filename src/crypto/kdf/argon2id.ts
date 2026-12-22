import { argon2idAsync } from '@noble/hashes/argon2.js';
import { copyBytes, randomBytes } from '../bytes';
import type { Bytes } from '../bytes';
import { checkCancelled, CryptoError } from '../errors';

export const ARGON2_PROFILES = Object.freeze({
  'argon2id-v19-m64-t3-p1': Object.freeze({ m: 65536, t: 3, p: 1 }),
  'argon2id-v19-m128-t3-p1': Object.freeze({ m: 131072, t: 3, p: 1 }),
  'argon2id-v19-m256-t3-p1': Object.freeze({ m: 262144, t: 3, p: 1 }),
});

export type Argon2Profile = keyof typeof ARGON2_PROFILES;
let busy = false;

export function createArgon2Salt(): Bytes {
  return randomBytes(16);
}

export async function deriveArgon2id(
  passwordInput: Uint8Array,
  saltInput: Uint8Array,
  profileId: Argon2Profile,
  signal?: AbortSignal,
): Promise<Bytes> {
  checkCancelled(signal);
  if (!Object.hasOwn(ARGON2_PROFILES, profileId)) {
    throw new CryptoError('RESOURCE_LIMIT');
  }
  if (busy) throw new CryptoError('RESOURCE_LIMIT');
  const salt = copyBytes(saltInput, 16);
  const password = copyBytes(passwordInput, 1, 1024);
  const profile = ARGON2_PROFILES[profileId];
  busy = true;
  try {
    const output = await argon2idAsync(password, salt, {
      ...profile,
      version: 0x13,
      dkLen: 32,
      maxmem: 256 * 1024 * 1024,
      asyncTick: 10,
      onProgress: () => {
        checkCancelled(signal);
      },
    });
    if (signal?.aborted) {
      output.fill(0);
      throw new CryptoError('OPERATION_CANCELLED');
    }
    return output;
  } finally {
    password.fill(0);
    busy = false;
  }
}

export async function benchmarkArgon2Profiles(
  profiles: readonly Argon2Profile[],
  signal?: AbortSignal,
): Promise<ReadonlyArray<{ profile: Argon2Profile; milliseconds: number }>> {
  if (profiles.length < 1 || profiles.length > 3) {
    throw new CryptoError('INVALID_INPUT');
  }
  const results: Array<{ profile: Argon2Profile; milliseconds: number }> = [];
  const password = randomBytes(32);
  try {
    for (const profile of profiles) {
      checkCancelled(signal);
      const start = performance.now();
      const output = await deriveArgon2id(
        password,
        createArgon2Salt(),
        profile,
        signal,
      );
      output.fill(0);
      results.push({ profile, milliseconds: performance.now() - start });
    }
    return results;
  } finally {
    password.fill(0);
  }
}
