import { sha384, sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { copyBytes, MAX_INPUT_BYTES, randomBytes } from '../bytes';
import type { Bytes } from '../bytes';
import { CryptoError } from '../errors';
import type {
  KeyAlgorithm,
  KeyHandle,
  KeyPair,
  PqcProvider,
  SignatureMode,
} from './types';

interface KeyRecord {
  readonly publicBytes: Bytes;
  readonly privateBytes?: Bytes;
  readonly seed?: Bytes;
}

const sizes = {
  'ML-KEM-768': { seed: 64, public: 1184 },
  'ML-DSA-65': { seed: 32, public: 1952 },
} as const;

function algorithmSize(algorithm: KeyAlgorithm) {
  if (!Object.hasOwn(sizes, algorithm)) {
    throw new CryptoError('UNSUPPORTED_ALGORITHM');
  }
  return sizes[algorithm];
}

function signatureProvider(mode: SignatureMode) {
  switch (mode) {
    case 'ML-DSA-65':
      return ml_dsa65;
    case 'HashML-DSA-65-SHA-512':
      return ml_dsa65.prehash(sha512);
    default:
      throw new CryptoError('UNSUPPORTED_ALGORITHM');
  }
}

// Provider exceptions are deliberately replaced at this boundary, never logged
// or attached as causes: an upstream exception may contain input material.
function providerCall<T>(operation: () => T): T {
  try {
    return operation();
  } catch {
    throw new CryptoError('PROVIDER_FAILED');
  }
}

export function createExperimentalNobleProvider(): PqcProvider {
  const keys = new WeakMap<KeyHandle, KeyRecord>();
  const destroyed = new WeakSet<KeyHandle>();

  function record(
    key: KeyHandle,
    algorithm?: KeyAlgorithm,
    kind?: KeyHandle['kind'],
  ): KeyRecord {
    if (destroyed.has(key)) throw new CryptoError('KEY_DESTROYED');
    const stored = keys.get(key);
    if (
      !stored ||
      (algorithm !== undefined && key.algorithm !== algorithm) ||
      (kind !== undefined && key.kind !== kind)
    ) {
      throw new CryptoError('INVALID_KEY');
    }
    return stored;
  }

  function store(
    algorithm: KeyAlgorithm,
    kind: KeyHandle['kind'],
    material: KeyRecord,
  ): KeyHandle {
    const handle = Object.freeze({ algorithm, kind });
    keys.set(handle, material);
    return handle;
  }

  function fromSeed(algorithm: KeyAlgorithm, seedInput: Uint8Array): KeyPair {
    const seed = copyBytes(seedInput, algorithmSize(algorithm).seed);
    try {
      const generated = providerCall(() =>
        algorithm === 'ML-KEM-768'
          ? ml_kem768.keygen(seed)
          : ml_dsa65.keygen(seed),
      );
      return Object.freeze({
        publicKey: store(algorithm, 'public', {
          publicBytes: new Uint8Array(generated.publicKey),
        }),
        privateKey: store(algorithm, 'private', {
          publicBytes: generated.publicKey,
          privateBytes: generated.secretKey,
          seed,
        }),
      });
    } catch (error) {
      seed.fill(0);
      throw error;
    }
  }

  return Object.freeze({
    info: Object.freeze({
      id: '@noble/post-quantum@0.8.0',
      experimental: true,
      independentlyAudited: false,
    }),
    generateKeyPair(algorithm: KeyAlgorithm) {
      const seed = randomBytes(algorithmSize(algorithm).seed);
      try {
        return fromSeed(algorithm, seed);
      } finally {
        seed.fill(0);
      }
    },
    importPrivateSeed: fromSeed,
    importPublicKey(algorithm: KeyAlgorithm, bytes: Uint8Array) {
      const publicBytes = copyBytes(bytes, algorithmSize(algorithm).public);
      if (algorithm === 'ML-KEM-768') {
        providerCall(() => {
          ml_kem768.prepare(publicBytes).clean();
        });
      }
      return store(algorithm, 'public', { publicBytes });
    },
    exportKey(key: KeyHandle) {
      const stored = record(key);
      if (key.kind === 'public') {
        return Object.freeze({
          algorithm: key.algorithm,
          kind: key.kind,
          encoding: 'raw-public',
          bytes: new Uint8Array(stored.publicBytes),
        });
      }
      if (!stored.seed) throw new CryptoError('INVALID_KEY');
      return Object.freeze({
        algorithm: key.algorithm,
        kind: key.kind,
        encoding: 'seed',
        bytes: new Uint8Array(stored.seed),
      });
    },
    fingerprint(key: KeyHandle) {
      const stored = record(key);
      const algorithmId = key.algorithm === 'ML-KEM-768' ? 1 : 2;
      return sha384(
        concatBytes(
          new TextEncoder().encode('PQVault/public-key/v1'),
          Uint8Array.of(0, algorithmId, 0, 1),
          stored.publicBytes,
        ),
      );
    },
    encapsulate(key: KeyHandle) {
      const stored = record(key, 'ML-KEM-768', 'public');
      const output = providerCall(() =>
        ml_kem768.encapsulate(stored.publicBytes),
      );
      return {
        ciphertext: output.cipherText,
        sharedSecret: output.sharedSecret,
      };
    },
    decapsulate(key: KeyHandle, input: Uint8Array) {
      const stored = record(key, 'ML-KEM-768', 'private');
      const ciphertext = copyBytes(input, 1088);
      if (!stored.privateBytes) throw new CryptoError('INVALID_KEY');
      const privateBytes = stored.privateBytes;
      return providerCall(() =>
        ml_kem768.decapsulate(ciphertext, privateBytes),
      );
    },
    sign(
      key: KeyHandle,
      input: Uint8Array,
      contextInput: Uint8Array,
      mode: SignatureMode,
    ) {
      const stored = record(key, 'ML-DSA-65', 'private');
      const signer = signatureProvider(mode);
      const context = copyBytes(contextInput, 0, 255);
      const message = copyBytes(input, 0, MAX_INPUT_BYTES);
      if (!stored.privateBytes) throw new CryptoError('INVALID_KEY');
      const privateBytes = stored.privateBytes;
      try {
        return providerCall(() =>
          signer.sign(message, privateBytes, { context }),
        );
      } finally {
        message.fill(0);
      }
    },
    verify(
      key: KeyHandle,
      input: Uint8Array,
      signatureInput: Uint8Array,
      contextInput: Uint8Array,
      mode: SignatureMode,
    ) {
      const stored = record(key, 'ML-DSA-65', 'public');
      const signer = signatureProvider(mode);
      const signature = copyBytes(signatureInput, 3309);
      const context = copyBytes(contextInput, 0, 255);
      const message = copyBytes(input, 0, MAX_INPUT_BYTES);
      try {
        return providerCall(() =>
          signer.verify(signature, message, stored.publicBytes, { context }),
        );
      } finally {
        message.fill(0);
      }
    },
    destroyKey(key: KeyHandle) {
      const stored = record(key);
      stored.seed?.fill(0);
      stored.privateBytes?.fill(0);
      stored.publicBytes.fill(0);
      keys.delete(key);
      destroyed.add(key);
    },
  });
}
