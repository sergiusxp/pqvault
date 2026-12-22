import type { Bytes } from '../bytes';

export type KeyAlgorithm = 'ML-KEM-768' | 'ML-DSA-65';
export type KeyKind = 'public' | 'private';
export type SignatureMode = 'ML-DSA-65' | 'HashML-DSA-65-SHA-512';

export interface KeyHandle {
  readonly algorithm: KeyAlgorithm;
  readonly kind: KeyKind;
}

export interface KeyPair {
  readonly publicKey: KeyHandle;
  readonly privateKey: KeyHandle;
}

export interface RawKeyExport {
  readonly algorithm: KeyAlgorithm;
  readonly kind: KeyKind;
  readonly encoding: 'raw-public' | 'seed';
  readonly bytes: Bytes;
}

export interface PqcProvider {
  readonly info: {
    readonly id: string;
    readonly experimental: true;
    readonly independentlyAudited: false;
  };
  generateKeyPair(algorithm: KeyAlgorithm): KeyPair;
  importPublicKey(algorithm: KeyAlgorithm, bytes: Uint8Array): KeyHandle;
  importPrivateSeed(algorithm: KeyAlgorithm, seed: Uint8Array): KeyPair;
  exportKey(key: KeyHandle): RawKeyExport;
  fingerprint(key: KeyHandle): Bytes;
  encapsulate(key: KeyHandle): { ciphertext: Bytes; sharedSecret: Bytes };
  decapsulate(key: KeyHandle, ciphertext: Uint8Array): Bytes;
  sign(
    key: KeyHandle,
    message: Uint8Array,
    context: Uint8Array,
    mode: SignatureMode,
  ): Bytes;
  verify(
    key: KeyHandle,
    message: Uint8Array,
    signature: Uint8Array,
    context: Uint8Array,
    mode: SignatureMode,
  ): boolean;
  destroyKey(key: KeyHandle): void;
}
