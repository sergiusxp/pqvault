export { CryptoError } from './errors';
export type { CryptoErrorCode } from './errors';
export { createExperimentalNobleProvider } from './providers/noble';
export type {
  KeyAlgorithm,
  KeyHandle,
  KeyPair,
  PqcProvider,
  RawKeyExport,
  SignatureMode,
} from './providers/types';
export {
  importAes256Key,
  encryptAesGcm,
  decryptAesGcm,
} from './symmetric/aes-gcm';
export { hkdfSha384, deriveOperationKey } from './kdf/hkdf';
export {
  ARGON2_PROFILES,
  createArgon2Salt,
  deriveArgon2id,
  benchmarkArgon2Profiles,
} from './kdf/argon2id';
export type { Argon2Profile } from './kdf/argon2id';
export { createIncrementalHash, hashChunks } from './hashing/sha2';
export type { HashAlgorithm } from './hashing/sha2';
