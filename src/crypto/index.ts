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
export { encryptVault, decryptVault, inspectVault } from './formats/vault';
export { hashFile } from './verification';
export type { VerificationReport } from './verification';
export type {
  EncryptionCredential,
  DecryptionCredential,
} from './formats/vault';
export { signFile, verifySignedFile } from './formats/signed';
export type { SignatureSuite } from './formats/signed';
export { exportKeyContainer, importKeyContainer } from './formats/keys';
export type { KeyProtection } from './formats/keys';
export { createMemorySink } from './formats/common';
export type {
  FileMetadata,
  OperationOptions,
  OperationProgress,
  TransactionalSink,
} from './formats/common';
