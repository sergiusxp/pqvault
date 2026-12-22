import { sha384 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { copyBytes, MAX_CHUNK_BYTES, randomBytes } from '../bytes';
import type { Bytes } from '../bytes';
import { checkCancelled, CryptoError } from '../errors';
import {
  ARGON2_PROFILES,
  createArgon2Salt,
  deriveArgon2id,
} from '../kdf/argon2id';
import type { Argon2Profile } from '../kdf/argon2id';
import { deriveOperationKey } from '../kdf/hkdf';
import type { KeyHandle, PqcProvider } from '../providers/types';
import {
  commitOutput,
  decodeName,
  encodeName,
  encoder,
  MAX_CONTAINER_BYTES,
  MAX_FILE_BYTES,
  MAX_HEADER_BYTES,
  progress,
  readRange,
  Reader,
  requireEqual,
  snapshot,
  transaction,
  wipe,
  writeOutput,
  Writer,
} from './common';
import type {
  FileMetadata,
  OperationOptions,
  TransactionalSink,
} from './common';
import { createRecordCipher, parseRecordPrefix, recordPrefix } from './stream';

const magic = encoder.encode('PQVAULT\0');
type Password = { readonly mode: 'password'; readonly password: Uint8Array };
type Kem = {
  readonly mode: 'kem';
  readonly provider: PqcProvider;
  readonly key: KeyHandle;
};
export type EncryptionCredential =
  (Password & { readonly profile: Argon2Profile }) | Kem;
export type DecryptionCredential = Password | Kem;

function profileParameters(profile: Argon2Profile, salt: Bytes): Bytes {
  if (!Object.hasOwn(ARGON2_PROFILES, profile))
    throw new CryptoError('RESOURCE_LIMIT');
  const params = ARGON2_PROFILES[profile];
  return new Writer(30)
    .u8(19)
    .u32(params.m)
    .u32(params.t)
    .u32(params.p)
    .u8(16)
    .put(salt)
    .finish();
}

function parsePasswordParameters(bytes: Bytes): {
  profile: Argon2Profile;
  salt: Bytes;
} {
  const reader = new Reader(bytes);
  if (reader.u8() !== 19) throw new CryptoError('UNSUPPORTED_VERSION');
  const m = reader.u32(),
    t = reader.u32(),
    p = reader.u32();
  if (reader.u8() !== 16) throw new CryptoError('INVALID_CONTAINER');
  const salt = reader.take(16);
  reader.end();
  for (const profile of Object.keys(ARGON2_PROFILES) as Argon2Profile[]) {
    const params = ARGON2_PROFILES[profile];
    if (m === params.m && t === params.t && p === params.p)
      return { profile, salt };
  }
  throw new CryptoError('RESOURCE_LIMIT');
}

async function readHeader(source: Blob, options: OperationOptions) {
  const start = new Reader(await readRange(source, 0, 14, options.signal));
  requireEqual(start.take(8), magic);
  if (start.u16() !== 1) throw new CryptoError('UNSUPPORTED_VERSION');
  const length = start.u32();
  if (length < 66 || length > MAX_HEADER_BYTES)
    throw new CryptoError('INVALID_CONTAINER');
  const bytes = await readRange(source, 0, length, options.signal);
  const reader = new Reader(bytes);
  reader.take(14);
  const mode = reader.u8();
  if (![1, 2].includes(mode) || reader.u16() !== mode || reader.u8() !== 0) {
    throw new CryptoError('INVALID_CONTAINER');
  }
  const salt = reader.take(32),
    noncePrefix = reader.take(7);
  if (reader.u32() !== MAX_CHUNK_BYTES)
    throw new CryptoError('INVALID_CONTAINER');
  const kdf = reader.u8(),
    parameterLength = reader.u16();
  if (
    kdf !== (mode === 1 ? 0 : 1) ||
    parameterLength !== (mode === 1 ? 0 : 30)
  ) {
    throw new CryptoError('INVALID_CONTAINER');
  }
  const password =
    mode === 2
      ? parsePasswordParameters(reader.take(parameterLength))
      : undefined;
  if (reader.u16() !== (mode === 1 ? 1088 : 0))
    throw new CryptoError('INVALID_CONTAINER');
  const encapsulation = reader.take(mode === 1 ? 1088 : 0);
  reader.end();
  return {
    bytes,
    mode,
    salt,
    noncePrefix,
    password,
    encapsulation,
    digest: sha384(bytes),
  };
}

type Header = Awaited<ReturnType<typeof readHeader>>;

export async function inspectVault(
  input: Blob,
  options: OperationOptions = {},
) {
  const source = snapshot(input, MAX_CONTAINER_BYTES);
  const header = await readHeader(source, options);
  let offset = header.bytes.length,
    index = 0;
  for (;;) {
    const fields = parseRecordPrefix(
      await readRange(source, offset, 10, options.signal),
    );
    if (
      fields.index !== index ||
      fields.type !== (index === 0 ? 1 : 2) ||
      (index === 0 &&
        (fields.last || fields.length < 27 || fields.length > 282)) ||
      (index > 0 && !fields.last && fields.length !== MAX_CHUNK_BYTES + 16) ||
      index > 1024
    )
      throw new CryptoError('INVALID_CONTAINER');
    offset += 10 + fields.length;
    if (offset > source.size) throw new CryptoError('INVALID_CONTAINER');
    progress(options, 'authenticating', offset, source.size);
    if (fields.last) break;
    index++;
  }
  if (offset !== source.size || index === 0)
    throw new CryptoError('INVALID_CONTAINER');
  return {
    version: 1 as const,
    kind: 'structure' as const,
    status: 'structure-valid-unauthenticated' as const,
    algorithm:
      header.mode === 1
        ? 'ML-KEM-768/HKDF-SHA-384/AES-256-GCM'
        : 'Argon2id/HKDF-SHA-384/AES-256-GCM',
    size: source.size,
  };
}

async function deriveReadKey(
  header: Header,
  credential: DecryptionCredential,
  password: Bytes | undefined,
  options: OperationOptions,
) {
  progress(options, 'deriving', 0, 1);
  let input: Bytes | undefined;
  try {
    if (
      header.mode === 2 &&
      credential.mode === 'password' &&
      password &&
      header.password
    ) {
      input = await deriveArgon2id(
        password,
        header.password.salt,
        header.password.profile,
        options.signal,
      );
    } else if (header.mode === 1 && credential.mode === 'kem') {
      input = credential.provider.decapsulate(
        credential.key,
        header.encapsulation,
      );
    } else {
      throw new CryptoError('INVALID_KEY');
    }
    const key = await deriveOperationKey(
      input,
      header.salt,
      'file-stream-v1',
      header.digest,
    );
    if (options.signal?.aborted) {
      wipe(key);
      checkCancelled(options.signal);
    }
    return key;
  } finally {
    wipe(input);
  }
}

function contentRecords(size: number): number {
  return Math.max(1, Math.ceil(size / MAX_CHUNK_BYTES));
}

async function readPass(
  source: Blob,
  header: Header,
  key: Bytes,
  options: OperationOptions,
  sink?: TransactionalSink,
): Promise<FileMetadata> {
  const cipher = await createRecordCipher(
    key,
    header.noncePrefix,
    header.digest,
    'decrypt',
  );
  let offset = header.bytes.length;
  let metadata: FileMetadata | undefined;
  const phase = sink ? 'decrypting' : 'authenticating';
  try {
    for (let index = 0; ; index++) {
      progress(options, phase, offset, source.size);
      const prefix = await readRange(source, offset, 10, options.signal);
      const fields = parseRecordPrefix(prefix);
      const count = metadata ? contentRecords(metadata.size) : 0;
      if (
        fields.index !== index ||
        fields.type !== (index === 0 ? 1 : 2) ||
        (index === 0 && (fields.length < 27 || fields.length > 282)) ||
        fields.last !== (index > 0 && index === count) ||
        (index > 0 &&
          fields.length !==
            Math.min(
              MAX_CHUNK_BYTES,
              metadata ? metadata.size - (index - 1) * MAX_CHUNK_BYTES : 0,
            ) +
              16)
      ) {
        throw new CryptoError('INVALID_CONTAINER');
      }
      const ciphertext = await readRange(
        source,
        offset + 10,
        fields.length,
        options.signal,
      );
      const plaintext = await cipher.record(prefix, ciphertext);
      try {
        checkCancelled(options.signal);
        if (index === 0) {
          const reader = new Reader(plaintext);
          if (reader.u8() !== 0) throw new CryptoError('INVALID_CONTAINER');
          const size = reader.u64(MAX_FILE_BYTES);
          const filename = decodeName(reader.take(reader.u16()));
          reader.end();
          metadata = Object.freeze({ size, filename });
          const expected =
            header.bytes.length +
            10 +
            plaintext.length +
            16 +
            size +
            contentRecords(size) * 26;
          if (source.size !== expected)
            throw new CryptoError('INVALID_CONTAINER');
        } else if (sink) {
          await writeOutput(sink, plaintext, options);
        }
      } finally {
        wipe(plaintext);
      }
      offset += 10 + fields.length;
      if (fields.last) break;
    }
    if (!metadata || offset !== source.size)
      throw new CryptoError('INVALID_CONTAINER');
    progress(options, phase, source.size, source.size);
    return metadata;
  } finally {
    cipher.destroy();
  }
}

export async function encryptVault(
  input: Blob,
  filename: string,
  credential: EncryptionCredential,
  sink: TransactionalSink,
  options: OperationOptions = {},
): Promise<FileMetadata> {
  return transaction(sink, async () => {
    const source = snapshot(input, MAX_FILE_BYTES);
    const name = encodeName(filename);
    const metadata = Object.freeze({ filename, size: source.size });
    const password =
      credential.mode === 'password'
        ? copyBytes(credential.password, 1, 1024)
        : undefined;
    let inputKey: Bytes | undefined, key: Bytes | undefined;
    let cipher: Awaited<ReturnType<typeof createRecordCipher>> | undefined;
    try {
      checkCancelled(options.signal);
      const salt = randomBytes(32),
        noncePrefix = randomBytes(7);
      let parameters = new Uint8Array(),
        encapsulation = new Uint8Array();
      progress(options, 'deriving', 0, 1);
      if (credential.mode === 'password' && password) {
        const argonSalt = createArgon2Salt();
        parameters = profileParameters(credential.profile, argonSalt);
        inputKey = await deriveArgon2id(
          password,
          argonSalt,
          credential.profile,
          options.signal,
        );
        wipe(password);
      } else if (credential.mode === 'kem') {
        const result = credential.provider.encapsulate(credential.key);
        encapsulation = result.ciphertext;
        inputKey = result.sharedSecret;
      } else {
        throw new CryptoError('INVALID_INPUT');
      }
      const mode = credential.mode === 'kem' ? 1 : 2;
      const header = new Writer(66 + parameters.length + encapsulation.length)
        .put(magic)
        .u16(1)
        .u32(66 + parameters.length + encapsulation.length)
        .u8(mode)
        .u16(mode)
        .u8(0)
        .put(salt)
        .put(noncePrefix)
        .u32(MAX_CHUNK_BYTES)
        .u8(mode === 1 ? 0 : 1)
        .u16(parameters.length)
        .put(parameters)
        .u16(encapsulation.length)
        .put(encapsulation)
        .finish();
      const digest = sha384(header);
      key = await deriveOperationKey(inputKey, salt, 'file-stream-v1', digest);
      wipe(inputKey);
      inputKey = undefined;
      progress(options, 'deriving', 1, 1);
      cipher = await createRecordCipher(key, noncePrefix, digest, 'encrypt');
      wipe(key);
      key = undefined;
      await writeOutput(sink, header, options);
      const meta = new Writer(11 + name.length)
        .u8(0)
        .u64(source.size)
        .u16(name.length)
        .put(name)
        .finish();
      try {
        const prefix = recordPrefix(0, 1, false, meta.length + 16);
        await writeOutput(
          sink,
          concatBytes(prefix, await cipher.record(prefix, meta)),
          options,
        );
      } finally {
        wipe(meta);
      }
      const count = contentRecords(source.size);
      for (let index = 1; index <= count; index++) {
        const offset = (index - 1) * MAX_CHUNK_BYTES;
        const plaintext = await readRange(
          source,
          offset,
          Math.min(MAX_CHUNK_BYTES, source.size - offset),
          options.signal,
        );
        try {
          const prefix = recordPrefix(
            index,
            2,
            index === count,
            plaintext.length + 16,
          );
          await writeOutput(
            sink,
            concatBytes(prefix, await cipher.record(prefix, plaintext)),
            options,
          );
        } finally {
          wipe(plaintext);
        }
        progress(
          options,
          'encrypting',
          Math.min(index * MAX_CHUNK_BYTES, source.size),
          source.size,
        );
      }
      return await commitOutput(sink, metadata, options);
    } finally {
      wipe(password);
      wipe(inputKey);
      wipe(key);
      cipher?.destroy();
    }
  });
}

export async function decryptVault(
  input: Blob,
  credential: DecryptionCredential,
  sink: TransactionalSink,
  options: OperationOptions = {},
): Promise<FileMetadata> {
  return transaction(sink, async () => {
    const source = snapshot(input, MAX_CONTAINER_BYTES);
    const password =
      credential.mode === 'password'
        ? copyBytes(credential.password, 1, 1024)
        : undefined;
    let key: Bytes | undefined;
    try {
      const header = await readHeader(source, options);
      key = await deriveReadKey(header, credential, password, options);
      wipe(password);
      progress(options, 'deriving', 1, 1);
      const metadata = await readPass(source, header, key, options);
      checkCancelled(options.signal);
      options.onAuthenticated?.(metadata);
      checkCancelled(options.signal);
      await readPass(source, header, key, options, sink);
      return await commitOutput(sink, metadata, options);
    } finally {
      wipe(password);
      wipe(key);
    }
  });
}
