import { MAX_CHUNK_BYTES } from '../bytes';
import type { Bytes } from '../bytes';
import { checkCancelled, CryptoError } from '../errors';
import type { KeyHandle, PqcProvider, SignatureMode } from '../providers/types';
import {
  commitOutput,
  decodeName,
  encodeName,
  encoder,
  MAX_SIGNED_BYTES,
  progress,
  readRange,
  Reader,
  requireEqual,
  SIGNATURE_BYTES,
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

const magic = encoder.encode('PQVSIGN\0');
const context = encoder.encode('PQVault/signed-file/v1');
export type SignatureSuite = 1 | 2;
function signatureMode(suite: number): SignatureMode {
  if (suite === 1) return 'ML-DSA-65';
  if (suite === 2) return 'HashML-DSA-65-SHA-512';
  throw new CryptoError('INVALID_CONTAINER');
}

function makeHeader(
  provider: PqcProvider,
  key: KeyHandle,
  suite: SignatureSuite,
  size: number,
  name: Bytes,
): Bytes {
  const length = 77 + name.length;
  return new Writer(length)
    .put(magic)
    .u16(1)
    .u16(suite)
    .u8(0)
    .u32(length)
    .put(provider.fingerprint(key))
    .u64(size)
    .u16(2 + name.length)
    .u16(name.length)
    .put(name)
    .finish();
}

async function parseHeader(source: Blob, options: OperationOptions) {
  const start = new Reader(await readRange(source, 0, 17, options.signal));
  requireEqual(start.take(8), magic);
  if (start.u16() !== 1) throw new CryptoError('UNSUPPORTED_VERSION');
  const mode = signatureMode(start.u16());
  if (start.u8() !== 0) throw new CryptoError('INVALID_CONTAINER');
  const length = start.u32();
  if (length < 77 || length > 1024) throw new CryptoError('INVALID_CONTAINER');
  const header = await readRange(source, 0, length, options.signal);
  const reader = new Reader(header);
  reader.take(17);
  const fingerprint = reader.take(48);
  const size = reader.u64(MAX_SIGNED_BYTES);
  const metaLength = reader.u16();
  const nameLength = reader.u16();
  if (metaLength !== nameLength + 2) throw new CryptoError('INVALID_CONTAINER');
  const filename = decodeName(reader.take(nameLength));
  reader.end();
  if (header.length + size + SIGNATURE_BYTES > MAX_SIGNED_BYTES)
    throw new CryptoError('RESOURCE_LIMIT');
  if (source.size !== header.length + size + SIGNATURE_BYTES)
    throw new CryptoError('INVALID_CONTAINER');
  return {
    header,
    mode,
    fingerprint,
    metadata: Object.freeze({ size, filename }),
  };
}

async function transcript(
  source: Blob,
  header: Bytes,
  offset: number,
  size: number,
  options: OperationOptions,
) {
  const output = new Uint8Array(header.length + size);
  let success = false;
  try {
    output.set(header);
    for (let position = 0; position < size; position += MAX_CHUNK_BYTES) {
      const chunk = await readRange(
        source,
        offset + position,
        Math.min(MAX_CHUNK_BYTES, size - position),
        options.signal,
      );
      try {
        output.set(chunk, header.length + position);
      } finally {
        wipe(chunk);
      }
    }
    checkCancelled(options.signal);
    success = true;
    return output;
  } finally {
    if (!success) wipe(output);
  }
}

export async function signFile(
  input: Blob,
  filename: string,
  provider: PqcProvider,
  privateKey: KeyHandle,
  suite: SignatureSuite,
  sink: TransactionalSink,
  options: OperationOptions = {},
): Promise<FileMetadata> {
  return transaction(sink, async () => {
    const source = snapshot(input, MAX_SIGNED_BYTES);
    const name = encodeName(filename);
    const mode = signatureMode(suite);
    if (privateKey.algorithm !== 'ML-DSA-65' || privateKey.kind !== 'private')
      throw new CryptoError('INVALID_KEY');
    const header = makeHeader(provider, privateKey, suite, source.size, name);
    if (header.length + source.size + SIGNATURE_BYTES > MAX_SIGNED_BYTES)
      throw new CryptoError('RESOURCE_LIMIT');
    const metadata = Object.freeze({ filename, size: source.size });
    progress(options, 'signing', 0, 1);
    const message = await transcript(source, header, 0, source.size, options);
    let signature: Bytes | undefined;
    try {
      signature = provider.sign(privateKey, message, context, mode);
      progress(options, 'signing', 1, 1);
      for (let offset = 0; offset < message.length; offset += MAX_CHUNK_BYTES) {
        await writeOutput(
          sink,
          message.subarray(offset, offset + MAX_CHUNK_BYTES),
          options,
        );
        progress(
          options,
          'writing',
          Math.min(offset + MAX_CHUNK_BYTES, message.length),
          message.length + SIGNATURE_BYTES,
        );
      }
      await writeOutput(sink, signature, options);
      progress(
        options,
        'writing',
        message.length + SIGNATURE_BYTES,
        message.length + SIGNATURE_BYTES,
      );
      return await commitOutput(sink, metadata, options);
    } finally {
      wipe(message);
      wipe(signature);
    }
  });
}

export async function verifySignedFile(
  input: Blob,
  provider: PqcProvider,
  publicKey: KeyHandle,
  sink: TransactionalSink,
  options: OperationOptions = {},
): Promise<FileMetadata> {
  return transaction(sink, async () => {
    const source = snapshot(input, MAX_SIGNED_BYTES);
    if (publicKey.algorithm !== 'ML-DSA-65' || publicKey.kind !== 'public')
      throw new CryptoError('INVALID_KEY');
    const { header, mode, fingerprint, metadata } = await parseHeader(
      source,
      options,
    );
    const actual = provider.fingerprint(publicKey);
    if (!actual.every((value, index) => value === fingerprint[index]))
      throw new CryptoError('INVALID_SIGNATURE');
    progress(options, 'verifying', 0, 1);
    const message = await transcript(
      source,
      header,
      header.length,
      metadata.size,
      options,
    );
    try {
      const signature = await readRange(
        source,
        message.length,
        SIGNATURE_BYTES,
        options.signal,
      );
      if (!provider.verify(publicKey, message, signature, context, mode))
        throw new CryptoError('INVALID_SIGNATURE');
      progress(options, 'verifying', 1, 1);
      options.onAuthenticated?.(metadata);
      checkCancelled(options.signal);
      for (
        let offset = header.length;
        offset < message.length;
        offset += MAX_CHUNK_BYTES
      ) {
        await writeOutput(
          sink,
          message.subarray(offset, offset + MAX_CHUNK_BYTES),
          options,
        );
        progress(
          options,
          'writing',
          Math.min(offset + MAX_CHUNK_BYTES - header.length, metadata.size),
          metadata.size,
        );
      }
      return await commitOutput(sink, metadata, options);
    } finally {
      wipe(message);
    }
  });
}
