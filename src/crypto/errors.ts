export const CRYPTO_ERROR_CODES = Object.freeze([
  'INVALID_INPUT',
  'UNSUPPORTED_ALGORITHM',
  'INVALID_KEY',
  'KEY_DESTROYED',
  'AUTHENTICATION_FAILED',
  'RESOURCE_LIMIT',
  'OPERATION_CANCELLED',
  'PROVIDER_FAILED',
  'CAPABILITY_UNAVAILABLE',
  'INVALID_CONTAINER',
  'UNSUPPORTED_VERSION',
  'INVALID_SIGNATURE',
  'IO_FAILED',
  'OUTPUT_FAILED',
  'BUSY',
  'INVALID_MESSAGE',
  'ACK_TIMEOUT',
  'COMMIT_IN_PROGRESS',
] as const);
export type CryptoErrorCode = (typeof CRYPTO_ERROR_CODES)[number];

export class CryptoError extends Error {
  constructor(readonly code: CryptoErrorCode) {
    super(code);
    this.name = 'CryptoError';
  }
}

export function checkCancelled(signal?: AbortSignal): void {
  if (signal?.aborted) throw new CryptoError('OPERATION_CANCELLED');
}
