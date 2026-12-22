export type CryptoErrorCode =
  | 'INVALID_INPUT'
  | 'UNSUPPORTED_ALGORITHM'
  | 'INVALID_KEY'
  | 'KEY_DESTROYED'
  | 'AUTHENTICATION_FAILED'
  | 'RESOURCE_LIMIT'
  | 'OPERATION_CANCELLED'
  | 'PROVIDER_FAILED'
  | 'CAPABILITY_UNAVAILABLE';

export class CryptoError extends Error {
  constructor(readonly code: CryptoErrorCode) {
    super(code);
    this.name = 'CryptoError';
  }
}

export function checkCancelled(signal?: AbortSignal): void {
  if (signal?.aborted) throw new CryptoError('OPERATION_CANCELLED');
}
