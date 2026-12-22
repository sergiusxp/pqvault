import workerUrl from './crypto.worker.ts?worker&url';
let policyConfigured = false;
function trustedTypesFactory(value: unknown): value is {
  createPolicy(
    name: string,
    rules: { createScriptURL(input: string): string },
  ): unknown;
} {
  return (
    !!value &&
    typeof value === 'object' &&
    'createPolicy' in value &&
    typeof value.createPolicy === 'function'
  );
}
export function createCryptoWorker(): Worker {
  const asset = new URL(workerUrl, import.meta.url);
  const scope: object = globalThis;
  const factory: unknown =
    'trustedTypes' in scope ? scope.trustedTypes : undefined;
  if (!policyConfigured && trustedTypesFactory(factory)) {
    factory.createPolicy('default', {
      createScriptURL(input) {
        if (input !== asset.href) throw new TypeError('Unapproved worker URL');
        return asset.href;
      },
    });
    policyConfigured = true;
  }
  return new Worker(asset, {
    type: 'module',
    name: 'pqvault-crypto',
  });
}
export type { WorkerRequest, WorkerResponse, WorkerKey } from './protocol';
export { parseWorkerResponse } from './protocol';
