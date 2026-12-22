export function createCryptoWorker(): Worker {
  return new Worker(new URL('./crypto.worker.ts', import.meta.url), {
    type: 'module',
    name: 'pqvault-crypto',
  });
}
export type { WorkerRequest, WorkerResponse, WorkerKey } from './protocol';
export { parseWorkerResponse } from './protocol';
