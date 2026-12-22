import { createCryptoWorkerHost } from './host';
import type { WorkerResponse } from './protocol';

declare const self: {
  postMessage(message: WorkerResponse, transfer: ArrayBuffer[]): void;
  addEventListener(
    type: 'message',
    listener: (event: MessageEvent<unknown>) => void,
  ): void;
};

const host = createCryptoWorkerHost((message, transfer = []) => {
  self.postMessage(message, transfer);
});
self.addEventListener('message', (event) => {
  void host.handle(event.data);
});
