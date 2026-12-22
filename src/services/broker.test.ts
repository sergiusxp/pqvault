import { afterEach, describe, expect, it, vi } from 'vitest';
import { CryptoBroker } from './broker';

class FakeWorker {
  static latest: FakeWorker;
  onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
  onerror: (() => void) | null = null;
  onmessageerror: (() => void) | null = null;
  terminated = false;
  constructor() {
    FakeWorker.latest = this;
  }
  postMessage() {
    /* Test transport deliberately does not acknowledge for the worker. */
  }
  terminate() {
    this.terminated = true;
  }
  send(body: object) {
    this.onmessage?.(
      new MessageEvent('message', {
        data: { version: 1, id: 'op_1', ...body },
      }),
    );
  }
}
afterEach(() => {
  vi.unstubAllGlobals();
});
describe('transactional UI broker', () => {
  it('does not expose output before commit and completion', async () => {
    vi.stubGlobal('Worker', FakeWorker);
    const broker = new CryptoBroker();
    const result = broker.run({
      type: 'hash',
      file: new Blob([]),
      algorithm: 'SHA-256',
      expected: '',
    });
    const worker = FakeWorker.latest;
    worker.send({
      type: 'chunk',
      sequence: 0,
      bytes: Uint8Array.of(42).buffer,
    });
    worker.send({
      type: 'commit',
      sequence: 1,
      metadata: { filename: 'report.json', size: 1 },
    });
    worker.send({
      type: 'complete',
      metadata: { filename: 'report.json', size: 1 },
    });
    expect(await (await result).blob?.arrayBuffer()).toEqual(
      Uint8Array.of(42).buffer,
    );
    broker.clear();
  });
  it('fails closed if plaintext arrives before whole-input authentication', async () => {
    vi.stubGlobal('Worker', FakeWorker);
    const broker = new CryptoBroker();
    const result = broker.run({
      type: 'decrypt',
      file: new Blob([]),
      credential: { mode: 'password', password: Uint8Array.of(42).buffer },
    });
    FakeWorker.latest.send({
      type: 'chunk',
      sequence: 0,
      bytes: Uint8Array.of(42).buffer,
    });
    await expect(result).rejects.toThrow('INVALID_MESSAGE');
    expect(FakeWorker.latest.terminated).toBe(true);
  });
  it('rejects premature completion and clears active jobs', async () => {
    vi.stubGlobal('Worker', FakeWorker);
    const broker = new CryptoBroker();
    const result = broker.run({ type: 'inspect', file: new Blob([]) });
    FakeWorker.latest.send({ type: 'complete' });
    await expect(result).rejects.toThrow('INVALID_MESSAGE');
    const cancelled = broker.run({ type: 'inspect', file: new Blob([]) });
    broker.clear();
    await expect(cancelled).rejects.toThrow('OPERATION_CANCELLED');
  });
});
