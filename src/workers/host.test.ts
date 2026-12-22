import { afterEach, describe, expect, it, vi } from 'vitest';
import { createCryptoWorkerHost } from './host';
import { parseWorkerRequest, parseWorkerResponse } from './protocol';
import type { WorkerKey, WorkerResponse } from './protocol';

function harness() {
  const events: WorkerResponse[] = [];
  const waiters: Array<{
    type: WorkerResponse['type'];
    resolve: (value: WorkerResponse) => void;
  }> = [];
  let autoChunks = true,
    autoCommit = true;
  const host = createCryptoWorkerHost((message, transfer = []) => {
    const cloned = parseWorkerResponse(structuredClone(message, { transfer }));
    events.push(cloned);
    for (const waiter of waiters.filter(
      (entry) => entry.type === cloned.type,
    )) {
      waiters.splice(waiters.indexOf(waiter), 1);
      waiter.resolve(cloned);
    }
    if (
      (cloned.type === 'chunk' && autoChunks) ||
      (cloned.type === 'commit' && autoCommit)
    ) {
      queueMicrotask(() => {
        void host.handle({
          version: 1,
          id: cloned.id,
          type: 'ack',
          sequence: cloned.sequence,
          ok: true,
        });
      });
    }
  });
  return {
    host,
    events,
    auto(chunks: boolean, commit = true) {
      autoChunks = chunks;
      autoCommit = commit;
    },
    wait(type: WorkerResponse['type']): Promise<WorkerResponse> {
      const existing = events.find((entry) => entry.type === type);
      if (existing) return Promise.resolve(existing);
      return new Promise((resolve) => {
        waiters.push({ type, resolve });
      });
    },
    output(id: string) {
      const parts = events
        .filter((entry) => entry.id === id && entry.type === 'chunk')
        .map((entry) => {
          if (entry.type !== 'chunk') throw new Error('Invalid event');
          return entry.bytes;
        });
      return new Blob(parts);
    },
    async keys(
      id: string,
      algorithm: 'ML-KEM-768' | 'ML-DSA-65',
    ): Promise<WorkerKey[]> {
      const bytes = new Uint8Array(algorithm === 'ML-KEM-768' ? 64 : 32).fill(
        7,
      );
      await host.handle({
        version: 1,
        id,
        type: 'import',
        algorithm,
        encoding: 'seed',
        bytes: bytes.buffer,
      });
      expect(bytes.every((value) => value === 0)).toBe(true);
      const result = events.find(
        (entry) => entry.id === id && entry.type === 'keys',
      );
      if (result?.type !== 'keys') throw new Error('Missing key response');
      return result.keys;
    },
  };
}
const cleanups: Array<() => void> = [];
function testHarness() {
  const client = harness();
  cleanups.push(() => {
    client.host.dispose();
  });
  return client;
}
function key(keys: WorkerKey[], kind: 'public' | 'private'): string {
  const value = keys.find((entry) => entry.kind === kind);
  if (!value) throw new Error('Missing test key');
  return value.id;
}
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
  vi.useRealTimers();
});

describe('Strict worker protocol and opaque key lifecycle', () => {
  it('exports protected private keys and recovers worker-owned handles after clear', async () => {
    const client = testHarness();
    const original = await client.keys('original', 'ML-KEM-768');
    const password = new TextEncoder().encode('PUBLIC recovery password');
    await client.host.handle({
      version: 1,
      id: 'export',
      type: 'export-container',
      key: key(original, 'private'),
      credential: {
        mode: 'password',
        password: password.buffer,
        profile: 'argon2id-v19-m64-t3-p1',
      },
    });
    expect(password.every((byte) => byte === 0)).toBe(true);
    expect(
      client.events.some(
        (event) => event.id === 'export' && event.type === 'complete',
      ),
    ).toBe(true);
    await client.host.handle({ version: 1, id: 'clear', type: 'clear' });
    await client.host.handle({
      version: 1,
      id: 'recover',
      type: 'import-container',
      file: client.output('export'),
      password: new TextEncoder().encode('PUBLIC recovery password').buffer,
    });
    const recovered = client.events.find(
      (event) => event.id === 'recover' && event.type === 'keys',
    );
    if (recovered?.type !== 'keys') throw new Error('Recovery failed');
    expect(recovered.keys.map((item) => item.fingerprint)).toEqual(
      original.map((item) => item.fingerprint),
    );
    expect(key(recovered.keys, 'private')).not.toBe(key(original, 'private'));
  });
  it('rejects malformed or oversized responses before consumers stage output', () => {
    for (const body of [
      { type: 'chunk', sequence: -1, bytes: new ArrayBuffer(16) },
      { type: 'chunk', sequence: 0, bytes: new ArrayBuffer(1048576 + 27) },
      { type: 'complete', metadata: { filename: '\ud800', size: 1 } },
      {
        type: 'progress',
        progress: { phase: 'verifying', total: 1, completed: 2 },
      },
      { type: 'public-key', bytes: new ArrayBuffer(1200) },
      { type: 'keys', keys: new Array<unknown>(2) },
      { type: 'error', code: 'raw secret-bearing upstream error' },
      { type: 'abort', extra: true },
    ])
      expect(() =>
        parseWorkerResponse({ version: 1, id: 'x', ...body }),
      ).toThrow('INVALID_MESSAGE');
  });
  it('rejects unknown fields, prototypes, getters, versions of shape and invalid bounded inputs', async () => {
    const client = testHarness();
    const getter = Object.defineProperty({}, 'id', {
      get() {
        throw new Error('must not execute');
      },
      enumerable: true,
    });
    const invalid: unknown[] = [
      null,
      [],
      'encrypt',
      {},
      getter,
      Object.create({ id: 'hidden' }),
      { version: 2, id: 'x', type: 'clear' },
      { id: 'x', type: 'generate', algorithm: 'RSA' },
      { id: 'x', type: 'clear', extra: true },
      { id: '../x', type: 'clear' },
      { id: 'x', type: 'ack', sequence: -1, ok: true },
      {
        id: 'x',
        type: 'import',
        algorithm: 'ML-KEM-768',
        encoding: 'seed',
        bytes: new Uint8Array(64),
      },
      {
        id: 'x',
        type: 'encrypt',
        file: new Blob([]),
        filename: 'x',
        credential: { mode: 'password', password: new ArrayBuffer(4) },
      },
      {
        id: 'x',
        type: 'encrypt',
        file: new Blob([]),
        filename: 'x',
        credential: {
          mode: 'password',
          profile: 'unbounded',
          password: new ArrayBuffer(4),
        },
      },
      {
        id: 'x',
        type: 'decrypt',
        file: { size: 0 },
        credential: { mode: 'kem', key: 'x' },
      },
    ];
    for (const message of invalid) {
      if (
        message &&
        typeof message === 'object' &&
        !Object.hasOwn(message, 'version')
      ) {
        Object.defineProperty(message, 'version', {
          value: 1,
          enumerable: true,
        });
      }
      expect(() => parseWorkerRequest(message)).toThrow('INVALID_MESSAGE');
      await client.host.handle(message);
      expect(client.events.at(-1)).toMatchObject({
        type: 'error',
        code: 'INVALID_MESSAGE',
      });
    }
    const detached = new ArrayBuffer(64);
    structuredClone(detached, { transfer: [detached] });
    await client.host.handle({
      version: 1,
      id: 'detached',
      type: 'import',
      algorithm: 'ML-KEM-768',
      encoding: 'seed',
      bytes: detached,
    });
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'INVALID_MESSAGE',
    });
  });

  it('keeps private material in the worker, rejects replay/foreign keys and clears handles', async () => {
    const client = testHarness();
    const keys = await client.keys('import', 'ML-KEM-768');
    await client.host.handle({
      version: 1,
      id: 'export',
      type: 'export-public',
      key: key(keys, 'private'),
    });
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'INVALID_KEY',
    });
    await client.host.handle({
      version: 1,
      id: 'public',
      type: 'export-public',
      key: key(keys, 'public'),
    });
    const response = client.events.at(-1);
    expect(response?.type).toBe('public-key');
    if (response?.type === 'public-key')
      expect(response.bytes.byteLength).toBe(1184);
    await client.host.handle({ version: 1, id: 'public', type: 'clear' });
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'INVALID_MESSAGE',
    });
    const other = testHarness();
    await other.host.handle({
      version: 1,
      id: 'foreign',
      type: 'export-public',
      key: key(keys, 'public'),
    });
    expect(other.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'INVALID_KEY',
    });
    await client.host.handle({ version: 1, id: 'clear', type: 'clear' });
    await client.host.handle({
      version: 1,
      id: 'after-clear',
      type: 'export-public',
      key: key(keys, 'public'),
    });
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'INVALID_KEY',
    });
  });

  it('bounds retained keys rather than silently evicting them', async () => {
    const client = testHarness();
    for (let index = 0; index < 16; index++)
      await client.keys(`key${String(index)}`, 'ML-KEM-768');
    await client.host.handle({
      version: 1,
      id: 'over-cap',
      type: 'generate',
      algorithm: 'ML-KEM-768',
    });
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'RESOURCE_LIMIT',
    });
  });
});

describe('Worker operations, backpressure and commit lifecycle', () => {
  it('authenticates and commits an empty plaintext output through a zero-byte chunk', async () => {
    const client = testHarness();
    const keys = await client.keys('key', 'ML-KEM-768');
    await client.host.handle({
      version: 1,
      id: 'encrypt',
      type: 'encrypt',
      file: new Blob([]),
      filename: '',
      credential: { mode: 'kem', key: key(keys, 'public') },
    });
    await client.host.handle({
      version: 1,
      id: 'decrypt',
      type: 'decrypt',
      file: client.output('encrypt'),
      credential: { mode: 'kem', key: key(keys, 'private') },
    });
    expect(client.events.at(-1)).toMatchObject({
      type: 'complete',
      metadata: { size: 0 },
    });
    expect(client.output('decrypt').size).toBe(0);
    const events = client.events.filter((entry) => entry.id === 'decrypt');
    expect(
      events.findIndex((entry) => entry.type === 'authenticated'),
    ).toBeLessThan(events.findIndex((entry) => entry.type === 'chunk'));
  });
  it('round-trips both encryption modes and signed files through transferred acknowledged chunks', async () => {
    const client = testHarness();
    const kem = await client.keys('kem', 'ML-KEM-768');
    const dsa = await client.keys('dsa', 'ML-DSA-65');
    const file = new Blob(['worker-local 🔐 content']);
    for (const mode of ['kem', 'password']) {
      const secret = new TextEncoder().encode('PUBLIC worker test password');
      const credential =
        mode === 'kem'
          ? { mode: 'kem', key: key(kem, 'public') }
          : {
              mode: 'password',
              password: secret.buffer,
              profile: 'argon2id-v19-m64-t3-p1',
            };
      await client.host.handle({
        version: 1,
        id: `enc-${mode}`,
        type: 'encrypt',
        file,
        filename: 'тест.bin',
        credential,
      });
      expect(client.events.at(-1)).toMatchObject({ type: 'complete' });
      if (mode === 'password')
        expect(secret.every((value) => value === 0)).toBe(true);
      await client.host.handle({
        version: 1,
        id: `dec-${mode}`,
        type: 'decrypt',
        file: client.output(`enc-${mode}`),
        credential:
          mode === 'kem'
            ? { mode, key: key(kem, 'private') }
            : {
                mode,
                password: new TextEncoder().encode(
                  'PUBLIC worker test password',
                ).buffer,
              },
      });
      const events = client.events.filter(
        (entry) => entry.id === `dec-${mode}`,
      );
      expect(
        events.findIndex((entry) => entry.type === 'authenticated'),
      ).toBeLessThan(events.findIndex((entry) => entry.type === 'chunk'));
      expect(events.at(-1)).toMatchObject({
        type: 'complete',
        metadata: { filename: 'тест.bin' },
      });
      expect(await client.output(`dec-${mode}`).text()).toBe(await file.text());
    }
    await client.host.handle({
      version: 1,
      id: 'sign',
      type: 'sign',
      file,
      filename: '',
      key: key(dsa, 'private'),
      suite: 2,
    });
    await client.host.handle({
      version: 1,
      id: 'verify',
      type: 'verify',
      file: client.output('sign'),
      key: key(dsa, 'public'),
    });
    expect(await client.output('verify').text()).toBe(await file.text());
    expect(client.events.at(-1)).toMatchObject({ type: 'complete' });
  }, 30_000);

  it('allows only one unacknowledged buffer, rejects concurrent jobs, and aborts on cancel', async () => {
    const client = testHarness();
    const keys = await client.keys('key', 'ML-KEM-768');
    client.auto(false);
    const running = client.host.handle({
      version: 1,
      id: 'encrypt',
      type: 'encrypt',
      file: new Blob([new Uint8Array(1048577)]),
      filename: '',
      credential: { mode: 'kem', key: key(keys, 'public') },
    });
    await client.wait('chunk');
    await client.host.handle({ version: 1, id: 'second', type: 'clear' });
    expect(client.events.at(-1)).toMatchObject({ type: 'error', code: 'BUSY' });
    expect(
      client.events.filter((entry) => entry.type === 'chunk'),
    ).toHaveLength(1);
    await client.host.handle({ version: 1, id: 'encrypt', type: 'cancel' });
    await running;
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'OPERATION_CANCELLED',
    });
    expect(client.events.some((entry) => entry.type === 'abort')).toBe(true);
    expect(
      client.events.some(
        (entry) => entry.id === 'encrypt' && entry.type === 'complete',
      ),
    ).toBe(false);
  });

  it('fails closed on incorrect acknowledgement sequence and consumer write failure', async () => {
    for (const badSequence of [false, true]) {
      const client = testHarness();
      const keys = await client.keys('key', 'ML-KEM-768');
      client.auto(false);
      const running = client.host.handle({
        version: 1,
        id: 'encrypt',
        type: 'encrypt',
        file: new Blob([]),
        filename: '',
        credential: { mode: 'kem', key: key(keys, 'public') },
      });
      const event = await client.wait('chunk');
      if (event.type !== 'chunk') throw new Error('Wrong event');
      await client.host.handle({
        version: 1,
        id: event.id,
        type: 'ack',
        sequence: event.sequence + (badSequence ? 1 : 0),
        ok: false,
      });
      await running;
      expect(client.events.at(-1)).toMatchObject({
        type: 'error',
        code: badSequence ? 'INVALID_MESSAGE' : 'OUTPUT_FAILED',
      });
      expect(client.events.some((entry) => entry.type === 'commit')).toBe(
        false,
      );
    }
  });

  it('rejects cancellation after atomic commit begins, and completes only after its acknowledgement', async () => {
    const client = testHarness();
    const keys = await client.keys('key', 'ML-KEM-768');
    client.auto(true, false);
    const running = client.host.handle({
      version: 1,
      id: 'encrypt',
      type: 'encrypt',
      file: new Blob([]),
      filename: '',
      credential: { mode: 'kem', key: key(keys, 'public') },
    });
    const commit = await client.wait('commit');
    expect(client.events.some((entry) => entry.type === 'complete')).toBe(
      false,
    );
    await client.host.handle({ version: 1, id: 'encrypt', type: 'cancel' });
    expect(client.events.at(-1)).toMatchObject({
      type: 'cancel-rejected',
      code: 'COMMIT_IN_PROGRESS',
    });
    if (commit.type !== 'commit') throw new Error('Wrong event');
    await client.host.handle({
      version: 1,
      id: 'encrypt',
      type: 'ack',
      sequence: commit.sequence,
      ok: true,
    });
    await running;
    expect(client.events.at(-1)).toMatchObject({ type: 'complete' });
  });

  it('times out a missing acknowledgement, discards staged output and frees the worker', async () => {
    const client = testHarness();
    const keys = await client.keys('key', 'ML-KEM-768');
    client.auto(false);
    vi.useFakeTimers();
    const running = client.host.handle({
      version: 1,
      id: 'encrypt',
      type: 'encrypt',
      file: new Blob([]),
      filename: '',
      credential: { mode: 'kem', key: key(keys, 'public') },
    });
    await client.wait('chunk');
    await vi.advanceTimersByTimeAsync(30_001);
    await running;
    expect(client.events.at(-1)).toMatchObject({
      type: 'error',
      code: 'ACK_TIMEOUT',
    });
    expect(client.events.some((entry) => entry.type === 'abort')).toBe(true);
    await client.host.handle({ version: 1, id: 'clear', type: 'clear' });
    expect(client.events.at(-1)).toMatchObject({ type: 'complete' });
  });
});
