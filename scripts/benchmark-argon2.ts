import { createServer } from 'vite';

const server = await createServer({
  server: { middlewareMode: true },
  appType: 'custom',
});
try {
  const engine = (await server.ssrLoadModule(
    '/src/crypto/kdf/argon2id.ts',
  )) as typeof import('../src/crypto/kdf/argon2id');
  const profiles = Object.keys(engine.ARGON2_PROFILES) as Array<
    keyof typeof engine.ARGON2_PROFILES
  >;
  const results = await engine.benchmarkArgon2Profiles(profiles);
  console.log(
    JSON.stringify(
      {
        measuredAt: new Date().toISOString(),
        node: process.version,
        platform: process.platform,
        architecture: process.arch,
        method:
          'One sequential synthetic-input run per profile; no warmup; wall-clock milliseconds.',
        results,
      },
      null,
      2,
    ),
  );
} finally {
  await server.close();
}
