import { createServer } from 'node:https';
import { spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { resolve, extname, sep } from 'node:path';
import { securityHeaders } from '../src/security/headers.ts';
const root = resolve('dist');
const raw: unknown = JSON.parse(
  await readFile(resolve(root, 'security/jsonld-hashes.json'), 'utf8'),
);
if (!raw || typeof raw !== 'object' || Array.isArray(raw))
  throw new Error('Invalid header manifest');
const hashes = new Map<string, string>();
for (const [path, entry] of Object.entries(raw)) {
  const value: unknown = entry;
  if (typeof value !== 'string' || !/^'sha256-[a-zA-Z0-9+/]{43}='$/.test(value))
    throw new Error('Invalid JSON-LD hash');
  hashes.set(path, value);
}
const mime: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
  '.xml': 'application/xml',
  '.png': 'image/png',
};
const tls = spawnSync(
  'openssl',
  [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    '/dev/stdout',
    '-out',
    '/dev/stdout',
    '-subj',
    '/CN=localhost',
    '-days',
    '1',
    '-addext',
    'subjectAltName=IP:127.0.0.1,DNS:localhost',
  ],
  { encoding: 'utf8' },
);
if (tls.status !== 0)
  throw new Error('Local test certificate generation failed: ' + tls.stderr);
const key = tls.stdout.match(
  /-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA )?PRIVATE KEY-----/,
)?.[0];
const cert = tls.stdout.match(
  /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/,
)?.[0];
if (!key || !cert) throw new Error('Missing ephemeral local test TLS material');
const server = createServer({ key, cert }, (request, response) => {
  void (async () => {
    const url = new URL(request.url ?? '/', 'https://127.0.0.1');
    let path: string;
    try {
      path = decodeURIComponent(url.pathname);
    } catch {
      path = '/invalid-path';
    }
    for (const [key, value] of Object.entries(
      securityHeaders(hashes.get(path)),
    ))
      response.setHeader(key, value);
    response.setHeader('Cache-Control', 'no-store');
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.statusCode = 405;
      response.setHeader('Allow', 'GET, HEAD');
      response.end();
      return;
    }
    const candidates = path.endsWith('/')
      ? [`.${path}index.html`]
      : [`.${path}.html`, `.${path}`];
    let file: string | undefined;
    for (const candidate of candidates) {
      const location = resolve(root, candidate);
      if (!location.startsWith(root + sep)) continue;
      try {
        if ((await stat(location)).isFile()) {
          file = location;
          break;
        }
      } catch (error) {
        if (!(
          error &&
          typeof error === 'object' &&
          'code' in error &&
          error.code === 'ENOENT'
        ))
          throw error;
      }
    }
    if (!file) {
      response.statusCode = 404;
      file = resolve(root, '404.html');
    }
    response.setHeader(
      'Content-Type',
      mime[extname(file)] ?? 'application/octet-stream',
    );
    response.end(request.method === 'HEAD' ? undefined : await readFile(file));
  })().catch(() => {
    response.statusCode = 500;
    response.end('Static server error');
  });
});
server.listen(Number(process.env.PORT ?? 4175), '127.0.0.1', () => {
  console.log('PQVault local static server: https://127.0.0.1:4175/en/');
  console.log(
    'Loopback certificate SHA-256: ' + new X509Certificate(cert).fingerprint256,
  );
});
