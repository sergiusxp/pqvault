import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
const raw: unknown = JSON.parse(
  await readFile('dist/security/jsonld-hashes.json', 'utf8'),
);
if (!raw || typeof raw !== 'object' || Array.isArray(raw))
  throw new Error('Invalid static manifest');
assert.equal(Object.keys(raw).length, 151);
for (const [path, unknownHash] of Object.entries(raw)) {
  const hash: unknown = unknownHash;
  const file =
    'dist' + (path.endsWith('/') ? path + 'index.html' : path + '.html');
  const html = await readFile(file, 'utf8');
  assert.equal((html.match(/<title>/g) ?? []).length, 1, path);
  assert.equal((html.match(/rel="alternate"/g) ?? []).length, 7, path);
  assert.ok(html.includes('name="robots" content="index, follow"'), path);
  assert.ok(!/noindex|nofollow/.test(html), path);
  assert.ok(html.includes('rel="canonical"'), path);
  assert.ok(html.includes('<h1>'), path);
  const json = html.match(
    /<script type="application\/ld\+json">([\s\S]*?)<\/script>/,
  )?.[1];
  assert.ok(json, path);
  assert.equal(
    hash,
    `'sha256-${createHash('sha256').update(json).digest('base64')}'`,
    path,
  );
  const parsed: unknown = JSON.parse(json);
  assert.ok(parsed && typeof parsed === 'object', path);
}
assert.ok((await readFile('dist/robots.txt', 'utf8')).includes('Allow: /'));
assert.ok(!(await readFile('dist/robots.txt', 'utf8')).includes('Disallow:'));
console.log(
  'Verified 151 static HTML documents, metadata and exact JSON-LD CSP hashes.',
);
