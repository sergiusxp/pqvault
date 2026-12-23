import { readFile, readdir, lstat } from 'node:fs/promises';
import { resolve, relative } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';

export async function verifySite(directory: string): Promise<string[]> {
  const root = resolve(directory);
  const raw: unknown = JSON.parse(
    await readFile(resolve(root, 'release-manifest.json'), 'utf8'),
  );
  if (
    !raw ||
    typeof raw !== 'object' ||
    !('files' in raw) ||
    !raw.files ||
    typeof raw.files !== 'object' ||
    Array.isArray(raw.files)
  )
    throw new Error('Invalid release manifest');
  const expected = new Map<string, string>();
  for (const [path, value] of Object.entries(raw.files)) {
    const hash: unknown = value;
    if (
      !/^[a-zA-Z0-9._/-]+$/.test(path) ||
      path.split('/').some((part) => !part || part === '.' || part === '..') ||
      path === 'release-manifest.json' ||
      typeof hash !== 'string' ||
      !/^[a-f0-9]{64}$/.test(hash)
    )
      throw new Error('Invalid manifest entry');
    expected.set(path, hash);
  }
  for (const required of [
    'index.html',
    'en/index.html',
    'security/nginx-headers.conf',
    'security/jsonld-nginx.map',
    'sbom.cdx.json',
  ])
    if (!expected.has(required)) throw new Error('Incomplete release');
  const actual: string[] = [];
  async function walk(path: string): Promise<void> {
    for (const entry of await readdir(path, { withFileTypes: true })) {
      const location = resolve(path, entry.name),
        info = await lstat(location);
      if (info.isSymbolicLink()) throw new Error('Symlinks are not allowed');
      if (info.isDirectory()) await walk(location);
      else if (info.isFile())
        actual.push(relative(root, location).replaceAll('\\', '/'));
      else throw new Error('Unsupported file type');
    }
  }
  await walk(root);
  for (const path of actual) {
    if (path === 'release-manifest.json') continue;
    const digest = createHash('sha256')
      .update(await readFile(resolve(root, path)))
      .digest('hex');
    if (expected.get(path) !== digest)
      throw new Error('Unexpected or changed release file: ' + path);
    expected.delete(path);
  }
  if (expected.size) throw new Error('Missing release files');
  return actual.sort();
}
if (
  process.argv[1] &&
  pathToFileURL(resolve(process.argv[1])).href === import.meta.url
) {
  const source = process.argv[2];
  if (!source) throw new Error('Usage: node verify-site.ts SOURCE');
  process.stdout.write((await verifySite(source)).join('\n') + '\n');
}
