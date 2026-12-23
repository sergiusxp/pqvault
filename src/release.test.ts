import { afterEach, describe, expect, it } from 'vitest';
import {
  mkdtemp,
  mkdir,
  writeFile,
  readFile,
  rm,
  symlink,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { verifySite } from '../deploy/verify-site.ts';
const temporary: string[] = [];
afterEach(async () => {
  for (const directory of temporary.splice(0))
    await rm(directory, { recursive: true });
});
async function fixture() {
  const directory = await mkdtemp(join(tmpdir(), 'pqvault-release-test-'));
  temporary.push(directory);
  const files: Record<string, string> = {};
  for (const name of [
    'index.html',
    'en/index.html',
    'security/nginx-headers.conf',
    'security/jsonld-nginx.map',
    'sbom.cdx.json',
  ]) {
    const data = 'SYNTHETIC RELEASE ' + name;
    await mkdir(dirname(join(directory, name)), { recursive: true });
    await writeFile(join(directory, name), data);
    files[name] = createHash('sha256').update(data).digest('hex');
  }
  await writeFile(
    join(directory, 'release-manifest.json'),
    JSON.stringify({ files }),
  );
  return directory;
}
describe('release staging integrity boundary', () => {
  it('accepts a complete matching tree and returns only verified paths', async () => {
    const directory = await fixture();
    expect(await verifySite(directory)).toContain('release-manifest.json');
  });
  it('rejects changed or missing files', async () => {
    const directory = await fixture();
    await writeFile(join(directory, 'index.html'), 'CHANGED');
    await expect(verifySite(directory)).rejects.toThrow('changed');
    await rm(join(directory, 'index.html'));
    await expect(verifySite(directory)).rejects.toThrow(
      'Missing release files',
    );
  });
  it('rejects extra files, including accidental secret-shaped filenames', async () => {
    const directory = await fixture();
    await writeFile(join(directory, '.env'), 'SYNTHETIC');
    await expect(verifySite(directory)).rejects.toThrow('Unexpected');
  });
  it('rejects symlinks and traversal entries before transfer', async () => {
    const directory = await fixture();
    await symlink('index.html', join(directory, 'extra.html'));
    await expect(verifySite(directory)).rejects.toThrow('Symlinks');
    const raw: unknown = JSON.parse(
      await readFile(join(directory, 'release-manifest.json'), 'utf8'),
    );
    if (
      !raw ||
      typeof raw !== 'object' ||
      !('files' in raw) ||
      !raw.files ||
      typeof raw.files !== 'object'
    )
      throw new Error('Bad test fixture');
    Object.defineProperty(raw.files, '../../outside', {
      value: '0'.repeat(64),
      enumerable: true,
    });
    await writeFile(
      join(directory, 'release-manifest.json'),
      JSON.stringify(raw),
    );
    await expect(verifySite(directory)).rejects.toThrow(
      'Invalid manifest entry',
    );
  });
});
