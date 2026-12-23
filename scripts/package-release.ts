import {
  cp,
  mkdir,
  readFile,
  writeFile,
  mkdtemp,
  rm,
  readdir,
  utimes,
} from 'node:fs/promises';
import { resolve, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { createGzip } from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { verifySite } from '../deploy/verify-site.ts';

const pkg: unknown = JSON.parse(await readFile('package.json', 'utf8'));
if (
  !pkg ||
  typeof pkg !== 'object' ||
  !('version' in pkg) ||
  typeof pkg.version !== 'string' ||
  !/^\d+\.\d+\.\d+-[a-zA-Z0-9.-]+$/.test(pkg.version)
)
  throw new Error('Only experimental prerelease bundles are supported');
const version = pkg.version;
const revision = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' });
if (revision.status !== 0 || !/^[a-f0-9]{40,64}$/.test(revision.stdout.trim()))
  throw new Error('Missing source revision');
await mkdir('release', { recursive: true });
await mkdir('node_modules/.cache', { recursive: true });
const staging = await mkdtemp(resolve('node_modules/.cache/pqvault-release-'));
async function files(path: string): Promise<string[]> {
  const output: string[] = [];
  for (const entry of await readdir(path, { withFileTypes: true })) {
    const next = resolve(path, entry.name);
    if (entry.isSymbolicLink()) throw new Error('Release symlink rejected');
    if (entry.isDirectory()) output.push(...(await files(next)));
    else if (entry.isFile()) output.push(next);
    else throw new Error('Unsupported release file');
  }
  return output.sort();
}
try {
  const site = resolve(staging, 'site');
  await cp('dist', site, { recursive: true });
  const hashes: Record<string, string> = {};
  for (const path of await files(site))
    hashes[relative(site, path).replaceAll('\\', '/')] = createHash('sha256')
      .update(await readFile(path))
      .digest('hex');
  await writeFile(
    resolve(site, 'release-manifest.json'),
    JSON.stringify(
      {
        version,
        sourceRevision: revision.stdout.trim(),
        experimental: true,
        independentlyAudited: false,
        files: hashes,
      },
      null,
      2,
    ) + '\n',
  );
  await verifySite(site);
  const archives: string[] = [];
  for (const kind of ['offline', 'deploy']) {
    const name = `pqvault-v${version}-${kind}`,
      directory = resolve(staging, name);
    await mkdir(directory);
    await cp(site, resolve(directory, kind === 'offline' ? 'dist' : 'site'), {
      recursive: true,
    });
    await cp('LICENSE', resolve(directory, 'LICENSE'));
    await cp('docs/HARDENING.md', resolve(directory, 'HARDENING.md'));
    if (kind === 'offline') {
      await mkdir(resolve(directory, 'scripts'), { recursive: true });
      await mkdir(resolve(directory, 'src/security'), { recursive: true });
      await cp(
        'scripts/serve-built.ts',
        resolve(directory, 'scripts/serve-built.ts'),
      );
      await cp(
        'src/security/headers.ts',
        resolve(directory, 'src/security/headers.ts'),
      );
      await cp('docs/OFFLINE.md', resolve(directory, 'README.md'));
    } else {
      await cp('deploy', resolve(directory, 'operator'), { recursive: true });
      await cp('docs/DEPLOYMENT.md', resolve(directory, 'README.md'));
    }
    const contents = await files(directory);
    for (const path of contents) await utimes(path, 0, 0);
    const archive = resolve('release', name + '.tar.gz');
    const tarPath = resolve(staging, name + '.tar');
    const normalized =
      process.platform === 'linux'
        ? ['--owner=0', '--group=0', '--numeric-owner']
        : ['--uid', '0', '--gid', '0', '--uname', '', '--gname', ''];
    const result = spawnSync(
      'tar',
      [
        ...normalized,
        '--format=ustar',
        '-cf',
        tarPath,
        '-C',
        staging,
        '-T',
        '-',
      ],
      {
        input:
          contents.map((path) => relative(staging, path)).join('\n') + '\n',
        encoding: 'utf8',
      },
    );
    if (result.status !== 0)
      throw new Error('Archive creation failed: ' + result.stderr);
    await pipeline(
      createReadStream(tarPath),
      createGzip({ level: 9 }),
      createWriteStream(archive),
    );
    archives.push(archive);
  }
  const sbom = resolve('release', `pqvault-v${version}-sbom.cdx.json`);
  await cp('dist/sbom.cdx.json', sbom);
  archives.push(sbom);
  await writeFile(
    'release/SHA256SUMS',
    (
      await Promise.all(
        archives.map(
          async (path) =>
            createHash('sha256')
              .update(await readFile(path))
              .digest('hex') +
            '  ' +
            relative(resolve('release'), path),
        ),
      )
    ).join('\n') + '\n',
  );
  console.log(
    'Prepared experimental offline/deployment archives, SBOM and checksums.',
  );
} finally {
  await rm(staging, { recursive: true });
}
