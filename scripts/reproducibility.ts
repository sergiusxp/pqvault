import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
async function manifest(path = 'dist'): Promise<Record<string, string>> {
  const output: Record<string, string> = {};
  for (const item of (await readdir(path, { withFileTypes: true })).sort(
    (a, b) => a.name.localeCompare(b.name),
  )) {
    const file = path + '/' + item.name;
    if (item.isDirectory()) Object.assign(output, await manifest(file));
    else
      output[file] = createHash('sha256')
        .update(await readFile(file))
        .digest('hex');
  }
  return output;
}
function build() {
  const result = spawnSync('npm', ['run', 'build'], { stdio: 'inherit' });
  if (result.status !== 0) throw new Error('Reproducibility build failed');
}
build();
const first = await manifest();
build();
const second = await manifest();
const paths = [...new Set([...Object.keys(first), ...Object.keys(second)])];
const changed = paths.filter((path) => first[path] !== second[path]);
if (changed.length)
  throw new Error('Nonreproducible outputs: ' + changed.join(', '));
console.log(
  `Two local builds match: ${String(paths.length)} files. Tree SHA-256: ${createHash('sha256').update(JSON.stringify(second)).digest('hex')}`,
);
