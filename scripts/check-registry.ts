import { readFile } from 'node:fs/promises';
const raw: unknown = JSON.parse(await readFile('package.json', 'utf8'));
if (
  !raw ||
  typeof raw !== 'object' ||
  !('dependencies' in raw) ||
  !('devDependencies' in raw)
)
  throw new Error('Invalid dependency manifest');
let missing = false;
for (const group of [raw.dependencies, raw.devDependencies]) {
  if (!group || typeof group !== 'object' || Array.isArray(group))
    throw new Error('Invalid dependencies');
  for (const [name, entry] of Object.entries(group)) {
    const version: unknown = entry;
    if (
      typeof version !== 'string' ||
      !/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(version)
    )
      throw new Error('Dependencies must be exact-pinned');
    const url = 'https://registry.npmjs.org/' + encodeURIComponent(name);
    const response = await fetch(url + '/' + version);
    if (response.ok) {
      console.log(name + '@' + version + ' publicly available');
    } else {
      missing = true;
      const latest = await fetch(url + '/latest');
      const doc: unknown = latest.ok ? await latest.json() : null;
      if (doc && typeof doc === 'object') {
        const fields: Record<string, unknown> = {
          name,
          pinned: version,
          status: response.status,
        };
        for (const key of [
          'version',
          'engines',
          'peerDependencies',
          'dependencies',
        ])
          if (key in doc) fields[key] = Reflect.get(doc, key);
        console.log(JSON.stringify(fields));
      } else
        console.log(
          name +
            '@' +
            version +
            ' unavailable; status ' +
            String(response.status),
        );
    }
  }
}
if (missing)
  throw new Error(
    'Public dependency resolution gate failed; see metadata above',
  );
