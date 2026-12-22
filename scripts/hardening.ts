import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { securityHeaders } from '../src/security/headers.ts';
const raw: unknown = JSON.parse(
  await readFile('dist/security/jsonld-hashes.json', 'utf8'),
);
if (!raw || typeof raw !== 'object' || Array.isArray(raw))
  throw new Error('Invalid header manifest');
const entries = Object.entries(raw).map(([path, item]) => {
  const hash: unknown = item;
  if (
    typeof hash !== 'string' ||
    !/^'sha256-[a-zA-Z0-9+/]{43}='$/.test(hash) ||
    !/^\/[a-z0-9/-]*$/.test(path)
  )
    throw new Error('Invalid header mapping');
  return [path, hash] as const;
});
await mkdir('dist/security', { recursive: true });
await writeFile(
  'dist/security/jsonld-nginx.map',
  `map $request_uri $pqvault_original_path {\n  ~^(?<pqvault_path_without_query>[^?]*) $pqvault_path_without_query;\n}\nmap $pqvault_original_path $pqvault_jsonld {\n  default "";\n${entries.map(([path, hash]) => `  "${path}" "${hash}";`).join('\n')}\n}\n`,
);
const nginx = Object.entries(securityHeaders('$pqvault_jsonld'))
  .map(([name, value]) => `add_header ${name} "${value}" always;`)
  .join('\n');
await writeFile('dist/security/nginx-headers.conf', nginx + '\n');
const caddyMap = `map {http.request.orig_uri.path} {pqvault_jsonld} {\n  default ""\n${entries.map(([path, hash]) => `  ${path} "${hash}"`).join('\n')}\n}\n`;
const caddy = Object.entries(securityHeaders('{pqvault_jsonld}'))
  .map(([name, value]) => `  ${name} "${value}"`)
  .join('\n');
await writeFile(
  'dist/security/caddy-headers.caddy',
  caddyMap + 'header {\n' + caddy + '\n}\n',
);
const result = spawnSync('npm', ['sbom', '--sbom-format=cyclonedx'], {
  encoding: 'utf8',
});
if (result.status !== 0)
  throw new Error('SBOM generation failed: ' + result.stderr);
const bom: unknown = JSON.parse(result.stdout);
if (!bom || typeof bom !== 'object' || !('metadata' in bom))
  throw new Error('Invalid SBOM');
if ('serialNumber' in bom) delete bom.serialNumber;
if (
  bom.metadata &&
  typeof bom.metadata === 'object' &&
  'timestamp' in bom.metadata
)
  delete bom.metadata.timestamp;
const inventory = JSON.stringify(bom, null, 2) + '\n';
if (
  /(?:\/Users\/|\/home\/|pkgs\.visualstudio\.com|pkgs\.dev\.azure\.com|_authToken|https?:\/\/[^/"\s]+:[^@"\s]+@)/i.test(
    inventory,
  )
)
  throw new Error(
    'SBOM contains environment-specific or credential-shaped metadata',
  );
await writeFile('dist/sbom.cdx.json', inventory);
console.log(
  'Generated exact per-page CSP mappings, origin header includes and timestamp-free CycloneDX SBOM.',
);
