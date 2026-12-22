import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { format, resolveConfig } from 'prettier';

const nistCommit = '3adf0837732eab0f801b387692b2db2166687208';
const nistBase = `https://raw.githubusercontent.com/usnistgov/ACVP-Server/${nistCommit}/`;
const output = new URL('../tests/vectors/', import.meta.url);
const formatting = await resolveConfig(
  new URL('../package.json', import.meta.url),
);
const sources: Array<{ url: string; sha256: string }> = [];

async function writeJson(name: string, value: unknown): Promise<void> {
  await writeFile(
    new URL(name, output),
    await format(JSON.stringify(value), { ...formatting, parser: 'json' }),
  );
}

interface TestCase {
  tcId: number;
  [key: string]: string | number | boolean;
}

interface Group {
  tgId: number;
  parameterSet: string;
  function?: string;
  signatureInterface?: string;
  preHash?: string;
  deterministic?: boolean;
  tests: TestCase[];
}

interface VectorSet {
  algorithm: string;
  mode: string;
  revision: string;
  testGroups: Group[];
}

async function download(url: string): Promise<Uint8Array> {
  const response = await fetch(url);
  if (!response.ok)
    throw new Error(`Vector download failed: HTTP ${String(response.status)}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  sources.push({
    url,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  });
  return bytes;
}

async function vectorSet(url: string): Promise<VectorSet> {
  const data = JSON.parse(
    new TextDecoder().decode(await download(url)),
  ) as VectorSet;
  if (!Array.isArray(data.testGroups)) throw new Error('Invalid vector source');
  return data;
}

const names = [
  'ML-KEM-keyGen-FIPS203',
  'ML-KEM-encapDecap-FIPS203',
  'ML-DSA-keyGen-FIPS204',
  'ML-DSA-sigGen-FIPS204',
  'ML-DSA-sigVer-FIPS204',
];
const selected = [];
for (const name of names) {
  const base = `${nistBase}gen-val/json-files/${name}/`;
  const prompt = await vectorSet(`${base}prompt.json`);
  const expected = await vectorSet(`${base}expectedResults.json`);
  for (const group of prompt.testGroups) {
    if (!['ML-KEM-768', 'ML-DSA-65'].includes(group.parameterSet)) continue;
    if (group.signatureInterface && group.signatureInterface !== 'external')
      continue;
    if (group.function?.endsWith('KeyCheck')) continue;
    let tests = group.tests;
    if (group.preHash === 'preHash') {
      tests = tests.filter((test) => test.hashAlg === 'SHA2-512');
    } else if (prompt.mode !== 'sigVer') {
      tests = tests.slice(0, 3);
    }
    if (tests.length === 0) continue;
    const expectedGroup = expected.testGroups.find(
      (item) => item.tgId === group.tgId,
    );
    if (!expectedGroup) throw new Error('Missing matching expected group');
    const metadata = { ...group, tests: undefined };
    selected.push({
      source: name,
      algorithm: prompt.algorithm,
      mode: prompt.mode,
      revision: prompt.revision,
      ...metadata,
      tests: tests.map((input) => {
        const result = expectedGroup.tests.find(
          (item) => item.tcId === input.tcId,
        );
        if (!result) throw new Error('Missing matching expected test');
        return { input, expected: result };
      }),
    });
  }
}

const zip = await download(
  'https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip',
);
const gcmText = execFileSync(
  'python3',
  [
    '-c',
    'import io,sys,zipfile; z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())); sys.stdout.buffer.write(z.read("gcmEncryptExtIV256.rsp"))',
  ],
  { input: zip, maxBuffer: 16 * 1024 * 1024 },
).toString('utf8');
const gcmCases: Array<Record<string, string>> = [];
let parameters: Record<string, string> = {};
let test: Record<string, string> = {};
function finishCase() {
  if (
    parameters.IVlen === '96' &&
    parameters.Taglen === '128' &&
    ['0', '128'].includes(parameters.PTlen ?? '') &&
    ['0', '128'].includes(parameters.AADlen ?? '') &&
    test.Count === '0' &&
    Object.hasOwn(test, 'Tag')
  ) {
    gcmCases.push({ ...parameters, ...test });
  }
  test = {};
}
for (const raw of gcmText.split(/\r?\n/)) {
  const line = raw.trim();
  const parameter = /^\[(\w+) = (\d+)\]$/.exec(line);
  if (parameter) {
    finishCase();
    const [, key, value] = parameter;
    if (!key || !value) throw new Error('Malformed GCM parameter');
    if (key === 'Keylen') parameters = {};
    parameters[key] = value;
    continue;
  }
  const field = /^(\w+) = ?([0-9a-f]*)$/i.exec(line);
  if (field) {
    const [, key, value] = field;
    if (!key || value === undefined) throw new Error('Malformed GCM field');
    if (key === 'Count') finishCase();
    test[key] = value;
  }
}
finishCase();
if (gcmCases.length !== 4)
  throw new Error(`Expected four GCM cases, got ${String(gcmCases.length)}`);

const wycheproofCommit = 'cb2308fa39a7451e03405ef4796d62dc9924d82d';
const wycheproofBase = `https://raw.githubusercontent.com/C2SP/wycheproof/${wycheproofCommit}/`;
interface HkdfCase {
  tcId: number;
  ikm: string;
  salt: string;
  info: string;
  size: number;
  okm: string;
  result: string;
}
const hkdfSource = JSON.parse(
  new TextDecoder().decode(
    await download(`${wycheproofBase}testvectors_v1/hkdf_sha384_test.json`),
  ),
) as { testGroups: Array<{ tests: HkdfCase[] }> };
const validHkdf = hkdfSource.testGroups
  .flatMap((group) => group.tests)
  .filter(
    (item) =>
      item.result === 'valid' &&
      item.size <= 64 &&
      item.ikm.length > 0 &&
      item.ikm.length <= 2048 &&
      item.salt.length <= 2048 &&
      item.info.length <= 2048,
  );
const hkdfCases = [
  ...validHkdf.filter((item) => [1, 4, 5, 6].includes(item.tcId)),
  ...validHkdf.filter((item) => item.salt.length > 0).slice(0, 3),
];
if (hkdfCases.length !== 7)
  throw new Error('Expected seven SHA-384 HKDF cases');
const wycheproofLicense = await download(`${wycheproofBase}LICENSE`);

const noticeText = new TextDecoder().decode(
  await download(`${nistBase}README.md`),
);
const notice = noticeText
  .slice(
    noticeText.lastIndexOf('## License'),
    noticeText.lastIndexOf('## Contributions'),
  )
  .trim();
if (!notice.startsWith('## License')) throw new Error('NIST notice not found');
await mkdir(output, { recursive: true });
await writeJson('nist-acvp.json', selected);
await writeJson('nist-aes-gcm.json', gcmCases);
await writeJson('hkdf-sha384.json', hkdfCases);
await writeFile(new URL('WYCHEPROOF-LICENSE.txt', output), wycheproofLicense);
await writeFile(
  new URL('NIST-NOTICE.txt', output),
  `Source: National Institute of Standards and Technology (NIST).\nModified 2026-12-22: selected parameter sets/cases and joined prompt/expected by tgId/tcId; GCM response cases extracted without changing vector bytes.\n\n${notice}\n`,
);
await writeJson('provenance.json', {
  nistCommit,
  wycheproofCommit,
  generator: 'scripts/vendor-vectors.ts',
  sources,
});
console.log(
  `Vendored ${String(selected.reduce((sum, group) => sum + group.tests.length, 0))} ACVP, ${String(gcmCases.length)} AES-GCM and seven HKDF cases.`,
);
