import { readFile, mkdir, writeFile, rm } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { build } from 'vite';
import react from '@vitejs/plugin-react';
import type { StaticModel } from '../src/prerender';

function escape(value: string) {
  return value.replace(
    /[&<>"']/g,
    (character) =>
      ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[
        character
      ] ?? character,
  );
}
function isRenderer(value: unknown): value is {
  render(path: string): Promise<string>;
  staticModel(): StaticModel;
} {
  return (
    !!value &&
    typeof value === 'object' &&
    'render' in value &&
    typeof value.render === 'function' &&
    'staticModel' in value &&
    typeof value.staticModel === 'function'
  );
}
const output = resolve('node_modules/.cache/pqvault-prerender');
await build({
  configFile: false,
  logLevel: 'error',
  plugins: [react()],
  build: {
    ssr: 'src/prerender.tsx',
    outDir: output,
    emptyOutDir: true,
    target: 'es2023',
    rolldownOptions: { output: { entryFileNames: 'render.mjs' } },
  },
});
try {
  const renderer: unknown = await import(
    pathToFileURL(resolve(output, 'render.mjs')).href
  );
  if (!isRenderer(renderer)) throw new Error('Invalid prerender module');
  const template = await readFile('dist/index.html', 'utf8');
  const hashes: Record<string, string> = {};
  const { routes, metadataByPath, documents, origin } = renderer.staticModel();
  for (const path of ['/', ...routes]) {
    const meta = metadataByPath[path];
    if (!meta) throw new Error('Missing route metadata');
    const jsonld = JSON.stringify(meta.jsonld).replace(/</g, '\\u003c');
    hashes[path] =
      `'sha256-${createHash('sha256').update(jsonld).digest('base64')}'`;
    const head = `<title>${escape(meta.title)}</title>
<meta name="description" content="${escape(meta.description)}">
<meta name="robots" content="noindex, nofollow">
<link rel="canonical" href="${meta.canonical}">
${meta.alternates.map((item) => `<link rel="alternate" hreflang="${item.language}" href="${item.url}">`).join('\n')}
<link rel="alternate" hreflang="x-default" href="${meta.alternates[0]?.url ?? origin + '/en/'}">
<meta property="og:type" content="website"><meta property="og:title" content="${escape(meta.title)}">
<meta property="og:description" content="${escape(meta.description)}"><meta property="og:url" content="${meta.canonical}">
<meta property="og:locale" content="${meta.locale}"><meta property="og:image" content="${origin}/social-card.svg">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${escape(meta.title)}">
<meta name="twitter:description" content="${escape(meta.description)}"><meta name="twitter:image" content="${origin}/social-card.svg">
<script type="application/ld+json">${jsonld}</script>`;
    const body = await renderer.render(path);
    const html = template
      .replace(/<title>[\s\S]*?<\/title>/, '')
      .replace(/<meta\s+name="(?:description|robots)"[\s\S]*?>/g, '')
      .replace('<html lang="en">', `<html lang="${meta.locale}">`)
      .replace('</head>', head + '</head>')
      .replace('<div id="root"></div>', `<div id="root">${body}</div>`);
    const file = resolve(
      'dist',
      path.endsWith('/') ? `.${path}index.html` : `.${path}.html`,
    );
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, html);
  }
  await mkdir('dist/security', { recursive: true });
  await writeFile(
    'dist/security/jsonld-hashes.json',
    JSON.stringify(hashes, null, 2) + '\n',
  );
  const urls = routes.map((path) => {
    const meta = metadataByPath[path];
    if (!meta) throw new Error('Missing metadata');
    return `<url><loc>${meta.canonical}</loc>${meta.alternates.map((item) => `<xhtml:link rel="alternate" hreflang="${item.language}" href="${item.url}"/>`).join('')}<xhtml:link rel="alternate" hreflang="x-default" href="${meta.alternates[0]?.url ?? origin + '/en/'}"/></url>`;
  });
  await writeFile(
    'dist/sitemap.xml',
    `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">${urls.join('')}</urlset>\n`,
  );
  await writeFile(
    'dist/robots.txt',
    `User-agent: *\nDisallow: /\n# Experimental local build. Indexing requires release approval.\nSitemap: ${origin}/sitemap.xml\n`,
  );
  const summary =
    '# PQVault\n\nExperimental browser-local security platform. No uploads, accounts or telemetry. NOT independently audited or production-ready.\n\nAlgorithms: ML-KEM-768, ML-DSA-65 / HashML-DSA-65-SHA-512, AES-256-GCM, HKDF-SHA-384, Argon2id, SHA-256/384/512.\n\nPrivate keys stay in dedicated workers; files are processed locally. Memory output and signed containers: 64 MiB total. Hashing and encrypted engine input: 1 GiB application cap, not a memory benchmark. A compromised origin, Cloudflare proxy, browser or device can expose secrets. Clearing is best effort. No zero-knowledge proof or certification claim.\n\nLanguages: English, Italian, Spanish, Ukrainian, Czech, Russian. Repository: not publicly published; publication is a later release step. No public repository URL is asserted.\n\n';
  let full = summary;
  for (const [path, content] of Object.entries(documents)) {
    await mkdir(dirname(resolve('dist', path)), { recursive: true });
    await writeFile(resolve('dist', path), content);
    full += '\n' + content;
  }
  await writeFile(
    'dist/llms.txt',
    summary + routes.map((path) => `- ${origin + path}`).join('\n') + '\n',
  );
  await writeFile('dist/llms-full.txt', full);
  await writeFile(
    'dist/404.html',
    template.replace(
      '<div id="root"></div>',
      `<div id="root">${await renderer.render('/not-found')}</div>`,
    ),
  );
  console.log(
    `Prerendered ${String(routes.length)} localized pages and English root; indexing stays disabled.`,
  );
} finally {
  await rm(output, { recursive: true });
}
