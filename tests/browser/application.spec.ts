import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { expect, test } from '@playwright/test';
import type { Page, BrowserContext } from '@playwright/test';

const secret = 'PQVAULT_SYNTHETIC_PASSWORD_ONLY_9';
const marker = 'PQVAULT_SYNTHETIC_CONTENT_ONLY_9';
const content = Buffer.concat([
  Buffer.from(marker),
  Buffer.alloc(1024 * 1024 + 17, 42),
]);
const profile = 'argon2id-v19-m64-t3-p1';
async function navigate(page: Page, path: string) {
  await page.locator(`nav a[href="${path}"]`).click();
}
async function download(page: Page) {
  const pending = page.waitForEvent('download');
  await page
    .getByRole('link', { name: 'Download result', exact: true })
    .click();
  const result = await pending;
  const path = await result.path();
  if (!path) throw new Error('Missing local synthetic download');
  return { bytes: await readFile(path), name: result.suggestedFilename() };
}
async function run(page: Page) {
  await page.getByRole('button', { name: 'Run locally', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('Operation completed.');
}
async function chooseKey(page: Page, algorithm: string, kind: string) {
  const field = page.getByRole('combobox', { name: 'Key handle', exact: true });
  const id = await field
    .locator('option')
    .filter({ hasText: `${algorithm} · ${kind}` })
    .first()
    .getAttribute('value');
  if (!id) throw new Error('Missing expected recovered key');
  await field.selectOption(id);
}
async function observe(context: BrowserContext) {
  const unexpected: string[] = [];
  await context.route('**/*', async (route) => {
    const request = route.request(),
      url = new URL(request.url());
    // WebKit exposes local Blob reads to interception; these are not HTTP egress.
    if (
      url.protocol === 'blob:' &&
      url.origin === 'https://127.0.0.1:4175' &&
      request.method() === 'GET' &&
      request.postData() === null
    ) {
      await route.continue();
      return;
    }
    if (
      url.origin !== 'https://127.0.0.1:4175' ||
      request.method() !== 'GET' ||
      request.postData() !== null ||
      !(
        /^\/assets\/[A-Za-z0-9._-]+\.(js|css)$/.test(url.pathname) ||
        /^\/(?:en\/(?:key-generator|encrypt|decrypt|verify|signatures)?)?$/.test(
          url.pathname,
        )
      ) ||
      url.search !== '' ||
      request.url().includes(secret) ||
      request.url().includes(marker)
    ) {
      unexpected.push(request.method() + ' ' + url.pathname);
      await route.abort();
    } else await route.continue();
  });
  return unexpected;
}
async function noPersistence(page: Page) {
  expect(
    await page.evaluate(async () => ({
      local: Object.keys(localStorage),
      session: Object.keys(sessionStorage),
      caches: await caches.keys(),
      databases: await indexedDB.databases(),
      workers: (await navigator.serviceWorker.getRegistrations()).length,
    })),
  ).toEqual({ local: [], session: [], caches: [], databases: [], workers: 0 });
}

test('protected key recovery, public-key encryption, signatures and privacy', async ({
  page,
  context,
  browser,
}) => {
  console.log('Browser under test: ' + browser.version());
  const unexpected = await observe(context);
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  context.on('requestfailed', (request) =>
    errors.push(
      request.url() + ' ' + (request.failure()?.errorText ?? 'Request failed'),
    ),
  );
  await page.goto('/en/key-generator');
  await page
    .getByRole('combobox', { name: 'Algorithm', exact: true })
    .selectOption('both');
  await page
    .getByRole('button', { name: 'Generate key pair', exact: true })
    .click();
  await expect(page.getByRole('status')).toContainText('Operation completed.');
  await expect(page.locator('.key-card')).toHaveCount(4);
  const fingerprints = await page.locator('.key-card code').allTextContents();
  await page
    .locator('.key-card')
    .filter({
      has: page.getByRole('heading', {
        name: 'ML-KEM-768 · Public',
        exact: true,
      }),
    })
    .getByRole('button', { name: 'Export public key', exact: true })
    .click();
  await expect(page.getByRole('status')).toContainText('Operation completed.');
  expect((await download(page)).name).toBe('pqvault-ml-kem-768-public.pqvkey');
  const recovered: Buffer[] = [];
  for (const algorithm of ['ML-KEM-768', 'ML-DSA-65']) {
    await page
      .getByLabel('Password / key protection password', { exact: true })
      .fill(secret);
    await page
      .getByRole('combobox', {
        name: 'Argon2id memory profile (3 passes, 1 lane)',
        exact: true,
      })
      .selectOption(profile);
    await page
      .locator('.key-card')
      .filter({
        has: page.getByRole('heading', {
          name: algorithm + ' · Private',
          exact: true,
        }),
      })
      .getByRole('button', {
        name: 'Export protected private key',
        exact: true,
      })
      .click();
    await expect(page.getByRole('status')).toContainText(
      'Operation completed.',
    );
    const exported = await download(page);
    expect(exported.name).toBe(
      `pqvault-${algorithm.toLowerCase()}-private-protected.pqvkey`,
    );
    recovered.push(exported.bytes);
    await expect(
      page.getByLabel('Password / key protection password', { exact: true }),
    ).toHaveValue('');
  }
  await page
    .getByRole('button', { name: 'Clear temporary data', exact: true })
    .click();
  await expect(page.locator('.key-card')).toHaveCount(0);
  for (const bytes of recovered) {
    await page
      .getByLabel('Password / key protection password', { exact: true })
      .fill(secret);
    await page.getByLabel('Import .pqvkey', { exact: true }).setInputFiles({
      name: 'recovery.pqvkey',
      mimeType: 'application/octet-stream',
      buffer: bytes,
    });
    await page
      .locator('button')
      .filter({ hasText: /^Import \.pqvkey$/ })
      .click();
    await expect(page.getByRole('status')).toContainText(
      'Operation completed.',
    );
  }
  await expect(page.locator('.key-card')).toHaveCount(4);
  expect(await page.locator('.key-card code').allTextContents()).toEqual(
    fingerprints,
  );
  await navigate(page, '/en/encrypt');
  await page
    .getByRole('combobox', { name: 'Encryption mode', exact: true })
    .selectOption('kem');
  await chooseKey(page, 'ML-KEM-768', 'Public');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: '<img onerror=alert(1)>-synthetic.txt',
    mimeType: 'text/plain',
    buffer: content,
  });
  await run(page);
  const encrypted = await download(page);
  expect(encrypted.bytes.includes(content)).toBe(false);
  await navigate(page, '/en/decrypt');
  await chooseKey(page, 'ML-KEM-768', 'Private');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.pqvault',
    mimeType: 'application/octet-stream',
    buffer: encrypted.bytes,
  });
  await run(page);
  const decrypted = await download(page);
  expect(decrypted.bytes).toEqual(content);
  expect(decrypted.name).not.toContain('<');
  expect(await page.locator('main img').count()).toBe(0);
  await navigate(page, '/en/signatures');
  await chooseKey(page, 'ML-DSA-65', 'Private');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.txt',
    mimeType: 'text/plain',
    buffer: content,
  });
  await run(page);
  const signed = await download(page);
  await page
    .getByRole('combobox', { name: 'Signature operation', exact: true })
    .selectOption('verify');
  await chooseKey(page, 'ML-DSA-65', 'Public');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.pqvsig',
    mimeType: 'application/octet-stream',
    buffer: signed.bytes,
  });
  await run(page);
  expect((await download(page)).bytes).toEqual(content);
  await navigate(page, '/en/verify');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.txt',
    mimeType: 'text/plain',
    buffer: content,
  });
  await run(page);
  const hashReport: unknown = JSON.parse(
    (await download(page)).bytes.toString(),
  );
  expect(hashReport).toMatchObject({
    status: 'calculated',
    digest: createHash('sha256').update(content).digest('hex'),
  });
  await expect(
    page.getByRole('button', { name: 'Copy hash', exact: true }),
  ).toBeVisible();
  await page
    .getByRole('combobox', { name: 'Verification operation', exact: true })
    .selectOption('signature-report');
  await chooseKey(page, 'ML-DSA-65', 'Public');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.pqvsig',
    mimeType: 'application/octet-stream',
    buffer: signed.bytes,
  });
  await run(page);
  await expect(page.locator('.result pre')).toContainText('signature-valid');
  await expect(
    page.getByRole('button', { name: 'Copy hash', exact: true }),
  ).toHaveCount(0);
  await navigate(page, '/en/decrypt');
  await chooseKey(page, 'ML-KEM-768', 'Private');
  const modified = Buffer.from(encrypted.bytes);
  modified[modified.length - 1] = (modified.at(-1) ?? 0) ^ 1;
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'modified.pqvault',
    mimeType: 'application/octet-stream',
    buffer: modified,
  });
  await page.getByRole('button', { name: 'Run locally', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('AUTHENTICATION_FAILED');
  await expect(
    page.getByRole('link', { name: 'Download result', exact: true }),
  ).toHaveCount(0);
  await noPersistence(page);
  expect(unexpected).toEqual([]);
  expect(errors).toEqual([]);
});

test('password roundtrip, failed authentication and cancellation never publish incomplete output', async ({
  page,
  context,
}) => {
  const unexpected = await observe(context);
  await page.goto('/en/encrypt');
  await page
    .getByLabel('Password / key protection password', { exact: true })
    .fill(secret);
  await page
    .getByRole('combobox', {
      name: 'Argon2id memory profile (3 passes, 1 lane)',
      exact: true,
    })
    .selectOption(profile);
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'empty.txt',
    mimeType: 'text/plain',
    buffer: Buffer.alloc(0),
  });
  await run(page);
  const encrypted = await download(page);
  await navigate(page, '/en/decrypt');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'empty.pqvault',
    mimeType: 'application/octet-stream',
    buffer: encrypted.bytes,
  });
  await page
    .getByLabel('Password / key protection password', { exact: true })
    .fill('WRONG_SYNTHETIC_PASSWORD');
  await page.getByRole('button', { name: 'Run locally', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('AUTHENTICATION_FAILED');
  await expect(
    page.getByRole('link', { name: 'Download result', exact: true }),
  ).toHaveCount(0);
  await page
    .getByLabel('Password / key protection password', { exact: true })
    .fill(secret);
  await run(page);
  expect((await download(page)).bytes.length).toBe(0);
  await navigate(page, '/en/encrypt');
  await page
    .getByLabel('Password / key protection password', { exact: true })
    .fill(secret);
  await page
    .getByRole('combobox', {
      name: 'Argon2id memory profile (3 passes, 1 lane)',
      exact: true,
    })
    .selectOption('argon2id-v19-m256-t3-p1');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'cancel.txt',
    mimeType: 'text/plain',
    buffer: content,
  });
  await page.getByRole('button', { name: 'Run locally', exact: true }).click();
  await page
    .getByRole('button', { name: 'Cancel and clear keys', exact: true })
    .click();
  await expect(page.getByRole('status')).toContainText(
    'Temporary references and worker keys cleared',
  );
  await expect(
    page.getByRole('button', { name: 'Run locally', exact: true }),
  ).toBeEnabled();
  await expect(
    page.getByRole('link', { name: 'Download result', exact: true }),
  ).toHaveCount(0);
  await noPersistence(page);
  expect(unexpected).toEqual([]);
});

test('clearing while a report Blob is being read cannot resurrect output', async ({
  page,
  context,
}) => {
  const unexpected = await observe(context);
  await page.goto('/en/verify');
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.txt',
    mimeType: 'text/plain',
    buffer: content,
  });
  await page.evaluate(() => {
    // Capture the intrinsic before replacement; bind it to each Blob below.
    // eslint-disable-next-line @typescript-eslint/unbound-method
    const text = Blob.prototype.text;
    Blob.prototype.text = function (this: Blob) {
      const readText = text.bind(this);
      return new Promise<string>((resolve, reject) => {
        addEventListener(
          'pqvault-test-unblock-report',
          () => {
            void readText().then(resolve, reject);
          },
          { once: true },
        );
        document.documentElement.dataset.reportRead = 'pending';
      });
    };
  });
  await page.getByRole('button', { name: 'Run locally', exact: true }).click();
  await expect(page.locator('html')).toHaveAttribute(
    'data-report-read',
    'pending',
  );
  await page
    .getByRole('button', { name: 'Cancel and clear keys', exact: true })
    .click();
  await page.evaluate(async () => {
    dispatchEvent(new Event('pqvault-test-unblock-report'));
    await new Promise<void>((resolve) =>
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          resolve();
        });
      }),
    );
  });
  await expect(page.getByRole('status')).toContainText(
    'Temporary references and worker keys cleared',
  );
  await expect(
    page.getByRole('link', { name: 'Download result', exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole('button', { name: 'Run locally', exact: true }),
  ).toBeEnabled();
  await page.getByLabel('Select file', { exact: true }).setInputFiles({
    name: 'synthetic.txt',
    mimeType: 'text/plain',
    buffer: content,
  });
  await page
    .getByRole('combobox', { name: 'Language', exact: true })
    .selectOption('it');
  await page.goBack();
  await expect(page.locator('html')).toHaveAttribute('lang', 'en');
  await expect(page.locator('input[type="file"]')).toHaveValue('');
  expect(unexpected).toEqual([]);
});

test('static localized content, strict headers and real errors', async ({
  browser,
  request,
}) => {
  const context = await browser.newContext({
    javaScriptEnabled: false,
    serviceWorkers: 'block',
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();
  for (const [locale, prefix] of [
    ['en', 'docs'],
    ['it', 'documentazione'],
    ['es', 'documentacion'],
    ['uk', 'docs'],
    ['cs', 'dokumentace'],
    ['ru', 'docs'],
  ] as const) {
    const response = await page.goto(
      `https://127.0.0.1:4175/${locale}/${prefix}/ml-kem-768`,
    );
    expect(response?.status()).toBe(200);
    await expect(page.locator('html')).toHaveAttribute('lang', locale);
    await expect(page.locator('h1')).not.toBeEmpty();
    await expect(page.locator('link[rel="alternate"][hreflang]')).toHaveCount(
      7,
    );
    const headers = response?.headers();
    expect(headers?.['content-security-policy']).toContain(
      "connect-src 'none'",
    );
    expect(headers?.['content-security-policy']).toContain("'sha256-");
    expect(headers?.['content-security-policy']).not.toMatch(
      /unsafe-inline|unsafe-eval/,
    );
    expect(headers?.['x-frame-options']).toBe('DENY');
    expect(headers?.['x-content-type-options']).toBe('nosniff');
    expect(headers?.['referrer-policy']).toBe('no-referrer');
  }
  const missing = await request.get('/not-a-route');
  expect(missing.status()).toBe(404);
  expect(missing.headers()['x-frame-options']).toBe('DENY');
  const post = await request.post('/en/encrypt', {
    data: 'SYNTHETIC_NON_SECRET',
  });
  expect(post.status()).toBe(405);
  const robots = await request.get('/robots.txt');
  expect(await robots.text()).toContain('Allow: /');
  expect(await robots.text()).not.toContain('Disallow:');
  await context.close();
});

test('CSP blocks same-origin transmission and executable sinks; embedding is refused', async ({
  page,
  browserName,
  context,
}) => {
  await page.goto('/en/');
  expect(
    await page.evaluate(async () => {
      try {
        await fetch('/privacy-probe', {
          method: 'POST',
          body: 'SYNTHETIC_TEST_ONLY',
        });
        return false;
      } catch {
        return true;
      }
    }),
  ).toBe(true);
  if (browserName === 'chromium') {
    expect(
      await page.evaluate(() => {
        try {
          document.createElement('div').innerHTML = '<b>synthetic</b>';
          return false;
        } catch {
          return true;
        }
      }),
    ).toBe(true);
    await navigate(page, '/en/key-generator');
    await page
      .getByRole('button', { name: 'Generate key pair', exact: true })
      .click();
    await expect(page.locator('.key-card')).toHaveCount(2);
    expect(
      await page.evaluate(() => {
        try {
          new Worker(location.origin + '/assets/unapproved.js');
          return false;
        } catch {
          return true;
        }
      }),
    ).toBe(true);
  }
  const embedding = await context.newPage();
  const refusals: string[] = [];
  embedding.on('console', (message) => refusals.push(message.text()));
  let requested = false;
  await embedding.route('https://127.0.0.1:4175/en/', async (route) => {
    requested = true;
    await route.continue();
  });
  await embedding.setContent(
    '<iframe src="https://127.0.0.1:4175/en/"></iframe>',
  );
  expect(requested).toBe(true);
  expect(refusals.join('\n')).toMatch(/frame-ancestors|X-Frame-Options/i);
  // Firefox may display its own error-page heading after refusing the frame.
  await expect(
    embedding
      .frameLocator('iframe')
      .locator('nav[aria-label="PQVault"], main#content'),
  ).toHaveCount(0);
});

test('mobile layout and locale URL selection remain usable', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto('/en/');
  await page
    .getByRole('combobox', { name: 'Language', exact: true })
    .selectOption('it');
  await expect(page).toHaveURL(/\/it\/$/);
  await expect(page.locator('html')).toHaveAttribute('lang', 'it');
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.locator('nav a[href="/it/cifra-file"]').click();
  await expect(page.locator('form')).toBeVisible();
  expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([
    'pqvault.locale',
  ]);
});
