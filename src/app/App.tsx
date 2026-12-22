import { useEffect, useRef, useState } from 'react';
import type { SyntheticEvent, MouseEvent } from 'react';
import { useTranslation } from 'react-i18next';
import i18n from '../i18n';
import { CryptoBroker, safeDownloadName } from '../services/broker';
import type { Command, BrokerResult } from '../services/broker';
import { CryptoError } from '../crypto/errors';
import type { Argon2Profile } from '../crypto/kdf/argon2id';
import type { WorkerKey } from '../workers/protocol';
import {
  pages,
  pageUrl as routeUrl,
  resolvePage,
  localeFromPath,
  locales,
  localeNames,
  isLocale,
  guideUrl,
  resolveGuide,
} from './routes';
import type { Page } from './routes';
import { guideIds, guides, guideReference } from '../content/guides';
import { metadata } from '../seo/metadata';

function browserPreference() {
  if (typeof window === 'undefined' || location.pathname !== '/')
    return { suggested: '', error: false };
  let preferred = navigator.language.split('-')[0] ?? 'en',
    error = false;
  try {
    const saved = localStorage.getItem('pqvault.locale');
    if (saved && isLocale(saved)) preferred = saved;
  } catch {
    error = true;
  }
  return {
    suggested: isLocale(preferred) && preferred !== 'en' ? preferred : '',
    error,
  };
}

export function App({ initialPath }: { initialPath?: string }) {
  const { t } = useTranslation();
  const [currentPath, setCurrentPath] = useState(
    initialPath ?? (typeof window === 'undefined' ? '/' : location.pathname),
  );
  const [locale, setLocale] = useState(() =>
    localeFromPath(
      initialPath ?? (typeof window === 'undefined' ? '/' : location.pathname),
    ),
  );
  const [preference] = useState(browserPreference);
  const [suggested, setSuggested] = useState(preference.suggested);
  const [preferenceError, setPreferenceError] = useState(preference.error);
  function pageUrl(target: Page) {
    return routeUrl(target, locale);
  }
  const guideId = resolveGuide(currentPath);
  const entry = guideId ? guides[locale][guideId] : undefined;
  const [page, setPage] = useState<Page | undefined>(() =>
    resolvePage(
      initialPath ?? (typeof window === 'undefined' ? '/' : location.pathname),
    ),
  );
  const [keys, setKeys] = useState<WorkerKey[]>([]);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('ready');
  const [errorCode, setErrorCode] = useState('');
  const [progress, setProgress] = useState(0);
  const [fileSize, setFileSize] = useState<number | null>(null);
  const [mode, setMode] = useState('password');
  const [operation, setOperation] = useState('hash');
  const [result, setResult] = useState<{
    url: string;
    name: string;
    text: string;
    digest?: string;
  } | null>(null);
  const broker = useRef<CryptoBroker | null>(null);
  const file = useRef<File | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const generation = useRef(0);
  function invalidateGeneration() {
    generation.current++;
  }
  useEffect(() => {
    const pop = () => {
      invalidateGeneration();
      broker.current?.clear();
      setBusy(false);
      setKeys([]);
      file.current = null;
      setFileSize(null);
      form.current?.reset();
      setResult(null);
      setStatus('cleared');
      setErrorCode('');
      setPage(resolvePage(location.pathname));
      setCurrentPath(location.pathname);
      const selected = localeFromPath(location.pathname);
      setLocale(selected);
      void i18n.changeLanguage(selected).catch(() => {
        setPreferenceError(true);
      });
    };
    addEventListener('popstate', pop);
    return () => {
      invalidateGeneration();
      removeEventListener('popstate', pop);
      broker.current?.clear();
    };
  }, []);
  useEffect(() => {
    document.documentElement.lang = locale;
    const meta = metadata(currentPath);
    if (!meta) {
      document.title = `${t('notFound')} | PQVault`;
      return;
    }
    const canonical = document.querySelector('link[rel="canonical"]');
    if (canonical?.getAttribute('href') !== meta.canonical)
      document
        .querySelectorAll('script[type="application/ld+json"]')
        .forEach((script) => {
          script.remove();
        });
    document.title = meta.title;
    canonical?.setAttribute('href', meta.canonical);
    document
      .querySelector('meta[name="description"]')
      ?.setAttribute('content', meta.description);
    for (const [selector, content] of [
      ['meta[property="og:title"]', meta.title],
      ['meta[property="og:description"]', meta.description],
      ['meta[property="og:url"]', meta.canonical],
      ['meta[property="og:locale"]', locale],
      ['meta[name="twitter:title"]', meta.title],
      ['meta[name="twitter:description"]', meta.description],
    ])
      if (selector && content)
        document.querySelector(selector)?.setAttribute('content', content);
    for (const alternate of meta.alternates)
      document
        .querySelector(`link[hreflang="${alternate.language}"]`)
        ?.setAttribute('href', alternate.url);
    document
      .querySelector('link[hreflang="x-default"]')
      ?.setAttribute('href', meta.alternates[0]?.url ?? meta.canonical);
  }, [locale, currentPath, t]);
  function changeLanguage(selected: string) {
    if (!isLocale(selected) || busy) return;
    try {
      localStorage.setItem('pqvault.locale', selected);
    } catch {
      setPreferenceError(true);
    }
    const target = guideId
      ? guideUrl(guideId, selected)
      : routeUrl(page ?? 'home', selected);
    history.pushState(null, '', target);
    setCurrentPath(target);
    setLocale(selected);
    setSuggested('');
    void i18n.changeLanguage(selected).catch(() => {
      setPreferenceError(true);
    });
  }
  useEffect(() => {
    if (!result) return;
    const timer = setTimeout(() => {
      setResult(null);
    }, 60_000);
    return () => {
      clearTimeout(timer);
      URL.revokeObjectURL(result.url);
    };
  }, [result]);
  function navigate(event: MouseEvent<HTMLAnchorElement>, target: Page) {
    if (busy) {
      event.preventDefault();
      return;
    }
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)
      return;
    event.preventDefault();
    history.pushState(null, '', pageUrl(target));
    setCurrentPath(pageUrl(target));
    setPage(target);
    file.current = null;
    setFileSize(null);
    form.current?.reset();
    setResult(null);
    setOperation('hash');
    setStatus('ready');
    setErrorCode('');
  }
  function value(name: string): string {
    const item = form.current?.elements.namedItem(name);
    if (!(
      item instanceof HTMLInputElement || item instanceof HTMLSelectElement
    ))
      throw new CryptoError('INVALID_INPUT');
    return item.value;
  }
  function password(): ArrayBuffer {
    const item = form.current?.elements.namedItem('password');
    if (!(item instanceof HTMLInputElement))
      throw new CryptoError('INVALID_INPUT');
    const bytes = new TextEncoder().encode(item.value);
    item.value = '';
    if (!bytes.length || bytes.length > 1024) {
      bytes.fill(0);
      throw new CryptoError('INVALID_INPUT');
    }
    return bytes.buffer;
  }
  function profile(): Argon2Profile {
    const selected = value('profile');
    if (
      selected !== 'argon2id-v19-m64-t3-p1' &&
      selected !== 'argon2id-v19-m128-t3-p1' &&
      selected !== 'argon2id-v19-m256-t3-p1'
    )
      throw new CryptoError('INVALID_INPUT');
    return selected;
  }
  function credential(encrypting = false) {
    if (mode === 'kem') return { mode: 'kem' as const, key: value('key') };
    const selected = encrypting ? profile() : undefined;
    return selected
      ? { mode: 'password' as const, profile: selected, password: password() }
      : { mode: 'password' as const, password: password() };
  }
  function selectedFile() {
    if (!file.current) throw new CryptoError('INVALID_INPUT');
    return file.current;
  }
  function selectFile(input: HTMLInputElement) {
    file.current = input.files?.[0] ?? null;
    setFileSize(file.current?.size ?? null);
  }
  async function run(command: Command) {
    broker.current ??= new CryptoBroker();
    const current = generation.current;
    return broker.current.run(command, (item) => {
      if (current === generation.current)
        setProgress(item.total ? item.completed / item.total : 0);
    });
  }
  async function perform(action: () => Promise<BrokerResult>, extension = '') {
    if (busy) return;
    const current = ++generation.current;
    setBusy(true);
    setProgress(0);
    setStatus('running');
    setErrorCode('');
    setResult(null);
    try {
      const output = await action();
      if (current !== generation.current) return;
      if (output.keys)
        setKeys((previous) => [...previous, ...(output.keys ?? [])]);
      if (output.blob) {
        const report = extension === '.json';
        const text = report ? await output.blob.text() : '';
        if (current !== generation.current) return;
        const parsed: unknown = report ? JSON.parse(text) : undefined;
        const digest =
          parsed &&
          typeof parsed === 'object' &&
          'digest' in parsed &&
          typeof parsed.digest === 'string'
            ? parsed.digest
            : undefined;
        const name = safeDownloadName(
          (output.metadata?.filename ?? file.current?.name ?? 'pqvault-key') +
            (output.metadata?.filename.endsWith(extension) ? '' : extension),
        );
        setResult({
          url: URL.createObjectURL(output.blob),
          name: report ? 'pqvault-verification.json' : name,
          text,
          ...(digest ? { digest } : {}),
        });
      }
      setProgress(1);
      setStatus('done');
    } catch (error) {
      if (current !== generation.current) return;
      broker.current?.clear();
      setKeys([]);
      const code =
        error instanceof CryptoError ? error.code : 'PROVIDER_FAILED';
      setErrorCode(code);
      setStatus(
        code === 'AUTHENTICATION_FAILED' || code === 'INVALID_SIGNATURE'
          ? 'errors.auth'
          : code === 'RESOURCE_LIMIT'
            ? 'errors.limit'
            : code === 'OPERATION_CANCELLED'
              ? 'errors.cancelled'
              : code === 'CAPABILITY_UNAVAILABLE' ||
                  code === 'UNSUPPORTED_VERSION'
                ? 'errors.unsupported'
                : code === 'INVALID_INPUT' ||
                    code === 'INVALID_KEY' ||
                    code === 'INVALID_CONTAINER'
                  ? 'errors.invalid'
                  : code === 'OUTPUT_FAILED' || code === 'ACK_TIMEOUT'
                    ? 'errors.output'
                    : 'errors.generic',
      );
    } finally {
      if (current === generation.current) setBusy(false);
    }
  }
  function clear() {
    generation.current++;
    broker.current?.clear();
    setBusy(false);
    setKeys([]);
    file.current = null;
    setFileSize(null);
    form.current?.reset();
    setResult(null);
    setErrorCode('');
    setStatus('cleared');
  }
  function submit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    void perform(
      async () => {
        if (page === 'keys') {
          const algorithm = value('algorithm');
          if (algorithm === 'both') {
            const first = await run({
              type: 'generate',
              algorithm: 'ML-KEM-768',
            });
            const second = await run({
              type: 'generate',
              algorithm: 'ML-DSA-65',
            });
            return { keys: [...(first.keys ?? []), ...(second.keys ?? [])] };
          }
          if (algorithm !== 'ML-KEM-768' && algorithm !== 'ML-DSA-65')
            throw new CryptoError('INVALID_INPUT');
          return run({ type: 'generate', algorithm });
        }
        const input = selectedFile();
        if (page === 'encrypt') {
          const auth = credential(true);
          if (auth.mode === 'password' && !auth.profile)
            throw new CryptoError('INVALID_INPUT');
          return run({
            type: 'encrypt',
            file: input,
            filename: input.name,
            credential: auth,
          });
        }
        if (page === 'decrypt')
          return run({
            type: 'decrypt',
            file: input,
            credential: credential(),
          });
        if (page === 'verify') {
          if (operation === 'hash') {
            const algorithm = value('hashAlgorithm');
            if (
              algorithm !== 'SHA-256' &&
              algorithm !== 'SHA-384' &&
              algorithm !== 'SHA-512'
            )
              throw new CryptoError('INVALID_INPUT');
            return run({
              type: 'hash',
              file: input,
              algorithm,
              expected: value('expected').trim(),
            });
          }
          if (operation === 'inspect')
            return run({ type: 'inspect', file: input });
          if (operation === 'signature-report')
            return run({
              type: 'signature-report',
              file: input,
              key: value('key'),
            });
          return run({
            type: 'authenticate',
            file: input,
            credential: credential(),
          });
        }
        if (page === 'signatures' && operation === 'verify')
          return run({ type: 'verify', file: input, key: value('key') });
        return run({
          type: 'sign',
          file: input,
          filename: input.name,
          key: value('key'),
          suite: 2,
        });
      },
      page === 'encrypt'
        ? '.pqvault'
        : page === 'keys'
          ? ''
          : page === 'verify'
            ? '.json'
            : page === 'signatures' && operation !== 'verify'
              ? '.pqvsig'
              : '.decrypted',
    );
  }
  const passwordFields = (
    <>
      <label>
        {t('password')}
        <input
          name="password"
          type="password"
          autoComplete="off"
          maxLength={1024}
        />
      </label>
      <label>
        {t('profile')}
        <select name="profile" defaultValue="">
          <option value="">{t('choose')}</option>
          {[64, 128, 256].map((memory) => (
            <option
              key={memory}
              value={`argon2id-v19-m${String(memory)}-t3-p1`}
            >
              {memory} MiB
            </option>
          ))}
        </select>
      </label>
    </>
  );
  const keyField = (
    <label>
      {t('key')}
      <select name="key" defaultValue="">
        <option value="">{t('choose')}</option>
        {keys.map((key) => (
          <option value={key.id} key={key.id}>
            {key.algorithm} · {t(key.kind)} · {key.fingerprint.slice(0, 12)}…
          </option>
        ))}
      </select>
    </label>
  );
  const credentials = (
    <>
      <label>
        {t('mode')}
        <select
          value={mode}
          onChange={(event) => {
            setMode(event.target.value);
          }}
        >
          <option value="password">{t('passwordMode')}</option>
          <option value="kem">{t('kemMode')}</option>
        </select>
      </label>
      {mode === 'password' ? passwordFields : keyField}
    </>
  );
  const tool =
    page &&
    ['encrypt', 'decrypt', 'keys', 'verify', 'signatures'].includes(page);
  return (
    <>
      <a className="skip" href="#content">
        {t('skip')}
      </a>
      <header>
        <a
          className="brand"
          href={pageUrl('home')}
          onClick={(event) => {
            navigate(event, 'home');
          }}
        >
          ◈ PQVault
        </a>
        <button
          type="button"
          aria-label={t('theme')}
          onClick={() => {
            document.documentElement.dataset.theme =
              document.documentElement.dataset.theme === 'light'
                ? 'dark'
                : 'light';
          }}
        >
          ◐
        </button>
        <label>
          {t('language')}
          <select
            value={locale}
            disabled={busy}
            onChange={(event) => {
              changeLanguage(event.target.value);
            }}
          >
            {locales.map((item) => (
              <option key={item} value={item}>
                {localeNames[item]}
              </option>
            ))}
          </select>
        </label>
      </header>
      <nav aria-label="PQVault">
        {pages.map((target) => (
          <a
            key={target}
            href={pageUrl(target)}
            aria-current={page === target ? 'page' : undefined}
            onClick={(event) => {
              navigate(event, target);
            }}
          >
            {t(`nav.${target}`)}
          </a>
        ))}
      </nav>
      <main id="content">
        {suggested && isLocale(suggested) && (
          <button
            type="button"
            onClick={() => {
              changeLanguage(suggested);
            }}
          >
            {localeNames[suggested]} →
          </button>
        )}
        {preferenceError && <p role="alert">{t('preferenceError')}</p>}
        <p className="eyebrow">{t('local')} / ML-KEM-768 / ML-DSA-65</p>
        <p className="warning" role="note">
          {t('experimental')}
        </p>
        <h1>
          {entry
            ? entry[0]
            : page === 'home'
              ? t('hero')
              : page
                ? t(`nav.${page}`)
                : t('notFound')}
        </h1>
        {page === 'home' && (
          <>
            <p className="lead">{t('intro')}</p>
            <p>{t('tagline')}</p>
            <div className="cards">
              {(['encrypt', 'decrypt', 'keys', 'verify'] as const).map(
                (target, index) => (
                  <a
                    className="card"
                    key={target}
                    href={pageUrl(target)}
                    onClick={(event) => {
                      navigate(event, target);
                    }}
                  >
                    <span>0{index + 1}</span>
                    <h2>{t(`nav.${target}`)}</h2>
                    <span aria-hidden="true">→</span>
                  </a>
                ),
              )}
            </div>
            <p className="privacy">{t('privacy')}</p>
          </>
        )}
        {page === 'docs' &&
          (entry && guideId ? (
            <article>
              <p className="lead">{entry[1]}</p>
              <h2>{t('example')}</h2>
              <p>{entry[2]}</p>
              <p>
                {t('byline')} · <time dateTime="2026-12-22">2026-12-22</time>
              </p>
              <p>
                <a href={guideReference(guideId).url} rel="noreferrer">
                  {guideReference(guideId).name}
                </a>{' '}
                · <a href={pageUrl('docs')}>{t('nav.docs')}</a> ·{' '}
                <a href={pageUrl('security')}>{t('nav.security')}</a>
              </p>
            </article>
          ) : (
            <>
              <p className="lead">{t('docsText')}</p>
              <ul>
                {guideIds.map((id) => (
                  <li key={id}>
                    <a href={guideUrl(id, locale)}>{guides[locale][id][0]}</a>
                  </li>
                ))}
              </ul>
            </>
          ))}
        {page === 'security' && <p className="lead">{t('securityText')}</p>}
        {page === 'about' && <p className="lead">{t('aboutText')}</p>}
        {tool && (
          <section className="workspace">
            <form ref={form} onSubmit={submit} key={page}>
              <fieldset disabled={busy}>
                {page !== 'keys' && (
                  <label>
                    {t('file')}
                    <input
                      type="file"
                      required
                      onChange={(event) => {
                        selectFile(event.currentTarget);
                      }}
                    />
                  </label>
                )}
                {(page === 'encrypt' || page === 'decrypt') && credentials}
                {page === 'keys' && (
                  <>
                    <label>
                      {t('algorithm')}
                      <select name="algorithm">
                        <option>ML-KEM-768</option>
                        <option>ML-DSA-65</option>
                        <option value="both">{t('both')}</option>
                      </select>
                    </label>
                    {passwordFields}
                    <label>
                      {t('import')}
                      <input
                        type="file"
                        accept=".pqvkey"
                        onChange={(event) => {
                          selectFile(event.currentTarget);
                        }}
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        void perform(() => {
                          const element =
                            form.current?.elements.namedItem('password');
                          return run({
                            type: 'import-container',
                            file: selectedFile(),
                            ...(element instanceof HTMLInputElement &&
                            element.value
                              ? { password: password() }
                              : {}),
                          });
                        });
                      }}
                    >
                      {t('import')}
                    </button>
                  </>
                )}
                {page === 'verify' && (
                  <>
                    <label>
                      {t('verifyAction')}
                      <select
                        value={operation}
                        onChange={(event) => {
                          setOperation(event.target.value);
                        }}
                      >
                        {[
                          'hash',
                          'inspect',
                          'authenticate',
                          'signature-report',
                        ].map((item) => (
                          <option key={item} value={item}>
                            {t(
                              item === 'signature-report'
                                ? 'signatureReport'
                                : item,
                            )}
                          </option>
                        ))}
                      </select>
                    </label>
                    {operation === 'hash' && (
                      <>
                        <label>
                          {t('algorithm')}
                          <select name="hashAlgorithm">
                            <option>SHA-256</option>
                            <option>SHA-384</option>
                            <option>SHA-512</option>
                          </select>
                        </label>
                        <label>
                          {t('expected')}
                          <input
                            name="expected"
                            maxLength={128}
                            autoComplete="off"
                          />
                        </label>
                      </>
                    )}
                    {operation === 'authenticate' && credentials}
                    {operation === 'signature-report' && keyField}
                    <p>{t('reportNotice')}</p>
                  </>
                )}
                {page === 'signatures' && (
                  <>
                    <label>
                      {t('signatureAction')}
                      <select
                        value={operation}
                        onChange={(event) => {
                          setOperation(event.target.value);
                        }}
                      >
                        <option value="hash">{t('sign')}</option>
                        <option value="verify">{t('verifySignature')}</option>
                      </select>
                    </label>
                    {keyField}
                    <p>{t('trust')}</p>
                  </>
                )}
                <button type="submit" className="primary">
                  {t(page === 'keys' ? 'generate' : 'action')}
                </button>
              </fieldset>
            </form>
            {page === 'keys' && (
              <section>
                <p>{t('recovery')}</p>
                {keys.length === 0 && <p>{t('emptyKeys')}</p>}
                {keys.map((key) => (
                  <article className="key-card" key={key.id}>
                    <h2>
                      {key.algorithm} · {t(key.kind)}
                    </h2>
                    <p>{t('fingerprint')}</p>
                    <code>{key.fingerprint}</code>
                    <button
                      disabled={busy}
                      type="button"
                      onClick={() => {
                        void perform(() => {
                          const selected =
                            key.kind === 'private' ? profile() : undefined;
                          return run({
                            type: 'export-container',
                            key: key.id,
                            ...(selected
                              ? {
                                  credential: {
                                    mode: 'password',
                                    profile: selected,
                                    password: password(),
                                  },
                                }
                              : {}),
                          });
                        }, '.pqvkey');
                      }}
                    >
                      {t(
                        key.kind === 'public'
                          ? 'exportPublic'
                          : 'exportPrivate',
                      )}
                    </button>
                  </article>
                ))}
              </section>
            )}
            {fileSize !== null && (
              <p>
                {fileSize.toLocaleString()} {t('bytes')}
              </p>
            )}
            <p>{t('limit')}</p>
            <div role="status" aria-live="polite">
              <p>
                {t(status)} {errorCode && <code>{errorCode}</code>}
              </p>
              {busy && (
                <progress aria-label={t('running')} value={progress} max={1} />
              )}
            </div>
            {result && (
              <section className="result">
                {result.text && <pre>{result.text}</pre>}
                <a
                  className="button primary"
                  href={result.url}
                  download={result.name}
                >
                  {t('download')}
                </a>
                <p>{t('outputExpiry')}</p>
                {result.digest && (
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        if (!result.digest)
                          throw new CryptoError('INVALID_INPUT');
                        void navigator.clipboard
                          .writeText(result.digest)
                          .then(() => {
                            setStatus('copied');
                          })
                          .catch(() => {
                            setStatus('errors.output');
                          });
                      } catch {
                        setStatus('errors.invalid');
                      }
                    }}
                  >
                    {t('copy')}
                  </button>
                )}
              </section>
            )}
            <button type="button" onClick={clear}>
              {t(busy ? 'cancel' : 'clear')}
            </button>
          </section>
        )}
      </main>
      <footer>
        <p>PQVault · Apache-2.0 · Sergio Meloni</p>
        <p>{t('tagline')}</p>
      </footer>
    </>
  );
}
