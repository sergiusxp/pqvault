# PQVault technical architecture

Status: experimental 0.1.0-alpha release preparation, 2026-12-23.
Owner: Sergio Meloni. No independent review or production approval has occurred.

## Scope and implementation boundary

The [master specification](SPEC.md) is the requirements source. Phase 1 delivers
architecture and an executable toolchain, not cryptographic features. The current
React application now has six-language experimental encryption, decryption, key
management, verification and signing controls (Phase 6). It does not claim
deployed-header or production readiness. Experimental offline packaging and
aaPanel staging instructions are included in Phase 10.

## Phase 9 hardening decisions

The [hardening record](HARDENING.md) documents generated per-route CSP/header
includes, operator-only Nginx/Caddy templates, the exact worker-URL Trusted Types
policy, local HTTPS browser/privacy checks, additional bounded parser cases,
CycloneDX inventory and local reproducibility checks. No application-security
control is weakened for test compatibility. Native origin syntax, real TLS,
Cloudflare edge headers and HSTS/subdomain coverage still require operator
validation before deployment. The owner subsequently authorized Phase 10 public
experimental release preparation and discoverability, not live infrastructure
changes or production approval. The deployment target is aaPanel-managed Nginx.

Cancellation/clear now invalidates outstanding UI completions and progress, so
an asynchronous report read cannot resurrect a cleared output. Hash-copy controls
appear only for hash reports. Download/save limits remain unchanged; an
unimplemented disk adapter is not replaced with hidden plaintext staging.

The owner approved an experimental Noble JavaScript provider behind a replaceable
adapter. This is an explicit development-only exception to the original audited
WASM requirement, not a production approval. **Production remains blocked until
an audited provider and the remaining release gates are satisfied.** See
[dependency evidence](CRYPTOGRAPHY.md). Phase 2 implements engine primitives only;
Phase 3 adds experimental containers and dedicated workers. Phases 4-6 add
protected seed containers, verification reports and the browser UI/broker.
The user-selected filesystem adapter remains outstanding; oversized output
is rejected, never silently buffered or staged.

## Phase 6 UI and broker decisions

The UI uses uncontrolled password inputs, File references outside React state,
opaque key handles and public fingerprints. The broker validates every worker
response, job ID, output sequence and authentication/commit lifecycle. It creates
the bounded output Blob before acknowledging commit and exposes it only after
the worker completes. No output is automatically saved. Download names are
sanitized; URLs expire after 60 seconds and are revoked on replacement/clear.
Clear/cancel terminates the worker and discards all handles and temporary output.
Channel errors, invalid messages and timeouts fail closed and invalidate keys.
This is best-effort cleanup, not guaranteed erasure.

i18next/react-i18next are exact-pinned local dependencies; English strings live
in the catalog before additional languages are added. Dark/light themes use
CSS attributes, not inline style injection. Navigation retains the active
worker's handles without putting secrets in routes/storage. The current UI
intentionally refuses outputs above 64 MiB; user-directed filesystem streaming
remains an explicit implementation gap, not an unbounded fallback.

## Environment and scaffold decisions

The inspected repository contained only a placeholder README and no existing
application, instruction files, lockfile, CI, or deployment configuration.
The development host is macOS with Node 26.7.0 and npm 11.19.0.

React 19.3.1/React DOM 19.3.1 form the UI runtime; Phase 2 additionally pins
Noble post-quantum 0.8.0 and hashes 2.5.0 for the isolated engine. Tooling is
exact-pinned in `package.json`: Vite 8.4.4, TypeScript 6.0.2, Vitest 5.1.2,
ESLint 10.17.0, typescript-eslint 8.75.0, Prettier 3.10.3, the React Vite
plugin, React lint plugins, and TypeScript definitions. TypeScript 7.1.2 was
reported as latest by the configured registry, but is outside the verified
typescript-eslint peer range (`>=4.8.4 <6.1.0`); it was deliberately not selected.

The configured environment package registry was used for installation. Direct
public npm registry requests failed with transport errors and one version lookup
returned a conflicting 404. Therefore these are verified **environment registry
resolutions**, not a claim of independent public-registry provenance. Public
registry clean-install reproduction remains a release prerequisite.
The lockfile contains package integrity hashes but omits registry-resolved URLs
using npm's `omit-lockfile-registry-resolved` option, avoiding internal registry
addresses and preserving portability. No credentials are committed. Lifecycle
scripts were disabled during initial installation.

Strict types include checked indexed access, exact optional properties, no
implicit returns, and unused-code checks. ESLint uses type-aware rules and
rejects eval-like execution. A server-rendered smoke test checks the preview's
unavailable-feature disclosure, not browser behavior or cryptographic correctness.
Phase 2 adds published-vector and engine lifecycle tests; these Node tests are
not browser or application-security validation. No i18next, router,
service worker, or prerender plugin is installed before its implementation phase.

## Static application and module boundaries

The browser downloads self-hosted application assets over HTTPS. There is no
application API, account system, database, file-upload endpoint, server-side
processing, analytics, telemetry, third-party font, script, CDN, or iframe.
Hosting necessarily sees ordinary requests and may retain IP/access logs; "no
tracking" must not be presented as "the hosting provider sees no metadata."

The intended layers are:

| Layer            | Responsibility                                                    | Must not do                                   |
| ---------------- | ----------------------------------------------------------------- | --------------------------------------------- |
| `src/app`        | Routes, layouts, providers, error boundaries                      | Implement cryptography                        |
| `src/components` | Accessible controls and public operation status                   | Store secret keys or passwords in state       |
| `src/services`   | Operation lifecycle, worker broker, download lifecycle            | Make file/credential network requests         |
| `src/workers`    | One operation at a time; validation and crypto coordination       | Trust UI messages or persist secrets          |
| `src/crypto`     | Typed provider adapters, format parsing, primitives via libraries | Import React, DOM presentation, or networking |
| `src/i18n`       | Local translation catalogs and language selection                 | Include secrets in translation interpolation  |
| `src/seo`        | Public route manifest and build-time metadata                     | Serialize user inputs or operation results    |
| `tests`          | Vectors, integration, browsers, malformed input, privacy          | Treat a successful round trip as conformance  |

These are planned directories, not empty feature placeholders. See the saved
[architecture diagram](ARCHITECTURE-DIAGRAM.md).

## Worker and data lifecycle

Use same-origin module workers emitted by Vite, not blob/eval workers. The broker
allows one active expensive operation, limits queued work, and transfers owned
ArrayBuffers rather than cloning private material. The UI holds only operation
IDs, progress, public fingerprints, and opaque worker key handles. File objects
are passed to the worker; it reads bounded slices with backpressure.

Worker messages are discriminated, versioned requests/responses with allowlisted
operations, bounded identifiers, lengths, and parameter sets. Validate both
directions at runtime; TypeScript does not validate messages. Keys stay in the
operation worker. Different key handles encode different usages; never dispatch
an ML-DSA key to ML-KEM or vice versa.

Passwords use uncontrolled inputs, are read only at submission, encoded once,
transferred, and immediately cleared from the input. DOM/JS strings and GC mean
perfect erasure cannot be promised. Do not copy passwords into React state,
logging, URLs, exception messages, storage, crash reports, or analytics.

State transitions are idle -> validating -> running -> authenticating/finalizing
-> completed, or failed/cancelled. Parsing success is not authentication success.
Downloads are enabled only after final authentication and completion. Progress
must identify its phase rather than reporting completion based on bytes read.
Cancellation cooperatively stops reads; if WASM is synchronous, terminate the
worker, invalidate handles, abort the output, and create a fresh worker next time.
Do not silently recover a failed crypto operation.

On clear/unmount/cancel, abort writers, revoke object URLs, discard file/key
references, best-effort overwrite owned secret buffers, and terminate workers.
Public export URLs also have bounded lifetimes. Worker isolation improves
ownership and responsiveness but does not protect against malicious same-origin
JavaScript or a compromised browser.

## Implemented worker protocol v1

`src/workers/client.ts` creates a dedicated same-origin **module** worker using
Vite's emitted worker URL. It has no React or UI dependencies. Requests and
responses carry `version: 1`; unknown versions, commands, fields, accessors,
prototypes, algorithms, identifiers, lengths and costs are rejected at runtime.
There is one active job, at most 32 retained key handles, and at most 4096 unique
request IDs per worker lifetime; IDs cannot be replayed. Recreate the worker after
the request budget, rather than silently dropping replay history.

Phase 4 adds protected seed-container `import-container`/`export-container`
commands, using the explicit encoding and wrapping policy in
[key management](KEY-MANAGEMENT.md#phase-4-implementation-decision).
No unprotected private-key export is exposed.

Commands are `generate`, `import` (public/seed), `export-public`, `destroy`,
`clear`, `encrypt`, `decrypt`, `sign`, `verify`, `cancel` and `ack`. Encryption
requires an explicit password profile or ML-KEM public handle. Decryption derives
the profile from the validated header. Sign/verify require separate ML-DSA
handles. Private seed export is not a worker command. Accepted seed/password
buffers are wiped after copying/derivation; callers should transfer rather than
clone input buffers. Malformed unbounded inputs are never copied into engine
secret buffers.

An operation receives `progress` and, for decrypt/verify, `authenticated`.
Output is a sequence of transferred `chunk` buffers, each with a strictly
increasing sequence number. The consumer must acknowledge
`{version:1,id,type:"ack",sequence,ok:true}` only after staging that chunk.
Only one output buffer is outstanding; a failed write acknowledges `ok:false`.
An acknowledgement mismatch fails closed and missing acknowledgement times out
after 30 seconds. No unbounded postMessage output queue is used.

The worker then sends `commit` with its own sequence and authenticated metadata.
The consumer atomically closes/publishes the transaction before acknowledging;
only then does the worker send `complete`. Cancellation before commit aborts;
during commit it returns `cancel-rejected`/`COMMIT_IN_PROGRESS`. `abort` or `error`
requires the consumer to discard uncommitted output. `clear` destroys idle key
handles; worker termination also discards its context, without guaranteeing
secure native/JS erasure.

The exported `parseWorkerResponse` validates response schemas and bounds.
The Phase 6 main-thread broker uses it, validates lifecycle/sequences, enforces
its own memory policy, and handles `error`, `messageerror`, timeouts and worker
termination by discarding uncommitted output. A missing commit acknowledgement or worker
crash can make delivery status uncertain after the consumer has committed;
the consumer must reconcile its own commit state rather than claim rollback.
The worker cannot revoke already published downloads or force a malicious
consumer to implement atomic saves. There was no UI/broker in Phase 3; the
user-selected disk-save adapter remains unimplemented.

## Large-file and output compatibility

Phase 5 adds `hash`, `inspect`, `authenticate` and `signature-report` worker
commands. They produce versioned JSON reports through the same bounded,
acknowledged transactional output protocol. Hash reports distinguish calculated,
match and mismatch; an expected hash must have the exact hexadecimal length.
Inspection checks public framing without deriving keys and explicitly reports
`structure-valid-unauthenticated`: encrypted metadata and tags cannot be
validated without credentials. Authentication and signature reports discard
verified plaintext in the worker. Reports have no trusted identity/timestamp
claim, contain no credentials and are only persisted by an explicit user save.
Hashing is incremental with a 1 GiB application cap. Signed output retains the
64 MiB total-container cap. Separate signing/verification worker operations
also return the signed container or authenticated content for explicit download.

See [draft formats](FILE-FORMAT.md) for the experimental STREAM profile.
Web Crypto AES-GCM is a per-buffer API, not a streaming file cipher. Bound reads,
record buffers, WASM memory, and work in flight; never call `file.arrayBuffer()`
on an unbounded file. Proposed records are 1 MiB, with a conservative 1 GiB
per-container limit pending review and measurement, not an unlimited-file claim.

No automatic OPFS, IndexedDB, Cache API, or service-worker storage may hold user
files or plaintext. A standard Blob download fallback is limited to 64 MiB total
output, including overhead, because it retains the completed result in memory.
The limit must be measured and lowered where necessary, never silently exceeded.

Larger decryption uses the approved user-selected transactional
File System Access output. First authenticate the entire input without releasing
plaintext. Then reread the same immutable File snapshot and authenticate again
while writing to the browser's temporary output, closing/committing only after
the second full verification. Abort on any error or cancellation; never expose
an incomplete result as a completed file. The browser/OS may stage plaintext on
disk and cannot guarantee forensic erasure; disclose this before selection.
This is a user-directed save, not hidden application storage. If that distinction
is unacceptable, large-file decryption must stay unavailable rather than use a
service-worker download proxy or unbounded memory.

Firefox/WebKit fallback users cannot be promised large-file save support until
a compliant sink exists. Two-pass verification doubles reads and crypto work.
Encrypted output can stream into the same user-selected transactional sink, with
commit only after successful finalization.

## Browser capability policy

Target current stable Chromium, Firefox, and WebKit through Playwright, plus
manual current Safari/iOS and low-memory mobile checks. No browser support has
yet been certified. Feature-detect in the worker where operations execute.

| Capability                  | Constraint / required behavior                                                                        |
| --------------------------- | ----------------------------------------------------------------------------------------------------- |
| Web Crypto                  | HTTPS or trustworthy localhost; probe AES-GCM and HKDF-SHA-384 in worker                              |
| ML-KEM / ML-DSA Web Crypto  | Experimental, non-uniform browser support; Node support proves nothing about browsers                 |
| Argon2id                    | No portable baseline browser Web Crypto support; needs reviewed bundled provider                      |
| SHA digests                 | `subtle.digest` is whole-buffer; use vetted incremental SHA-2 for large inputs                        |
| WASM                        | Validate exact module initialization under production CSP; scalar baseline, no mandatory SIMD/threads |
| Streams / File APIs         | Bound reads even with `File.stream`; adapt with `Blob.slice` where necessary                          |
| Module workers              | Required for crypto; fail with localized capability error if unavailable                              |
| File System Access          | Not a cross-browser baseline; gate large transactional output                                         |
| SharedArrayBuffer           | Not required; avoid cross-origin-isolation deployment dependency                                      |
| Trusted Types               | Progressive defense, not a Firefox/WebKit security guarantee                                          |
| `file://` offline execution | Not supported: module origins/workers and secure-context behavior vary                                |
| Memory and cancellation     | Browser- and device-dependent; benchmark, cap, fail visibly                                           |

Offline distribution should contain all static assets, licenses, checksums and
release verification instructions, served over loopback HTTP by a local static
server. No remote runtime dependencies. A pinned offline server/runtime and
installation instructions need release-phase review; double-clicking HTML is
not the proposed distribution model.

## Internationalization and URL architecture

Phase 7 implements all six local i18next catalogs and the URL table below.
Catalog tests enforce exact key parity, nonempty strings, interpolation parity
and route round trips. The language selector uses native names and preserves
the route ID. Explicit URL locale wins; `/` stays English and may suggest the
saved/browser language without automatic redirection. Only the allowlisted
`pqvault.locale` preference is stored; storage failure is visible. Page title,
description and document language follow navigation. Translation availability
does not imply human linguistic/security review: that remains a release gate.
Static per-locale metadata/crawlable HTML is handled in Phase 8.

Introduce i18next/react-i18next with local JSON catalogs before feature UI is
built. Only English exists in this scaffold; other languages are not advertised
as supported. At implementation, every public/error/accessibility string has a
typed translation key with English fallback. Build checks compare nested keys,
placeholders, empty values, and localized metadata; human technical review is
required before publishing each language.

Use a single route-ID manifest rather than translated text as a programmatic
identifier. Proposed stable operation paths (without trailing slash; localized
home paths have a trailing slash):

| ID         | en                  | it                   | es                       | uk                  | cs                        | ru                  |
| ---------- | ------------------- | -------------------- | ------------------------ | ------------------- | ------------------------- | ------------------- |
| home       | `/en/`              | `/it/`               | `/es/`                   | `/uk/`              | `/cs/`                    | `/ru/`              |
| encrypt    | `/en/encrypt`       | `/it/cifra-file`     | `/es/cifrar-archivos`    | `/uk/encrypt`       | `/cs/sifrovani-souboru`   | `/ru/encrypt`       |
| decrypt    | `/en/decrypt`       | `/it/decifra-file`   | `/es/descifrar-archivos` | `/uk/decrypt`       | `/cs/desifrovani-souboru` | `/ru/decrypt`       |
| keys       | `/en/key-generator` | `/it/genera-chiavi`  | `/es/generar-claves`     | `/uk/key-generator` | `/cs/generator-klicu`     | `/ru/key-generator` |
| verify     | `/en/verify`        | `/it/verifica-file`  | `/es/verificar-archivos` | `/uk/verify`        | `/cs/overeni-souboru`     | `/ru/verify`        |
| signatures | `/en/signatures`    | `/it/firme-digitali` | `/es/firmas-digitales`   | `/uk/signatures`    | `/cs/digitalni-podpisy`   | `/ru/signatures`    |
| docs       | `/en/docs`          | `/it/documentazione` | `/es/documentacion`      | `/uk/docs`          | `/cs/dokumentace`         | `/ru/docs`          |
| security   | `/en/security`      | `/it/sicurezza`      | `/es/seguridad`          | `/uk/security`      | `/cs/bezpecnost`          | `/ru/security`      |
| about      | `/en/about`         | `/it/informazioni`   | `/es/acerca-de`          | `/uk/about`         | `/cs/o-projektu`          | `/ru/about`         |

The English slugs for Ukrainian/Russian follow the master specification examples;
native-speaker approval of all slugs remains a production-quality gate. The owner
approved publishing clearly attributed experimental drafts. After publication,
changes require permanent redirects and sitemap/hreflang updates.

`/` serves static English, without geolocation redirect; canonical home is `/en/`
and x-default is `/`. Every other localized page self-canonicalizes. This
explicitly treats `/` as the default-English duplicate, not a seventh language.
Automatic detection uses `navigator.languages` only for first-run client
preference/suggestion on `/`, never to replace explicitly selected URL language
or crawler content. Store only an allowlisted locale preference in localStorage.
Manual selection links the same route ID, persists the locale, and updates
document language. Native labels: English, Italiano, Español, Українська,
Čeština, Русский.

## Static HTML, SEO, and educational content

Recommend build-time React static rendering using the shared route manifest,
not a backend SSR framework. Implement and test prerendering in its own phase;
the current scaffold is client-rendered only. Produce real HTML for home,
documentation, security, about and each approved article/locale. Feature pages
can hydrate a client-only operation area, but their public explanation and
metadata should also be in static HTML. Escape build-time text and JSON-LD.

Generate page-specific titles/descriptions, canonical, reciprocal hreflang plus
x-default, html lang, Open Graph/Twitter metadata, and self-hosted images from
the same content source. Emit SoftwareApplication/WebSite/BreadcrumbList and
Article only where semantically accurate; no invented organization, reviews,
audit, certification, or endorsements. Hash exact inline JSON-LD bytes into the
CSP if needed; do not enable unsafe-inline.

Generate sitemap/robots/llms files from approved public routes only. Do not
include drafts, operation results, reports, or private input paths. Publish
localized Markdown docs in `docs/{en,it,es,uk,cs,ru}` when complete, and render
equivalent HTML. The 16 requested educational topics require original reviewed
content, sources, truthful authorship and last-updated dates; they are not yet
written. llms files improve discoverability but guarantee no indexing/citation.
Unknown paths must return a real 404, not a successful universal SPA fallback.
Release tests must fetch direct deep URLs, not only navigate client-side.

## Hosting and security-header architecture

Phase 8 prerenders 150 locale-specific pages (54 main routes and 96 short
educational guides), plus the English root alias and a 404 document. Every
candidate page has self-canonical metadata, six reciprocal hreflang alternatives
and x-default, Open Graph/Twitter fields and appropriate JSON-LD. Guides have
specific explanations, example workflows, official references, recorded update
date and explicit AI-assisted draft attribution; no human authorship or review
is invented. The same content produces 96 localized public Markdown documents
in the build output. Article ASCII identifiers are stable across locales;
their documentation prefix and visible content are localized.

The static build emits sitemap, robots, llms.txt and llms-full.txt. The owner
explicitly approved **index/follow and robots Allow** for 0.1.0-alpha, while
retaining AI-assisted draft attribution and all experimental warnings. This
does not claim editorial/linguistic review or guarantee indexing/citation.
The verified public source repository is https://github.com/sergiusxp/pqvault;
no ratings, organization or certification is invented. Social metadata uses a
self-hosted SVG; platform card-preview/raster-image compatibility remains a
release check. Build checks verify every HTML document, unique metadata and
exact JSON-LD hashes; Phase 9 configures those hashes without unsafe-inline.
GEO files do not guarantee indexing or citation.

Approved hosting: the owner's own static Nginx/Caddy origin behind the Cloudflare
reverse proxy, rather than Cloudflare Pages. The origin sets all security headers
on successful and error responses; verify those headers again at the public edge.
Use Cloudflare SSL **Full (strict)**, a valid origin certificate, and a firewall
limited to maintained Cloudflare address ranges plus authenticated origin access
where available. Prevent direct-origin bypass, including alternate DNS names and
IPv6. Keep administrative access separately restricted.

Disable Rocket Loader, Email Obfuscation, Web Analytics/Browser Insights, Zaraz,
and Auto Minify. Do not inject third-party scripts, add processing endpoints or
allow Cloudflare features to rewrite reviewed application assets. Cloudflare
terminates visitor TLS and is therefore a trusted code-delivery intermediary:
it can observe normal requests and modify delivered assets. Neither TLS nor an
origin CSP protects against a malicious delivery proxy. Both edge and origin
access-log retention require a privacy disclosure. Deployment hardening is a
later phase; this document does not claim any live configuration was changed.

| Option                          | Assessment                                                                                                                   |
| ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Cloudflare Pages                | Alternative not selected; `_headers` applies to Pages, not to the approved reverse-proxy origin                              |
| GitHub Pages alone              | Static hosting but no general custom response-header configuration; unacceptable without a separately managed enforcing edge |
| Nginx/Caddy + Cloudflare proxy  | Approved; origin owns headers, patching, TLS, logging, rollback and uptime; edge must preserve assets and headers            |
| Other static hosts with headers | Possible if production enforcement, offline assets, privacy and rollback are verified; no vendor lock-in assumed             |

Use an HTTP CSP header, not a meta-only policy (meta cannot enforce
frame-ancestors). Baseline for the future application:

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests; require-trusted-types-for 'script'; trusted-types 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()
```

WASM compilation may require the narrower `script-src 'wasm-unsafe-eval'`
source expression in addition to `'self'`; approve it only with the selected
provider and production browser tests. Never add `'unsafe-eval'` or
`'unsafe-inline'`. No Trusted Types identity policy or permissive default policy.
If an actual dependency needs a Trusted Types policy, review the exact sink
before changing the policy. Blob download URLs do not require blob script/worker
permission.

Add HSTS only after verifying the HTTPS scope: a header on
`pqvault.sergiomeloni.com` with `includeSubDomains` covers descendants of that
host, not sibling subdomains of `sergiomeloni.com`. Do not change the parent
domain policy or enable preload without owner-controlled validation.
Current Vite development/preview servers do not enforce this deployment policy.

Cache immutable fingerprinted assets, but revalidate HTML and update manifests.
If a service worker is introduced, cache only a build-generated allowlist of
static GET assets, never arbitrary requests, downloads, report blobs, files,
keys, or credentials. Updates are versioned and explicit; do not replace worker
code in the middle of an operation. Provide clear-static-cache and unregister
controls. There is no service worker in Phase 1.

## Validation and release gates

Phase 1 established lint, strict types, a smoke test and production build.
Phase 2 adds 36 ACVP samples, NIST/RFC/published KDF/hash vectors and focused
engine validation/lifecycle tests, with source provenance and local Argon2
measurements. These are not exhaustive cryptographic validation or evidence of
browser privacy, headers, prerendering or translations. Later gates include:

1. Approved provider provenance/license/audit evidence; official vectors and
   independent interoperability against exact pinned revisions.
2. Reviewed format, parser limits and streaming profile; deterministic fixtures,
   malformed-input handling, cancellation, sequencing and end-of-file tests.
3. Production Playwright on Chromium/Firefox/WebKit: CSP, iframe blocking,
   privacy interception (including same-origin requests after initialization),
   download commit semantics, capability failures, accessibility, and routes.
4. Translation completeness/native review, rendered metadata, canonical/hreflang
   reciprocity, sitemap/robots/JSON-LD validity, internal links and real 404s.
5. Exact dependency locks, SBOM, advisory review, SHA-pinned Actions, least
   permissions, required checks and protected release approvals. Crypto updates
   always need manual review. Reproducible archives and independently verifiable
   release signatures are required before offline distribution.

Phase 3 adds deterministic container fixtures, independent framing/reference
checks and worker transfer/backpressure/cancellation/commit tests. These do not
replace independent protocol review or the full target-browser matrix.
There are no Actions, remote repository, branch-protection settings, deployment,
DNS changes or release artifacts in this phase.

## Owner decisions recorded on 2026-12-22

| Decision                   | Approved scope / remaining gate                                                                                                                       |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| PQC backend                | Experimental exact-pinned Noble behind a swappable adapter; explicitly not production-ready                                                           |
| Audited WASM requirement   | Remains a production gate; the JS development exception is not an audit or certification                                                              |
| File and signature formats | Drafts approved as experimental; specialist review still required before stable use                                                                   |
| Large-file output          | Two-pass user-selected transactional save, explicit plaintext disk-staging disclosure; 64 MiB Blob cap elsewhere                                      |
| Large-file signatures      | Standardized HashML-DSA-65/SHA-512; no custom hash-then-sign construction                                                                             |
| Argon2id                   | Benchmark bounded profiles before selecting defaults; no silent reduction                                                                             |
| Hosting                    | Owner-operated Nginx/Caddy origin behind hardened Cloudflare proxy, origin headers verified at edge                                                   |
| Locale URLs and root       | Table and root policy approved; native-language review still required before publication                                                              |
| Phase 2                    | Isolated engine primitives implemented and tested; no UI workflows                                                                                    |
| Signature cap, 2026-12-22  | Owner accepted the current 64 MiB bound; increase only with a provider supporting standard streaming/prehash semantics, never custom digest-then-sign |
| Phase 3, 2026-12-22        | Experimental encrypted/signed containers and dedicated workers approved; no Phase 4 UI                                                                |

## References

Evidence checked on 2026-12-22; links are not runtime network dependencies.

- [Cloudflare Pages response headers](https://developers.cloudflare.com/pages/configuration/headers/)
- [GitHub Pages overview and access logging](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages)
- [MDN SubtleCrypto](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)
- [MDN browser compatibility source](https://github.com/mdn/browser-compat-data/blob/main/api/SubtleCrypto.json)
- [Web Crypto modern algorithms proposal](https://wicg.github.io/webcrypto-modern-algos/)
- [Web Crypto digest is not streaming](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/digest)
- [File System Access createWritable](https://developer.mozilla.org/en-US/docs/Web/API/FileSystemFileHandle/createWritable)
