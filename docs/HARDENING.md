# Experimental application hardening

Updated: 2026-12-23. Development/CI evidence only, not a security audit,
production approval or a deployment record. The Phase 9 evidence below predates
the owner's 2026-12-23 approval for an **indexable, experimental 0.1.0-alpha**
public prerelease. Phase 10 preparation adds public-registry CI, all three Linux
browser projects, verified staging and offline bundles. No live server is changed.

## HTTP policy and hosting templates

`src/security/headers.ts` is the header source for the local browser-test server
and build-generated Nginx/Caddy includes. `npm run build` emits
`dist/security/jsonld-hashes.json`, `jsonld-nginx.map`, `nginx-headers.conf` and
`caddy-headers.caddy`. Deploy the complete matching build atomically, never mix
HTML, assets and hash maps from different builds.

The policy denies all unspecified resources, all fetch/XHR/WebSocket connections
(including same-origin connections), embedding, objects, forms and base URLs.
Scripts, module workers, styles, fonts and images are self-hosted. Each static
page permits only its exact JSON-LD inline hash; there is no `unsafe-inline`,
`unsafe-eval`, wildcard or Blob worker allowance. CSP is an HTTP response header,
not an ineffective frame-ancestors meta tag. Error responses and assets must also
receive the policy. Referrer disclosure, MIME sniffing, DNS prefetching and
unneeded permissions are disabled; opener/resource isolation is same-origin.

Chromium enforces Trusted Types. The sole default policy has no HTML or script
conversion capability and accepts exactly the absolute Vite-emitted module
worker URL. It does not accept arbitrary same-origin URLs. Browsers without
Trusted Types still receive CSP and use React text rendering; they do not get an
invented equivalent guarantee. SPA navigation removes stale JSON-LD; direct
prerendered URLs carry the full schema and matching response hash.

`deploy/nginx.conf` and `deploy/Caddyfile` are operator templates, not installed
server configurations. The Nginx map belongs in `http {}`; the header include
belongs in the server. Original request paths, not rewritten `.html` paths, select
hashes. File lookup tries `.html` before directory fallback. Set correct MIME
types, certificate paths, HTTP-to-HTTPS redirects, ownership and read-only serving
permissions in the actual origin configuration. Neither Nginx nor Caddy is
installed in the validation environment: native configuration validation,
real TLS/certificate checks, all response classes and edge verification remain
deployment prerequisites. Do not copy the loopback test server into production.

HSTS with `includeSubDomains` remains a commented, explicit operator gate until
HTTPS is verified for every covered subdomain. Do not enable preload or infer
subdomain readiness from this local work.

## Cloudflare operational checklist

Use **Full (strict)** TLS and authenticated, Cloudflare-only origin ingress;
maintain the IP allowlist/firewall rather than trusting forwarded headers.
Disable Rocket Loader, Email Obfuscation, Web Analytics/Browser Insights/RUM,
Zaraz, Auto Minify and any script-injecting Apps, challenges or body-transforming
Workers/rules on application routes. Do not add analytics, upload endpoints or
third-party scripts to work around CSP. Cloudflare remains a trusted TLS
terminator capable of replacing application assets, not an end-to-end blind proxy.

Before deployment approval, compare the released static bytes and headers at the
edge, on direct deep links, assets, 404s and other error responses. Confirm no
proxy adds/replaces CSP, strips hashes or injects scripts. Purge old cached HTML
and do not cache error pages as success responses. Ordinary edge/origin access
logs can expose IP addresses and route requests; do not describe hosting as
having no metadata. No Cloudflare, DNS, firewall or server changes were made here.

## Browser and privacy checks

Exact-pinned Playwright 1.58.2 defines Chromium, Firefox and WebKit projects.
Install browser binaries explicitly after `npm ci --ignore-scripts`:

```sh
npm exec -- playwright install chromium firefox webkit
npm run build
npm run test:browser
```

Tests use synthetic data only. The temporary server binds to loopback HTTPS on
4175 and generates a one-day certificate/key in memory with OpenSSL; it does not
write keys or change the system trust store. Only these test contexts ignore the
self-signed certificate error. This validates HTTPS application behavior and
headers, **not** production certificate validation, HSTS or proxy correctness.
The full CSP, including `upgrade-insecure-requests`, is preserved. Testing it
over HTTP incorrectly upgrades WebKit's local assets to HTTPS.

Workflows cover protected key export, clearing and recovery, both encryption
modes, multi-record content, empty files, wrong credentials, modified data,
HashML signing/verification, SHA-256 reports, cancellation, inert hostile-looking
filenames, localized static documents, mobile layout, denied embedding, same-origin
connection refusal and Chromium Trusted Types rejection. Request interception
checks all HTTP requests, methods, bodies and URLs, including same-origin assets;
only fixed static GET paths without query strings are allowed. WebKit exposes
same-origin local Blob reads to interception: these are explicitly distinguished
from HTTP/network egress, not silently counted as uploads. Storage checks require
no application databases, caches, service workers or session data; only explicit
language selection writes `pqvault.locale`. Traces, videos and screenshots are
off to avoid unnecessarily retaining even synthetic credentials.
Key download names distinguish public keys from password-protected private keys.
Clear/navigation invalidate late completions and reset native file inputs, not
only the React references.

The persistent 4173 preview remains a convenience server, not security-header
evidence. Pinned Playwright engines are not proof for real Safari/iOS, Android,
all current stable browser releases, extensions, assistive technology or mobile
memory limits. Functional request checks do not protect against a malicious
origin or prove absence of all side channels.

On this macOS host, Chromium 145.0.7632.6 and WebKit 26.0 execute the workflows.
Firefox 146.0.1 (Playwright build 1509) cannot initialize its graphics/process
environment: headless launch times out with a SWGL framebuffer error, and headed
launch exits with native graphics/XPC errors. An isolated fresh official binary
reproduces the failure. No Firefox sandbox was disabled and no tests are skipped
or marked passing. The Firefox project remains enabled; a full run must pass on
a working host before release. Browser suite completion is therefore blocked
here, not silently replaced by Chromium-only evidence.

## Parser, supply-chain and build evidence

The deterministic malformed-input corpus adds 384 truncated encrypted/key/signed
inputs and 32 oversized declared headers to the existing negative tests.
Failures must be typed, signed output must remain uncommitted, and parsing stays
bounded. This is functional robustness testing, not coverage-guided fuzzing,
cryptanalysis or proof of parser safety.

`npm run build` emits `dist/sbom.cdx.json` using npm's CycloneDX generator,
including development dependencies. Only the random serial and generation
timestamp are removed; dependency versions, integrity data and licenses are
preserved. The generated SBOM is checked for environment paths, internal registry
addresses and credential-shaped URLs before publication. It is an inventory,
not a vulnerability or license-compliance certification.

`npm run test:repro` rebuilds twice and compares SHA-256 hashes of every emitted
file, including HTML, assets, CSP maps and the SBOM. Matching local builds do not
establish independent public-registry provenance or cross-platform determinism.
`npm audit` checks known advisories, not unknown defects. Dependabot configuration
proposes weekly updates with separate cryptographic dependency review; it does
not enable CI, auto-merge, releases or any remote repository integration.

## Phase 9 local validation record

The final local checks pass lint, strict type checking, formatting, build/static
metadata validation, 128 unit/integration cases and 12 Chromium/WebKit browser
scenarios. `npm audit` reports zero known advisories. Two consecutive builds
produce identical bytes for all 261 emitted files; the reproducibility script's
tree SHA-256 is
`d26f9c95e2ac685207111b60e16baadb04d08e89c4e85f08569faf13ac4f5612`.
Firefox validation is blocked as recorded above; the full three-project browser
suite is **not** claimed to pass.

## Phase 10 distribution evidence

The public repository is https://github.com/sergiusxp/pqvault. Clean Ubuntu CI
checks each exact dependency pin against public npm, installs with integrity
checks and lifecycle scripts disabled, and passes 132 unit/integration cases,
lint, types, static build checks and advisory review. The initial local registry
errors did not reproduce in CI; no dependency substitution was needed.

Linux runs have executed all six browser scenarios in each engine, including
Firefox 146.0.1. Firefox's refusal page has its own heading: embedding checks now
require an actual frame request, the refusal diagnostic and absence of PQVault
application content, not absence of browser-generated error UI. CSP is unchanged.
The portable OpenSSL `-` output stream avoids Linux reopening a Node socket via
`/dev/stdout`; ephemeral keys remain in memory. Publication requires all projects
to pass together for the exact tag, not merely these earlier individual runs.

The owner approved experimental offline distribution. Packaging includes matching
assets/CSP maps, SBOM, checksums and a loopback-only static helper. Normalized
USTAR records and deterministic gzip avoid volatile archive metadata; CI compares
both the complete emitted tree and repeated archive checksums on its fixed
toolchain. This is same-toolchain reproducibility, not a cross-platform claim.
Tag-only provenance requires all quality/browser jobs and attests the exact CI
artifacts with narrowly scoped OIDC/attestation permissions. Verify it before
trusting checksums; neither establishes that the source is independently audited.
See [offline instructions](OFFLINE.md) and [aaPanel deployment](DEPLOYMENT.md).

## Unresolved production gates

An audited maintained browser provider, specialist review of all experimental
formats, independent application review, human
translation/editorial review and broader interoperability remain required.
Argon2id defaults need representative device measurements. User-selected
transactional disk saving is not implemented: the UI refuses output above
64 MiB total rather than buffering without bounds or silently staging plaintext.
Engine bounds are not total browser-memory measurements. Native origin
validation, edge/TLS/HSTS checks and the real mobile
browser/accessibility matrix are outstanding. Nothing has been pushed, deployed
or released at the Phase 9 checkpoint. The owner subsequently approved public
experimental distribution and indexing; this does not remove any audit warning
or authorize production use. See DEPLOYMENT.md and OFFLINE.md.
