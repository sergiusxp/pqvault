# PQVault — MASTER PROJECT SPECIFICATION
## Open-Source Post-Quantum Cryptographic Security Platform

**Project:** PQVault  
**Domain:** https://pqvault.sergiomeloni.com  
**GitHub repository:** pqvault  
**Owner:** Sergio Meloni  
**License:** Apache License 2.0  
**Default language:** English  
**Project type:** Open-source, browser-based cryptographic security platform.

**Tagline:**

Your files. Your keys. Your privacy.

---

# 1. PROJECT VISION

Build PQVault, a professional, open-source, post-quantum cryptographic security platform that allows users to encrypt, decrypt, sign, verify and manage cryptographic keys directly in their browsers.

PQVault must be designed as a serious security product, not as a demonstration or a simple encryption utility.

Its primary purpose is to provide users with accessible, reliable and independently verifiable cryptographic tools based on modern NIST-standardized algorithms.

The application must operate without a backend, database, accounts, cloud storage or server-side cryptographic processing.

The hosting infrastructure must only distribute static application assets and public documentation.

**Fundamental product promise:**

- Files never leave the user's device.
- Private keys never leave the user's device.
- Passwords never leave the user's device.
- Encryption and decryption happen locally.
- No account is required.
- No user files or keys are stored by PQVault.
- The application is open source and independently inspectable.

The project must prioritize cryptographic correctness, application security, privacy, accessibility and transparency over development speed.

# 2. TECHNOLOGY STACK

Use the following technologies:

| Component | Technology |
|---|---|
| Frontend | React |
| Language | TypeScript |
| Build system | Vite |
| UI | Modern custom React components |
| Styling | Tailwind CSS or equivalent lightweight solution |
| Cryptography | Web Crypto API |
| Post-quantum cryptography | Audited WASM implementation |
| Key derivation | HKDF-SHA-384 |
| Password KDF | Argon2id |
| File processing | File API and Streams API |
| Background operations | Web Workers |
| Unit testing | Vitest |
| Browser testing | Playwright |
| Static analysis | ESLint |
| Formatting | Prettier |
| CI/CD | GitHub Actions |
| Documentation | Markdown and statically generated HTML |
| Internationalization | i18next and react-i18next |

Requirements:

- Strict TypeScript.
- Modular architecture.
- Minimal dependencies.
- No unnecessary frameworks.
- No backend.
- No database.
- No server-side file processing.
- No dynamically loaded external scripts.

Keep the cryptographic engine completely separated from the React presentation layer.

# 3. APPLICATION MODULES

Implement the following main sections.

1. Home
2. Encrypt File
3. Decrypt File
4. Key Generator
5. Verify File
6. Digital Signatures
7. Documentation
8. Security
9. About

All modules must be integrated into a consistent, professional user interface.

All cryptographic operations must execute locally.

# 4. CRYPTOGRAPHIC STANDARDS

Use standardized, well-reviewed cryptographic algorithms.

## 4.1 ML-KEM-768

Implement:

**NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism.**

Use ML-KEM-768 for post-quantum key encapsulation.

Requirements:

- Key generation.
- Encapsulation.
- Decapsulation.
- Public key import/export.
- Private key import/export.
- Key validation.
- Official test vectors.
- Parameter validation.
- Error handling.

Never implement ML-KEM manually.

Use an established, maintained and independently reviewed implementation.

Investigate native browser support, but provide a tested WebAssembly implementation for consistent cross-browser functionality.

## 4.2 ML-DSA-65

Implement:

**NIST FIPS 204 — Module-Lattice-Based Digital Signature Standard.**

Use ML-DSA-65 for post-quantum digital signatures.

Requirements:

- Key generation.
- Signing.
- Signature verification.
- Public key import/export.
- Private key import/export.
- Key validation.
- Official test vectors.

Keep ML-KEM and ML-DSA key pairs completely separate.

Never use ML-KEM keys for signing.

Never use ML-DSA keys for key encapsulation.

## 4.3 AES-256-GCM

Use AES-256-GCM for symmetric encryption.

Requirements:

- 256-bit encryption keys.
- 96-bit nonces.
- 128-bit authentication tags.
- Cryptographically secure random generation.
- Unique nonce for each encryption invocation.
- Authentication of relevant metadata.
- Strict input validation.

## 4.4 HKDF-SHA-384

Use HKDF-SHA-384 to derive symmetric encryption keys from ML-KEM shared secrets.

Implement domain separation and version-specific context information.

Never reuse derived encryption keys across independent encryption operations.

## 4.5 Argon2id

Use Argon2id for password-based encryption and private-key protection.

Requirements:

- Random salts.
- Versioned KDF parameters.
- Configurable and benchmarked memory and iteration settings.
- Explicit parameter validation.
- Protection against unreasonable resource-exhaustion parameters.

Never store passwords.

Never transmit passwords.

Do not describe password-based encryption alone as post-quantum public-key encryption.

## 4.6 Random Number Generation

Use browser cryptographically secure randomness through `crypto.getRandomValues()` and supported Web Crypto interfaces.

Never use `Math.random()` for security-sensitive operations.

Document all randomness assumptions.

# 5. ENCRYPT FILE

Create a dedicated encryption module.

Route examples:

`/en/encrypt`

`/it/cifra-file`

Support two independent encryption modes.

## 5.1 Post-Quantum Public-Key Encryption

Workflow:

1. User generates an ML-KEM-768 key pair.
2. User shares their public key with the sender.
3. Sender imports the recipient's public key.
4. Sender selects a file.
5. Application generates a fresh ML-KEM encapsulation.
6. Application derives a symmetric key through HKDF-SHA-384.
7. Application encrypts the file using AES-256-GCM.
8. Application creates a `.pqvault` encrypted container.
9. User downloads the encrypted file.

Recipient workflow:

1. Recipient imports their private key.
2. Recipient selects the `.pqvault` file.
3. Application validates its structure.
4. Application performs ML-KEM decapsulation.
5. Application derives the AES key.
6. Application authenticates and decrypts the file.
7. Recipient downloads the original file.

The sender must never require the recipient's private key.

## 5.2 Password-Based Encryption

Workflow:

1. User selects a file.
2. User enters a strong password.
3. Application derives encryption key material through Argon2id.
4. Application encrypts the file using AES-256-GCM.
5. Application produces a `.pqvault` file.
6. Recipient selects the encrypted file.
7. Recipient enters the password.
8. Application authenticates and decrypts the file.

Passwords must never be persisted.

# 6. DECRYPT FILE

Create a dedicated decryption module.

Requirements:

- Import `.pqvault` files.
- Support ML-KEM private key decryption.
- Support password-based decryption.
- Validate file structure.
- Validate algorithm identifiers.
- Validate KDF parameters.
- Verify authentication before releasing plaintext.
- Handle incorrect keys.
- Handle incorrect passwords.
- Handle corrupted files.
- Handle unsupported versions.
- Handle truncated files.

Never produce a plaintext download if authentication fails.

Never treat successful parsing as successful decryption.

# 7. KEY GENERATOR

Create an independent cryptographic key-generation module.

Route:

`/en/key-generator`

This module must work without requiring users to encrypt or upload files.

## 7.1 Supported Key Types

Provide separate generation options:

- ML-KEM-768 key pair.
- ML-DSA-65 key pair.
- Generate both key pairs.

## 7.2 Key Generation Interface

Display:

- Algorithm selection.
- Generate button.
- Generation status.
- Public key information.
- Private key information.
- Key fingerprint.
- Export options.

## 7.3 Key Export

Support:

- Public key export.
- Password-protected private key export.
- Optional unencrypted private key export with explicit warnings.

Use a documented, versioned key container format.

For private-key protection, use:

- Argon2id.
- AES-256-GCM.
- Random salt.
- Random nonce.
- Authenticated metadata.

Ensure key encodings are documented and interoperable where established formats exist.

Do not invent interoperability claims for proprietary encodings.

## 7.4 Key Fingerprints

Calculate fingerprints from public key material using SHA-256 or SHA-384.

Display:

- Algorithm.
- Public key fingerprint.
- Key format.
- Generation date if recorded.
- Export status.

Fingerprints must never be generated from private key material.

## 7.5 Key Security

- Never upload keys.
- Never store private keys in localStorage.
- Never store private keys in IndexedDB.
- Never store private keys in Cache API.
- Never log private keys.
- Never include secrets in URLs.
- Clear temporary references on a best-effort basis.
- Keep secrets out of React state.
- Explain that losing the private key or its export password may make recovery impossible.

# 8. FILE VERIFICATION

Create a dedicated File Verification module.

Route:

`/en/verify`

The module must operate completely within the browser.

Files must never be transmitted to the server.

Provide four main verification capabilities.

## 8.1 Hash Calculation

Support:

- SHA-256.
- SHA-384.
- SHA-512.

Features:

- Calculate file hashes.
- Display hexadecimal output.
- Copy hashes.
- Download verification reports.
- Compare hashes against user-provided expected values.

Support large files with bounded-memory processing using a vetted incremental hashing implementation where needed.

Clearly distinguish between a calculated hash and a verified hash.

A hash alone does not establish authenticity.

## 8.2 PQVault Container Validation

Allow users to select `.pqvault` files.

Validate:

- Magic identifier.
- Format version.
- Algorithm identifiers.
- Header structure.
- Field lengths.
- KDF parameters.
- Nonce structure.
- ML-KEM encapsulation structure.
- Encrypted metadata.
- Chunk structure.
- Container consistency.
- Truncation.
- Unsupported fields.

All file content must be treated as untrusted input.

Never execute uploaded content.

Never render uploaded HTML or SVG.

## 8.3 Cryptographic Authentication Verification

Allow users to provide the required private key or password.

Perform the required cryptographic operations.

Verify:

- ML-KEM decapsulation.
- HKDF derivation.
- AES-GCM authentication.
- File integrity.

Display meaningful results:

- Authentication successful.
- Authentication failed.
- Invalid credentials.
- Invalid container.
- Unsupported format.
- Malformed input.

Do not release plaintext before authentication succeeds.

## 8.4 Digital Signature Verification

Support ML-DSA-65.

Allow users to provide:

- Original file or signed message.
- Digital signature or signed container.
- Signer's public key.

Verify the signature locally.

Display:

- Signature valid.
- Signature invalid.
- Public key mismatch.
- Unsupported signature format.
- Malformed signature.

A valid signature proves that the signature matches the supplied public key and content. It does not independently prove the real-world identity of the signer.

# 9. DIGITAL SIGNATURES

Create a dedicated signing module.

Allow users to:

- Import an ML-DSA-65 private key.
- Select a file.
- Sign the file.
- Download a signed container.
- Import the corresponding public key.
- Verify signed content.

Define a versioned signed-file format.

The format must document:

- Signature algorithm.
- Public key fingerprint.
- Signature bytes.
- Signed content or authenticated content reference.
- Relevant metadata.
- Version.

Specify precisely which bytes and metadata are covered by the signature.

Never trust an identity claim or fingerprint simply because it appears inside a signed container.

Provide trusted-public-key import and fingerprint comparison.

Signing and encryption must remain separate operations.

# 10. PQVAULT FILE FORMAT

Create a documented, versioned binary format with extension:

`.pqvault`

Document it in:

`docs/FILE-FORMAT.md`

Include:

- Magic identifier.
- Format version.
- Encryption mode.
- Algorithm identifiers.
- KDF parameters.
- Salt.
- Nonce information.
- ML-KEM encapsulation ciphertext when applicable.
- Encrypted metadata.
- Encrypted content.
- Authentication information.
- Chunk information where applicable.

Do not expose original filenames or sensitive metadata unnecessarily.

Authenticate security-critical header fields.

Use domain separation.

Reject malformed containers.

Define maximum lengths and strict parsing rules.

Create reproducible test vectors.

Do not improvise cryptographic protocol construction.

# 11. LARGE FILE SUPPORT

Support large files without loading the complete file into memory.

Implement authenticated chunked encryption.

Requirements:

- Bounded memory usage.
- Unique nonce per chunk.
- Authentication of chunk sequence.
- Authentication of file-level structure.
- Detection of missing chunks.
- Detection of reordered chunks.
- Detection of duplicated chunks.
- Detection of modified chunks.
- Detection of truncation.
- Cancellation support.
- Progress indicators.
- Safe handling of failed operations.

Use a carefully reviewed file-encryption construction.

Do not simply concatenate independent AES-GCM ciphertexts and assume that this provides complete file-level integrity.

Do not reuse AES-GCM nonces.

Do not expose partially decrypted content as a completed file.

If the chunked protocol has not been independently reviewed, keep it experimental and do not claim production readiness.

# 12. USER INTERFACE AND DESIGN

Create a professional cybersecurity product.

Design direction:

- Premium.
- Minimalist.
- Modern.
- Professional.
- Clean typography.
- Responsive.
- Accessible.
- Desktop-first, mobile-compatible.
- Dark and light themes.

Suggested branding:

- Product: PQVault.
- Primary background: dark navy.
- Accent: cyan.
- Security iconography.
- Minimal animations.
- Clear status indicators.

Avoid excessive gradients and unnecessary visual effects.

## 12.1 Main Navigation

- Home.
- Encrypt.
- Decrypt.
- Key Generator.
- Verify File.
- Digital Signatures.
- Documentation.
- Security.
- About.

## 12.2 Homepage

Suggested H1:

Post-Quantum File Encryption. Right in Your Browser.

Suggested subtitle:

Encrypt and decrypt files using modern cryptography. Your files and private keys never leave your device.

Show four primary actions:

- Encrypt File.
- Decrypt File.
- Generate Keys.
- Verify File.

Display privacy principles:

- No uploads.
- No accounts.
- No server-side storage.
- No tracking.
- Open source.
- Offline capable.

Provide links to documentation, security architecture and source code.

## 12.3 User Experience

All operations must provide:

- Progress indicators.
- Clear error messages.
- Success messages only after actual completion.
- Cancellation where appropriate.
- File size information.
- Algorithm information.
- Download controls.
- Clear temporary data action.

Never display a successful verification state before verification actually completes.

# 13. MULTILINGUAL SUPPORT

PQVault must be fully multilingual from the beginning.

Supported languages:

| Language | Code | Priority |
|---|---|---|
| English | en | Default |
| Italian | it | Required |
| Spanish | es | Required |
| Ukrainian | uk | Required |
| Czech | cs | Required |
| Russian | ru | Required |

Use:

- i18next.
- react-i18next.
- Separate translation JSON files.

Directory:

```text
src/i18n/
├── index.ts
└── locales/
    ├── en.json
    ├── it.json
    ├── es.json
    ├── uk.json
    ├── cs.json
    └── ru.json
```

Requirements:

- No hardcoded user-facing text.
- English fallback.
- Automatic browser language detection.
- Manual language selector.
- Language preference persistence.
- Translation completeness.
- Correct UTF-8 rendering.
- Localized errors.
- Localized documentation.
- Localized SEO metadata.

Use native language names:

- English
- Italiano
- Español
- Українська
- Čeština
- Русский

Translations must be natural and technically accurate.

Do not translate cryptographic algorithm names, protocol identifiers or official standard names.

Never publish incomplete translations as fully supported pages.

# 14. MULTILINGUAL SEO

SEO is a major project requirement.

The application must be discoverable through Google, Bing, DuckDuckGo and other search engines.

It must also provide useful, crawlable information for AI-powered search engines.

## 14.1 URL Structure

Use language-specific URLs.

```text
/
 /en/
 /it/
 /es/
 /uk/
 /cs/
 /ru/
```

The root `/` serves English as the default.

Use localized SEO-friendly slugs.

Examples:

```text
/en/encrypt
/it/cifra-file
/es/cifrar-archivos
/cs/sifrovani-souboru
/ru/encrypt
/uk/encrypt
```

Ensure all routes are stable and return the correct content.

## 14.2 SEO Metadata

Every public page must have:

- Unique title.
- Unique description.
- Canonical URL.
- Open Graph title.
- Open Graph description.
- Open Graph image.
- Twitter/X metadata.
- Correct language metadata.
- Robots directives.

Create localized metadata for all six languages.

## 14.3 Hreflang

Implement reciprocal hreflang relationships for all localized versions.

Use:

- en
- it
- es
- uk
- cs
- ru
- x-default

Every localized page must have its own canonical URL.

Do not canonicalize every language page to English.

## 14.4 Sitemap

Generate:

`https://pqvault.sergiomeloni.com/sitemap.xml`

Include:

- All public language versions.
- Documentation pages.
- Educational articles.
- Public landing pages.

Include hreflang relationships.

Create:

`robots.txt`

Never expose private user data or generated verification reports.

## 14.5 Structured Data

Use valid JSON-LD where appropriate.

Implement:

- SoftwareApplication.
- WebSite.
- BreadcrumbList.
- Article.
- Organization only if the corresponding organization information is accurate.

For SoftwareApplication:

- Name: PQVault.
- Category: SecurityApplication.
- Operating system: Web Browser.
- Price: Free, if genuinely free.
- URL.
- Description.
- Version.

Never fabricate ratings, reviews, certifications, awards or endorsements.

# 15. AI SEARCH OPTIMIZATION (GEO)

Optimize PQVault for discovery through:

- ChatGPT Search.
- Google AI Overviews.
- Google AI Mode.
- Perplexity.
- Microsoft Copilot.
- Bing.
- Other AI search systems.

Create comprehensive, original and technically accurate documentation.

Create educational pages covering:

1. What is post-quantum encryption?
2. How does ML-KEM-768 work?
3. What is NIST FIPS 203?
4. How does browser-based encryption work?
5. What is zero-knowledge encryption?
6. AES-256-GCM explained.
7. Post-quantum vs traditional encryption.
8. How to encrypt files online without uploading them.
9. How to encrypt files without an account.
10. How to securely share encrypted files.
11. How to generate post-quantum keys.
12. How to protect private keys.
13. How to sign files using ML-DSA-65.
14. How to verify digital signatures.
15. How to calculate file hashes.
16. How to verify encrypted files.

Create professional localized versions.

Each article must include:

- Clear title.
- Direct answer near the beginning.
- Detailed technical explanation.
- Examples.
- References to official standards.
- Links to PQVault documentation.
- Last updated date.
- Accurate authorship information.

Avoid generic, repetitive AI-generated content.

## 15.1 AI Documentation Files

Create:

- `/llms.txt`
- `/llms-full.txt`
- `/ai.txt` (optional)

Include:

- Product description.
- Features.
- Algorithms.
- Security architecture.
- Limitations.
- Supported languages.
- GitHub repository.
- Documentation links.

Provide public Markdown documentation where useful.

Do not claim these files guarantee AI search indexing or citation.

## 15.2 Crawlability

SEO-critical pages must be available as crawlable HTML.

Use static prerendering or static generation compatible with React and Vite.

Do not rely exclusively on client-side rendering for important SEO content.

The encryption application itself may remain a client-side React application.

# 16. APPLICATION SECURITY — OWASP HARDENING

Security is a first-class requirement.

A successful JavaScript injection could compromise all cryptographic operations.

Design a defense-in-depth security architecture.

## 16.1 XSS Prevention

Protect against:

- Reflected XSS.
- Stored XSS.
- DOM-based XSS.
- Mutation XSS.
- HTML injection.
- JavaScript injection.
- SVG-based XSS.
- Attribute injection.
- URL-based injection.
- Encoding-based injection.

Mandatory requirements:

- Never use `dangerouslySetInnerHTML` without a documented security justification.
- Never use `eval()`.
- Never use `new Function()`.
- Never use `document.write()`.
- Avoid `innerHTML` and `outerHTML`.
- Use React's escaped rendering.
- Validate all untrusted input.
- Never render uploaded HTML or SVG.
- Sanitize HTML only if absolutely necessary, using a reviewed sanitizer.
- Use strict TypeScript and ESLint rules.

Treat filenames, file metadata, imported JSON, keys and file contents as untrusted.

## 16.2 Content Security Policy

Implement a strict production CSP.

Starting policy:

```http
Content-Security-Policy:
  default-src 'none';
  script-src 'self';
  style-src 'self';
  img-src 'self' blob: data:;
  font-src 'self';
  connect-src 'self';
  worker-src 'self' blob:;
  manifest-src 'self';
  object-src 'none';
  base-uri 'none';
  form-action 'self';
  frame-src 'none';
  frame-ancestors 'none';
  upgrade-insecure-requests;
```

This is a starting point and must be adjusted based on actual production requirements.

Requirements:

- No unsafe-eval.
- No unsafe-inline scripts.
- No wildcard script sources.
- No arbitrary external connections.
- No unapproved external scripts.
- No unnecessary permissions.
- No dynamically loaded external code.

Use hashes or nonces where genuinely necessary.

Test the actual production build.

## 16.3 Iframe and Clickjacking Protection

PQVault must never be embedded in third-party websites.

Configure:

```http
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

Requirements:

- Block external iframe embedding.
- No third-party iframe integrations.
- No arbitrary iframe sources.
- No iframe-based file processing.
- No external content overlays.

Do not rely only on JavaScript frame-busting.

## 16.4 Additional Security Headers

Configure:

```http
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

Enable HSTS only after verifying HTTPS for all covered subdomains.

Configure a restrictive Permissions-Policy:

```http
Permissions-Policy:
  camera=(),
  microphone=(),
  geolocation=(),
  payment=(),
  usb=(),
  serial=(),
  bluetooth=()
```

## 16.5 Trusted Types

Where supported, implement Trusted Types.

Use a restrictive policy.

Never create a policy that returns unsanitized strings.

## 16.6 File Upload Security

Protect against:

- Malformed containers.
- Integer overflow.
- Invalid offsets.
- Buffer errors in WASM dependencies.
- Malicious metadata.
- Oversized headers.
- Decompression bombs.
- Resource exhaustion.
- Malformed UTF-8.
- Truncated files.
- Parser confusion.

Requirements:

- Never trust file extensions.
- Never trust MIME types.
- Validate every binary field.
- Apply strict resource limits.
- Avoid unnecessary decompression.
- Never execute uploaded content.
- Use safe download filenames.
- Release temporary object URLs.
- Never expose plaintext before authentication.

## 16.7 WebAssembly Security

Use audited and maintained WASM implementations.

Requirements:

- Pin dependencies.
- Verify binary provenance.
- Review upstream code.
- Validate memory boundaries.
- Minimize imports.
- Validate every input and output buffer.
- Fuzz malformed inputs.
- Document memory limitations.

Never dynamically download WASM modules from external sources.

## 16.8 Supply-Chain Security

Protect against:

- Malicious npm packages.
- Typosquatting.
- Dependency confusion.
- Compromised transitive dependencies.
- Compromised build pipelines.
- Malicious GitHub Actions.

Implement:

- Exact dependency version pinning.
- Committed lockfile.
- Automated vulnerability scanning.
- Dependabot.
- SBOM generation.
- npm audit.
- GitHub Actions pinned to immutable commit SHAs.
- Restricted workflow permissions.
- Protected release workflows.
- Signed releases where practical.
- Reproducible builds.

Review all cryptographic dependency updates manually.

## 16.9 Prototype Pollution

Protect against unsafe JavaScript object manipulation.

Requirements:

- Validate imported JSON.
- Avoid unsafe recursive merging.
- Reject unexpected object properties where appropriate.
- Use Object.hasOwn().
- Avoid untrusted property names.
- Avoid unsafe deserialization.
- Strictly allowlist algorithm identifiers.

## 16.10 Service Worker Security

Offline functionality must never persist sensitive information.

The service worker may cache static application assets only.

Never cache:

- Original files.
- Encrypted files.
- Private keys.
- Passwords.
- Plaintext.
- Verification reports.

Do not use IndexedDB or Cache API for cryptographic secrets.

Provide a way to clear application caches.

## 16.11 Cryptographic Data Isolation

Use dedicated Web Workers.

Keep sensitive key material out of React state.

Do not log secrets.

Do not include secrets in exceptions.

Do not expose keys through URLs.

Validate all worker messages.

Minimize the lifetime and copies of sensitive buffers.

Clear references on a best-effort basis.

Document that Web Workers do not provide a complete isolation boundary against malicious JavaScript on the same origin.

## 16.12 Resource Exhaustion

Implement:

- File size limits.
- Memory limits.
- Bounded chunk processing.
- Bounded worker concurrency.
- Operation cancellation.
- Safe error handling.
- No unbounded allocations.

Document side-channel limitations.

# 17. PRIVACY AND NETWORK ISOLATION

The application must never transmit user files or secrets.

Implement:

- No analytics.
- No tracking.
- No advertising.
- No telemetry.
- No backend APIs.
- No external fonts.
- No external scripts.
- No third-party CDNs.
- No unnecessary connections.

All application assets must be self-hosted.

Test network activity with Playwright interception.

Verify:

- No original file upload.
- No encrypted file upload.
- No public key transmission.
- No private key transmission.
- No password transmission.
- No plaintext transmission.
- No unexpected external requests.

Do not confuse the fact that the website serves JavaScript with proof that the JavaScript is trustworthy.

A compromised hosting environment could distribute malicious application code.

Document this supply-chain threat.

Provide:

- Public source code.
- Reproducible builds.
- Signed releases.
- Standalone offline distribution.
- Public dependency information.

# 18. HOSTING AND DEPLOYMENT

Primary domain:

`pqvault.sergiomeloni.com`

GitHub repository:

`pqvault`

The repository must be public.

Preferred architecture:

- Static application hosting.
- GitHub repository.
- GitHub Actions.
- HTTPS.
- Custom domain.
- No backend.
- No database.

Evaluate hosting carefully.

**Important:** GitHub Pages does not provide general arbitrary HTTP response-header configuration. If required security headers cannot be enforced there, use a hosting platform or edge configuration that supports them, such as Cloudflare Pages or a properly configured web server.

Do not weaken the security requirements simply to use a particular hosting provider.

## Deployment Requirements

- Custom domain.
- HTTPS.
- Correct DNS.
- Strict CSP.
- HSTS after appropriate validation.
- Security headers.
- Automated deployment.
- Production build verification.
- Deployment rollback.
- Release versioning.

## Standalone Offline Distribution

Provide a downloadable standalone distribution.

Users should be able to:

1. Download the application.
2. Verify its release signature or checksum.
3. Run it locally.
4. Perform cryptographic operations without connecting to PQVault.

Document how to verify the downloaded application.

# 19. INTERNATIONALIZED DOCUMENTATION

Create complete localized documentation.

Directory:

```text
docs/
├── en/
├── it/
├── es/
├── uk/
├── cs/
└── ru/
```

Documentation must cover:

- Getting started.
- Encryption.
- Decryption.
- Key generation.
- Key management.
- Digital signatures.
- File verification.
- Security architecture.
- Threat model.
- Privacy.
- Supported algorithms.
- File formats.
- Limitations.

Keep technical terminology consistent.

# 20. PROJECT STRUCTURE

Use a modular architecture.

Suggested structure:

```text
pqvault/
├── public/
│   ├── robots.txt
│   ├── sitemap.xml
│   ├── llms.txt
│   ├── llms-full.txt
│   └── assets/
│
├── src/
│   ├── app/
│   │   ├── routes/
│   │   ├── layouts/
│   │   └── providers/
│   │
│   ├── components/
│   │   ├── navigation/
│   │   ├── encryption/
│   │   ├── decryption/
│   │   ├── keys/
│   │   ├── verification/
│   │   └── signatures/
│   │
│   ├── crypto/
│   │   ├── kem/
│   │   ├── signatures/
│   │   ├── symmetric/
│   │   ├── kdf/
│   │   ├── key-management/
│   │   ├── hashing/
│   │   └── formats/
│   │
│   ├── workers/
│   │
│   ├── i18n/
│   │   ├── index.ts
│   │   └── locales/
│   │       ├── en.json
│   │       ├── it.json
│   │       ├── es.json
│   │       ├── uk.json
│   │       ├── cs.json
│   │       └── ru.json
│   │
│   ├── seo/
│   ├── hooks/
│   ├── services/
│   ├── types/
│   └── utils/
│
├── tests/
│   ├── crypto/
│   ├── integration/
│   ├── security/
│   ├── browser/
│   ├── fuzz/
│   └── vectors/
│
├── docs/
│   ├── FILE-FORMAT.md
│   ├── CRYPTOGRAPHY.md
│   ├── SECURITY.md
│   ├── THREAT-MODEL.md
│   ├── PRIVACY.md
│   ├── KEY-MANAGEMENT.md
│   └── CONTRIBUTING.md
│
├── .github/
│   ├── workflows/
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
│
├── package.json
├── package-lock.json
├── tsconfig.json
├── vite.config.ts
├── README.md
├── LICENSE
└── SECURITY.md
```

Adjust the structure when justified, but preserve separation between cryptographic logic, UI, documentation and tests.

# 21. TESTING AND QUALITY ASSURANCE

Testing is mandatory.

## 21.1 Cryptographic Tests

Test:

- ML-KEM key generation.
- ML-KEM encapsulation.
- ML-KEM decapsulation.
- ML-KEM official vectors.
- ML-DSA key generation.
- ML-DSA signing.
- ML-DSA verification.
- ML-DSA official vectors.
- AES-GCM encryption.
- AES-GCM decryption.
- HKDF derivation.
- Argon2id derivation.
- Invalid keys.
- Invalid signatures.
- Tampered ciphertext.
- Tampered metadata.
- Incorrect passwords.
- Incorrect nonces.

## 21.2 File Tests

Test:

- Empty files.
- Small files.
- Large files.
- Binary files.
- Unicode filenames.
- Different MIME types.
- Truncated containers.
- Corrupted chunks.
- Reordered chunks.
- Duplicated chunks.
- Modified headers.
- Malformed input.

## 21.3 Browser Tests

Use Playwright.

Test:

- Chromium.
- Firefox.
- WebKit.

Verify all primary workflows.

Test browser compatibility.

Do not assume that browser APIs are uniformly supported.

## 21.4 Security Tests

Test:

- Reflected XSS.
- DOM-based XSS.
- Malicious filenames.
- Malicious metadata.
- SVG injection.
- HTML injection.
- Prototype pollution.
- Malformed JSON.
- Iframe embedding.
- Clickjacking headers.
- CSP enforcement.
- Unauthorized external connections.
- File parser attacks.
- Resource exhaustion.
- Dependency vulnerabilities.

## 21.5 Privacy Tests

Intercept browser network activity.

Verify that no files, passwords, private keys or plaintext are transmitted.

Run tests against the production build.

## 21.6 SEO Tests

Test:

- All six languages.
- Translation completeness.
- Language routing.
- Canonical URLs.
- Hreflang.
- Sitemap.
- Robots.txt.
- JSON-LD.
- Metadata.
- Crawlable HTML.
- Internal links.
- Broken routes.

Target Lighthouse scores of 95+ for SEO, accessibility and best-practice metrics where achievable, without compromising security.

# 22. DOCUMENTATION

Create the following public documentation:

- README.md
- SECURITY.md
- THREAT-MODEL.md
- CRYPTOGRAPHY.md
- FILE-FORMAT.md
- KEY-MANAGEMENT.md
- PRIVACY.md
- CONTRIBUTING.md
- CHANGELOG.md
- LICENSE

Document:

- Architecture.
- Cryptographic algorithms.
- Protocol design.
- Key formats.
- File formats.
- Threat model.
- Browser assumptions.
- Memory limitations.
- Side-channel considerations.
- Supply-chain risks.
- Recovery limitations.
- Known vulnerabilities.
- Security audit status.
- Supported browsers.

Never claim that PQVault is FIPS 140-3 validated unless formal validation has actually been obtained.

Never claim an independent security audit unless one has been completed.

# 23. GITHUB OPEN-SOURCE REQUIREMENTS

Create a public repository:

`pqvault`

Use Apache-2.0 licensing.

Include:

- Complete source code.
- Documentation.
- Issue templates.
- Pull request templates.
- CI/CD workflows.
- Security policy.
- Dependency scanning.
- Automated tests.
- Release history.
- SBOM.
- Reproducible build instructions.

Configure:

- Protected main branch.
- Required CI checks.
- Restricted GitHub Actions permissions.
- Dependency update review.
- Signed release artifacts where practical.

Do not publish an unreviewed cryptographic implementation as production-ready.

# 24. DEVELOPMENT ROADMAP

Work incrementally.

Do not generate the entire application without first establishing a sound architecture.

## Phase 1 — Architecture and Research

- Inspect the development environment.
- Initialize React, TypeScript and Vite.
- Evaluate cryptographic dependencies.
- Review NIST standards.
- Define threat model.
- Design `.pqvault`.
- Define key formats.
- Define signing formats.
- Design security architecture.
- Define multilingual URL structure.
- Define SEO architecture.

Deliver architecture documentation before implementation.

## Phase 2 — Cryptographic Engine

- Integrate ML-KEM-768.
- Integrate ML-DSA-65.
- Implement HKDF.
- Implement AES-256-GCM.
- Implement Argon2id.
- Implement key management.
- Implement hashing.
- Validate official test vectors.

## Phase 3 — File Formats and Processing

- Implement `.pqvault`.
- Implement signed-file format.
- Implement bounded-memory file processing.
- Implement authenticated chunking.
- Implement file validation.
- Implement safe decryption.

## Phase 4 — Key Management

- Build key generator.
- Implement key import/export.
- Implement private key protection.
- Implement fingerprints.
- Test recovery and error handling.

## Phase 5 — Verification and Signatures

- Implement hash verification.
- Implement container validation.
- Implement cryptographic authentication verification.
- Implement ML-DSA signature verification.
- Implement digital signing.
- Implement verification reports.

## Phase 6 — User Interface

- Homepage.
- Encryption.
- Decryption.
- Key Generator.
- File Verification.
- Digital Signatures.
- Documentation.
- Security pages.
- Responsive design.

## Phase 7 — Internationalization

Implement all six languages.

Verify translation completeness.

Implement localized URLs and metadata.

## Phase 8 — SEO and GEO

Implement:

- Static prerendering.
- Sitemap.
- Robots.txt.
- Canonical URLs.
- Hreflang.
- JSON-LD.
- llms.txt.
- Localized documentation.
- Educational content.

## Phase 9 — Security Hardening

- CSP.
- Security headers.
- XSS prevention.
- Iframe prevention.
- Dependency auditing.
- Supply-chain security.
- File parser fuzzing.
- Network isolation testing.
- Reproducible builds.

## Phase 10 — Release and Deployment

- Publish GitHub repository.
- Configure CI/CD.
- Configure domain.
- Deploy HTTPS.
- Verify security headers.
- Test production.
- Publish documentation.
- Publish signed releases.
- Perform independent security review.

# 25. DEVELOPMENT RULES

These rules are mandatory throughout development:

1. Never invent cryptographic algorithms.
2. Never manually implement standardized cryptographic primitives.
3. Never silently downgrade security.
4. Never transmit files or secrets.
5. Never persist private keys or passwords.
6. Never use Math.random() for cryptographic purposes.
7. Never trust uploaded file metadata.
8. Never release plaintext before authentication succeeds.
9. Never use unreviewed cryptographic dependencies.
10. Never claim unsupported security certifications.
11. Never claim security audit completion without evidence.
12. Never mark features complete without tests.
13. Never mix cryptographic code with UI code.
14. Never introduce unnecessary third-party dependencies.
15. Never weaken CSP for development convenience in production.
16. Never assume that client-side encryption protects against compromised JavaScript.
17. Never make unsupported zero-knowledge or privacy claims.
18. Document every important security decision.
19. Report unresolved vulnerabilities honestly.
20. Stop and request architectural clarification rather than improvising an unsafe cryptographic solution.

# 26. PRODUCTION ACCEPTANCE CRITERIA

PQVault must not be declared production-ready until:

- All primary modules work.
- ML-KEM-768 passes relevant official test vectors.
- ML-DSA-65 passes relevant official test vectors.
- AES-GCM authentication works correctly.
- Key export/import is tested.
- File formats are documented.
- Chunked encryption has undergone appropriate review.
- Authentication failures never release plaintext.
- All six languages are complete.
- Public pages are crawlable.
- SEO metadata is correct.
- Security headers are active.
- CSP is tested.
- Iframe embedding is blocked.
- No known exploitable XSS remains.
- File parsing passes malformed-input tests.
- No secrets are transmitted.
- Network isolation tests pass.
- Dependencies have been reviewed.
- Documentation is complete.
- Known limitations are published.

Production readiness must be assessed separately from formal certification and independent security audit status.

# 27. FINAL PRODUCT VISION

PQVault should become a trusted, open-source post-quantum cryptographic toolkit available to anyone.

Its core capabilities:

- Encrypt files.
- Decrypt files.
- Generate ML-KEM key pairs.
- Generate ML-DSA key pairs.
- Protect private keys.
- Sign files.
- Verify digital signatures.
- Calculate file hashes.
- Verify file integrity.
- Validate encrypted containers.
- Operate offline.
- Support six languages.

Its defining principles:

**No uploads. No accounts. No tracking. No stored keys. No server-side encryption.**

The project must be transparent, technically accurate, independently verifiable and built around recognized cryptographic standards.

---

# 28. INSTRUCTIONS TO THE CODING AGENT

Start by inspecting the available environment.

Do not immediately generate the complete application.

First:

1. Create a technical architecture document.
2. Create the threat model.
3. Evaluate ML-KEM and ML-DSA implementations.
4. Identify maintained cryptographic dependencies.
5. Verify official NIST test vector availability.
6. Design the `.pqvault` format.
7. Design the signed-file format.
8. Identify all browser compatibility constraints.
9. Design the React architecture.
10. Design the internationalization and SEO architecture.
11. Identify hosting requirements for security headers.

Then present the architecture, dependencies, security assumptions and unresolved risks.

Once the architecture is approved, implement the project incrementally.

For each phase:

- Explain what was implemented.
- List modified files.
- Run automated tests.
- Report test results.
- Report security considerations.
- Identify unresolved issues.
- Do not claim completion when tests are missing or failing.

Use production-quality code.

Do not sacrifice cryptographic correctness, application security or privacy to accelerate development.

**The ultimate objective is to build a genuine, trustworthy, open-source post-quantum security product, not merely a working frontend.**
