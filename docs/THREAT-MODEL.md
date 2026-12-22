# PQVault threat model

Status: experimental design approved for Phase 2; no independent audit or production approval.
Updated: 2026-12-22. Scope: the proposed system, not a claim of implemented controls.

## Assets and trust boundaries

Protect local plaintext, passwords, private keys, shared/derived secrets,
authenticity of files, availability of recovery material, and correctness of
verification results. Public keys are not secret but their authenticity matters.
Filenames, sizes, timestamps and reports may also be sensitive.

Boundaries are: static publisher/origin -> TLS-terminating Cloudflare proxy ->
browser code; local inputs -> parser;
UI -> worker messages; worker -> JS/WASM provider; memory -> user-directed
downloads; public source -> dependency/build/release artifacts. No boundary
permits uploads or secret persistence. The host can see requests for static
assets and associated network metadata. Cloudflare is a trusted delivery
intermediary, not a blind encrypted tunnel: it can observe requests and replace
assets before the browser receives them.

Assume the OS, browser, cryptographic randomness, and approved application
artifact are functioning correctly. Assume imported files, keys, messages,
password-protection parameters, metadata, clipboard values and URLs are hostile.
Assume a recipient public key may have been substituted until its fingerprint
is checked through an authenticated independent channel.

## Threats, proposed controls and residual risk

| Threat                                                         | Proposed control and required evidence                                                                                                                                                    | Residual risk                                                                                                               |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Compromised hosting or build distributes hostile JavaScript    | Pinned dependencies, isolated build/release permissions, reproducible assets, signed offline artifacts, public source and provenance                                                      | A live compromised origin can read secrets despite CSP and workers; source availability alone is not protection             |
| DOM injection via filename, metadata, translation or route     | React text rendering, fixed attributes/allowlisted URLs, no uploaded HTML/SVG display, no HTML sinks, CSP/Trusted Types, production injection tests                                       | Same-origin script compromise bypasses ordinary application separation                                                      |
| Malformed or oversized containers                              | Fixed bounded framing, checked offsets, no recursive merge/decompression, strict UTF-8/length/unknown-field policy, bounded worker memory, malformed-input tests                          | Native/WASM defects and browser memory pressure remain possible                                                             |
| Resource-exhausting KDF/settings                               | Validate allowlisted parameter profiles before allocation, one worker operation, memory/time policy, cancellation by termination                                                          | A local user can still consume local resources; mobile limits vary                                                          |
| Modified, reordered, duplicated or truncated encrypted content | Reviewed stream construction, authenticated header/sequence/final marker, exact EOF, no success or download before complete authentication                                                | The proposed PQVault profile has not been independently reviewed                                                            |
| Wrong password/private key                                     | Generic authentication-failed result, no partial completed output; no separate password-verifier oracle                                                                                   | Password entropy and offline guessing remain outside software guarantees                                                    |
| Attacker replaces recipient key                                | Full public fingerprint, algorithm/usage separation, trusted-key import, independent-channel comparison                                                                                   | PQVault has no identity directory, certificate authority or account recovery                                                |
| Forged signer identity claims                                  | Verify against explicitly supplied trusted public key, recompute fingerprint, distinguish signature validity from identity                                                                | Valid signatures do not establish human identity or trustworthiness                                                         |
| Private-key exposure in UI/storage/logs                        | Worker key handles, uncontrolled password field, no secret React state/storage/cache/logging/URLs, short buffer lifetime, clear action                                                    | DOM input, JS strings, garbage collector, swap, extensions and browser crash data prevent guaranteed zeroization            |
| Output path/content abuse                                      | Treat filenames as hints; sanitize separators/control characters/reserved names and cap UTF-8 length; inert download; revoke URLs                                                         | Operating-system file associations can execute content if the user later opens it                                           |
| Framing or suite confusion                                     | Distinct magic/versions/usages, allowlisted suites, exact lengths, domain separation, reject unsupported combinations                                                                     | Format mistakes require independent protocol review and interoperability evidence                                           |
| Unintended network egress                                      | No APIs, CDN, analytics or runtime external imports; bundled assets, restrictive CSP, production request interception                                                                     | CSP `'self'` permits same-origin traffic; malicious same-origin code can exfiltrate and is not solved by interception tests |
| Hostile embedding/clickjacking                                 | HTTP frame-ancestors none and X-Frame-Options DENY, actual embedded-page tests                                                                                                            | Headers do not make a compromised top-level page trustworthy                                                                |
| Offline/service-worker stale compromise                        | Static-only cache allowlist, versioned manifests, explicit updates, cache removal/unregister controls                                                                                     | A previously malicious worker or browser profile can undermine future loads                                                 |
| Dependency/FFI supply-chain issue                              | Pin source/tarball/toolchain, inspect licenses/imports, verify build provenance, vectors and artifact hashes                                                                              | Package popularity, an audit of another version, or no npm advisories is not approval                                       |
| Proxy rewrites assets or origin is directly reachable          | Full (strict) origin TLS, Cloudflare-only origin firewall/authentication, disable Rocket Loader/Email Obfuscation/analytics/Zaraz/Auto Minify; compare edge assets and headers to release | A compromised proxy can still replace code or CSP; logging exists at both edge and origin                                   |

## Privacy invariants

Original/encrypted files, passwords, private/public key material, plaintext and
reports must not be sent over the network. Selecting a file does not upload it.
Do not persist them in localStorage, IndexedDB, Cache API, service workers, or
hidden OPFS staging. Local storage may hold only allowlisted locale/theme
preferences. No error service or telemetry is permitted.

The user explicitly saving an output is different from automatic application
persistence. Large-file transactional output may cause browser-controlled
plaintext disk staging: this needs informed approval and disclosure, and cannot
promise secure deletion. Without a compliant output sink, refuse oversized
operations rather than silently stage data.

Runtime tests must distinguish necessary static asset requests from prohibited
user-data transmission, observe same-origin requests as well as external ones,
and examine all request methods/bodies/URLs. Use synthetic markers, never real
secrets in test reports. A passing test covers that artifact and workflow only,
not future scripts from the hosting origin.

## Authentication and interpretation

Container parsing is structural validation, never proof of integrity or correct
credentials. ML-KEM decapsulation alone does not establish a successful
decryption or sender identity; its rejection behavior must not be turned into
an invented "valid key" check. Final AEAD authentication and exact file framing
determine operation success.

Keep "hash calculated", "expected hash matches", "container structurally valid",
"authentication successful", and "signature valid for the supplied key/content"
as distinct results. Do not independently label a fingerprint as an identity.
Do not distinguish wrong password from modified authenticating data when the
cryptographic interface cannot establish the cause.

## Explicit non-goals and limits

PQVault cannot protect secrets from a compromised OS/browser, privileged
extensions, malicious same-origin JavaScript, screen capture, clipboard
inspection, physical access to unlocked devices, or a person who receives
plaintext. Workers are not a complete security boundary. JS/WASM/browser APIs
do not give a universal constant-time or secure-erasure guarantee.

No automatic key recovery, revocation directory, certificate issuance,
password reset, escrow, forward secrecy for stored ciphertext under a later
compromised recipient key, or hiding of ciphertext length/recipient-sharing
patterns is promised. Lost private keys or passwords can mean permanent loss.
Password-only encryption is not post-quantum public-key encryption.

No security audit, FIPS 140-3 validation, guaranteed quantum immunity, production
readiness, or zero-knowledge service claim has been established.

## Acceptance evidence still required

The owner approved experimental Noble integration, bounded output policy and
draft formats for continued development; the audited-provider requirement and
independent protocol review remain production gates. Phase 2 includes selected
published-vector correctness and primitive validation/lifecycle/cancellation
tests on Node. Later phases need broader vector/independent interoperability,
container malformed-input tests, browser bounded-memory/cancellation measurements,
production browser privacy/header checks, key export/reimport recovery tests,
release provenance, and independent protocol/application review.

Phase 2 adds isolated cryptographic primitives only, not file parsing, operation
workers, caching or deployment. Controls above remain requirements unless
specific implementation and test evidence is recorded.
