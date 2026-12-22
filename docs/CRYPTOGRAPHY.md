# Cryptographic architecture and dependency evaluation

Status: Phase 1 research, 2026-12-22. No crypto package is installed or approved.
This document selects integration requirements, not new cryptographic primitives.

## Primitive policy

Use ML-KEM-768 for encapsulation only (FIPS 203), ML-DSA-65 for signatures only
(FIPS 204), Web Crypto AES-256-GCM (96-bit nonce, 128-bit tag), HKDF-SHA-384
(RFC 5869), Argon2id v1.3 (RFC 9106), and SHA-256/384/512 for hashing.
Never implement these primitives by hand. No Kyber/Dilithium pre-standard
encodings, silent parameter-set changes, password KDF substitutions or implicit
hybrid suites. Algorithm identifiers refer to final standards, not library names.

Use `crypto.getRandomValues` and Web Crypto key generation, with randomness
failure causing operation failure. Each encryption has fresh encapsulation or
fresh password salt, a fresh HKDF salt, fresh nonce material and independent
derived keys/context. Never reuse an operation key to encrypt another file.
Never use Math.random or a userspace replacement entropy source.

## Evidence and candidates

Package versions below are the environment registry's exact responses on the
research date, not selected dependencies. GitHub release metadata is recorded
separately because it did not always match the registry. Source README claims
describe upstream, not an audit performed by PQVault.

| Candidate                     | Verified version / activity                                                                      | License and review evidence                                                                                                              | Disposition                                                                                                               |
| ----------------------------- | ------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `@noble/post-quantum`         | Registry 0.8.0; GitHub release 0.8.1 on 2026-12-22; repository pushed 2026-12-22                 | MIT; current README explicitly says not independently audited; self-audit at 0.6.1 is not independent review                             | Maintained JS integration/reference candidate only; **not WASM**, not compliant with audited-WASM requirement             |
| `@noble/hashes`               | Registry 2.5.0; GitHub release 2.5.1 on 2026-12-18; repository pushed 2026-12-18                 | MIT; upstream links Cure53 independent audit of **1.0.0, January 2022**, not a current-version blanket audit                             | Preferred incremental SHA-2 candidate after version-diff/provenance review; JS incremental API avoids WASM/CSP complexity |
| `hash-wasm`                   | Registry 4.13.0; matching GitHub v4.13.0 on 2026-11-07                                           | MIT wrapper, embedded C sources have their own permissive notices; no independent package audit established from inspected documentation | Argon2id and optional incremental SHA-2 WASM candidate; blocked pending artifact/source/license/review evidence           |
| `liboqs`                      | GitHub 0.17.0 release 2026-12-09; repository pushed 2026-12-20                                   | General MIT license; per-component exceptions apply; an audit of the exact selected browser build was not established                    | Maintained native source candidate, not by itself a browser WASM package or proof of audited JS bindings                  |
| `@oqs/liboqs-js`              | Registry 0.15.1; no GitHub release endpoint result (404); repo pushed 2026-12-17                 | MIT general license; README states no formal audit and **no active maintenance**                                                         | Do not select as production browser backend despite recent pushes; maintenance must be explicitly re-established          |
| Native browser Web Crypto PQC | Modern algorithms proposal; MDN compatibility data lists experimental, differing browser support | Browser implementation is not PQVault certification; runtime/algorithm/context behavior must be probed                                   | Optional future provider only after equivalent vector/encoding/browser tests, never a portability assumption              |

Do not claim that all Noble libraries share an audit, or that a native liboqs
review covers Emscripten output, allocator, JavaScript wrapper, entropy bridge or
WASM boundary. A scanner, test suite, release signature or reproducibility study
is not an independent security audit. npm MIT metadata does not remove embedded
source attribution obligations. Exact shipped files need a license inventory.

The latest Noble registry/GitHub mismatch and public-registry transport failures
must be resolved before locking any crypto version. We have verified package
metadata and upstream statements, not tarball-to-source reproducibility.

## Recommended integration decision

Preserve the audited, maintained WASM requirement and keep production PQC gated.
Request review evidence tied to exact ML-KEM/ML-DSA sources, compiler and WASM/FFI
artifact; otherwise commission or obtain such review. Do not manually port
ML-KEM/ML-DSA. A reproducible wrapper over established sources is an option only
with explicit approval and independent wrapper/build review, not an approval
shortcut.

An owner-approved experimental JS adapter could use Noble for functional
development and official-vector checks, clearly marked as a deviation from the
WASM requirement. This recommendation is **not permission to install or publish
it as an approved provider**. Keep provider capabilities and key encodings behind
typed adapters; no runtime remote code or crypto-package CDN.

Prefer Web Crypto for AES-GCM and HKDF-SHA-384. `subtle.digest` accepts the whole
message and cannot meet bounded-memory large-file hashing. Prefer vetted
incremental Noble SHA-2 after reviewing the selected revision, or the same
reviewed WASM artifact used for Argon2 if it satisfies both needs. Do not select
Noble's JS Argon2 as a performance workaround, and do not replace required
Argon2id with scrypt/PBKDF2 silently.

## Argon2id resource and password policy

Proposed versioned profiles for measurement, not tuned production defaults:
Argon2id version 0x13, 16-byte random salt, 32-byte output, one lane;
64 MiB / 3 passes as initial benchmark candidate, up to 256 MiB / 10 passes
only through reviewed profiles. The final supported set should be an explicit
allowlist, not any value below a numerical ceiling. Reject unexpected versions,
invalid lane/memory relationships, out-of-policy costs and oversized passwords
before invoking WASM or allocating its heap. No downgrade on memory failure;
show a localized unsupported/resource-limit error.

Benchmark on target low-memory devices, account for WASM heap and copies, and
use a single expensive worker. A synchronous KDF needs worker termination for
prompt cancellation. Password bytes are UTF-8, no implicit normalization or
trimming; the UI must explain this. Proposed maximum is 1024 encoded bytes.
Do not persist the password or saved hashing state. Changing password encoding
or KDF semantics requires a new documented version/profile.

## Official standards and vector acquisition

The final [FIPS 203 publication](https://csrc.nist.gov/pubs/fips/203/final)
and [FIPS 204 publication](https://csrc.nist.gov/pubs/fips/204/final) were checked.
Both published 2024-08-13 and currently link errata/potential-update sheets.
Track their applicable revisions; do not silently apply draft Kyber/Dilithium
test material as final-standard evidence.

Official public sample material is in NIST's
[ACVP-Server repository](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files).
Research snapshot:
`3adf0837732eab0f801b387692b2db2166687208`.

| Operation                          | Exact directory under `gen-val/json-files/` |
| ---------------------------------- | ------------------------------------------- |
| ML-KEM key generation              | `ML-KEM-keyGen-FIPS203`                     |
| ML-KEM encapsulation/decapsulation | `ML-KEM-encapDecap-FIPS203`                 |
| ML-DSA key generation              | `ML-DSA-keyGen-FIPS204`                     |
| ML-DSA signature generation        | `ML-DSA-sigGen-FIPS204`                     |
| ML-DSA signature verification      | `ML-DSA-sigVer-FIPS204`                     |

Directory listings were verified, including `prompt.json`,
`expectedResults.json`, `registration.json`, `validation.json` and
`internalProjection.json` in the checked keyGen/sigVer examples.
Registration files confirm ML-KEM-768 and ML-DSA-65 parameter sets.
The repository also lists `ML-KEM-encapDecap-FIPS203-tr1` and
`ML-DSA-sigGen-FIPS204-tr1`; assess the applicable revision explicitly.

For example:
[pinned ML-KEM registration](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-keyGen-FIPS203/registration.json)
and
[pinned ML-DSA registration](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/registration.json).
Obtain prompts and expected results from the same commit, record source URL,
digest and usage/license notices in the eventual fixture manifest, and join
`tgId`/`tcId` rather than array position. Distinguish internal deterministic
interfaces from public APIs, pure/prehash variants, contexts and randomized
signing options. Deterministic test entropy must never reach production.

Phase 2 must execute the relevant final-standard cases against the pinned
provider, including positive/negative functional cases, then test independent
implementation interoperability. Phase 1 only confirmed availability and
registration content: **no cryptographic vectors have been executed**.
Passing public sample vectors is not ACVP certification, exhaustive validation
or FIPS 140-3 validation.

Use RFC 5869 vectors for HKDF where applicable and independently sourced
SHA-384 cases; RFC 9106 vectors for Argon2id; official NIST AES-GCM/SHA-2
vectors for symmetric/hash adapters. Container fixtures must be derived after
format approval, include exact bytes and expected results, and be reproducible.
Do not label generated PQVault round-trip fixtures as NIST vectors.

## Key separation, fingerprints and authenticity

ML-KEM and ML-DSA keys have distinct algorithm/usage/encoding tags and worker
handles. Validate standard public/private key lengths and provider-required
checks, not just filenames or MIME. A well-formed public key does not establish
ownership, and a private-key length check is not full key validation.

Fingerprints are computed from **public** key bytes with an unambiguous
algorithm/encoding prefix, as proposed in [key management](KEY-MANAGEMENT.md).
Users must compare through an authenticated channel. Never derive fingerprints
from private bytes or trust a container's claimed fingerprint.

ML-KEM implicit rejection may yield an unrelated shared secret rather than an
exception. Only complete file authentication establishes successful decryption;
do not produce a separate misleading "decapsulation valid" success state.
Signature verification establishes correspondence to the supplied key and exact
signed bytes, not real-world signer identity.

For large files, propose standardized HashML-DSA-65 with SHA-512 under a separate
suite identifier and documented context, if the selected provider supports the
FIPS interface. Signing a hand-rolled file hash with pure ML-DSA is not the same
thing and is not an implicit fallback.

## Review and limitations

The format, Argon2 profiles, streaming limits, provider selection and output
policy remain unapproved. No independent review of PQVault has occurred.
Browser JS/WASM cannot promise universal constant-time behavior, perfect buffer
erasure, protection from malicious same-origin scripts or trustworthy hosting.

## Upstream evidence

Inspected on 2026-12-22; upstream main branches can change.

- [Noble PQ README and explicit audit status](https://github.com/paulmillr/noble-post-quantum#security)
- [Noble PQ GitHub releases](https://github.com/paulmillr/noble-post-quantum/releases)
- [Noble hashes audit scope and streaming API](https://github.com/paulmillr/noble-hashes#security)
- [Noble hashes releases](https://github.com/paulmillr/noble-hashes/releases)
- [hash-wasm README / build and streaming descriptions](https://github.com/Daninet/hash-wasm)
- [hash-wasm license and embedded-source caveat](https://github.com/Daninet/hash-wasm/blob/master/LICENSE)
- [liboqs maintained source](https://github.com/open-quantum-safe/liboqs)
- [liboqs license and component exceptions](https://github.com/open-quantum-safe/liboqs/blob/main/LICENSE.txt)
- [liboqs-js maintenance and formal-audit notices](https://github.com/open-quantum-safe/liboqs-js)
- [MDN SubtleCrypto compatibility data](https://github.com/mdn/browser-compat-data/blob/main/api/SubtleCrypto.json)
- [Web Crypto modern algorithms](https://wicg.github.io/webcrypto-modern-algos/)
- [HKDF / RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
- [Argon2 / RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)
