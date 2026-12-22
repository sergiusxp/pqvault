# Cryptographic architecture and dependency evaluation

Status: experimental Phase 3 engine, 2026-12-22. The owner approved a Noble JS
development exception, not production use or an audited-WASM compliance claim.
All primitives are delegated to established libraries/browser APIs.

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
research date. Selected experimental dependencies are identified below;
GitHub release metadata is recorded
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

The registry/GitHub mismatch and public-registry transport failures remain
release gates, not silently resolved evidence. Experimental pins are
`@noble/post-quantum@0.8.0` and `@noble/hashes@2.5.0`; PQ transitively pins
`@noble/curves@2.5.0` and hashes 2.5.0. All three are MIT. The lockfile records
integrities, not tarball-to-source reproducibility or an independent audit.
No hash-wasm package or WASM artifact is installed.

## Approved experimental integration

Preserve the audited, maintained WASM requirement and keep production PQC gated.
Request review evidence tied to exact ML-KEM/ML-DSA sources, compiler and WASM/FFI
artifact; otherwise commission or obtain such review. Do not manually port
ML-KEM/ML-DSA. A reproducible wrapper over established sources is an option only
with explicit approval and independent wrapper/build review, not an approval
shortcut.

The owner approved Noble for experimental functional development and
official-vector checks behind `PqcProvider`. Its metadata explicitly reports
experimental/unaudited status. There is no runtime remote code, provider
auto-selection, entropy override, native-PQC fallback or crypto-package CDN.

Prefer Web Crypto for AES-GCM and HKDF-SHA-384. `subtle.digest` accepts the whole
message and cannot meet bounded-memory large-file hashing. Prefer vetted
incremental Noble SHA-2 after reviewing the selected revision, or the same
reviewed WASM artifact used for Argon2 if it satisfies both needs. Do not select
Noble's JS Argon2 as a performance workaround, and do not replace required
Argon2id with scrypt/PBKDF2 silently.

Phase 2 uses Noble hashes' Argon2id **as a deliberate experimental selection**:
it is already a pinned dependency, supports bounded asynchronous operation and
the RFC 9106 secret/associated-data test inputs, and avoids adding an unreviewed
WASM wrapper. The inspected hash-wasm wrapper lacks associated-data input for
the full RFC case; no independent audit was established for it either. This is
not evidence that JS is faster or that current Noble Argon2 is audited. The
historical hashes 1.0.0 audit does not establish review of hashes 2.5.0/Argon2.
Production selection and target-browser/mobile measurements remain open.

## Implemented engine contract and limits

The engine has no React, file I/O, network, storage or UI dependencies.

| Area              | Implemented contract                                                                                                                                                                                                                                                                                                         |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keys              | Provider-owned frozen opaque handles; generation, raw public import/export, private **seed-only** import/export, public fingerprints, explicit best-effort destruction. Separate ML-KEM/ML-DSA usages and provider ownership are checked.                                                                                    |
| Key validation    | Exact sizes; upstream ML-KEM canonical public validation; private seeds regenerate complete matching pairs via upstream keygen. Expanded private import is unavailable rather than pretending length/extracted public bytes validate it.                                                                                     |
| Signatures        | Pure ML-DSA-65 and standardized HashML-DSA-65/SHA-512 through upstream external interfaces, explicit mode/context, maximum context 255 bytes and message 64 MiB. No custom prehash encoding.                                                                                                                                 |
| AES-GCM           | Nonextractable 256-bit Web Crypto keys; fresh CSPRNG 96-bit nonce; 128-bit tag; AAD up to 64 KiB; plaintext up to 1 MiB per invocation. Plaintext is returned only after Web Crypto authentication succeeds.                                                                                                                 |
| Nonce lifetime    | Per imported CryptoKey, reserve nonce before awaiting, reject a repeated RNG result and cap encryption at 1024 invocations. Reimporting raw bytes creates a separate handle/history; callers must use fresh operation keys and not bypass the lifetime contract by reimport. This is **not** the draft STREAM record cipher. |
| HKDF              | SHA-384 via Web Crypto; 1..64 output bytes, bounded inputs. Operation helper binds distinct versioned stream/wrap domains and the 48-byte header digest, with 32-byte input keying material and salt. Fresh operation salts/keys are the future workflow's responsibility.                                                   |
| Hashes            | Incremental SHA-256/384/512, maximum update 1 MiB and cumulative input 1 GiB. Async-iterable helper provides backpressure, cooperative cancellation and cleanup, not File/Blob processing.                                                                                                                                   |
| Errors and memory | Fixed engine codes; upstream PQ errors replaced without logging inputs/causes. Owned password/IKM/plaintext/message copies are wiped in finally paths; key destruction invalidates handles. Caller-owned bytes/results remain the caller's responsibility. No guaranteed JS/native-key erasure.                              |

Seed encodings are **not** draft `.pqvkey` encoding 1; see
[key encoding boundary](KEY-MANAGEMENT.md#phase-2-seed-only-primitives).
Explicit raw seed export is a low-level primitive, not a protected user export.
No key containers/password wrapping or UI has been implemented. Phase 3 adds the
separate encrypted/signed framing, bounded STREAM composition, transactional
output interface and dedicated worker described in [file format](FILE-FORMAT.md).
This uses fresh per-operation keys and its own sequential nonce context, with
1025 total records including metadata; it does not relax the independent
random-nonce convenience API's 1024-invocation cap.

The owner accepted the current 64 MiB sign/verify bound on 2026-12-22.
The selected HashML API accepts a whole message; it does not expose a reviewed
streaming/precomputed-digest interface. Therefore the engine deliberately caps
messages at 64 MiB and **does not claim the approved large-file signature feature
is implemented**. Resolving that provider interface is a later integration gate;
do not emulate it by signing a custom SHA-512 digest with pure ML-DSA.
PQC operations are synchronous and now run inside the dedicated worker when using
the worker interface. Low-level direct calls are still synchronous. Argon2
cancellation is cooperative; no hard real-time cancellation bound is promised.

## Argon2id resource and password policy

The implemented versioned allowlist is Argon2id 0x13, 16-byte random salt,
32-byte output, p=1, t=3 and memory 64/128/256 MiB. An explicit profile is
required; there is no default. Reject arbitrary profile IDs and empty or
over-1024-byte passwords before allocation. One derivation runs per module,
with a 256 MiB algorithm-memory ceiling; this is not a total browser-memory cap.
There is no silent downgrade on resource failure.

Benchmark on target low-memory devices, account for algorithm memory and copies, and
use a single expensive worker. A synchronous KDF needs worker termination for
prompt cancellation. Password bytes are UTF-8, no implicit normalization or
trimming; the UI must explain this. Proposed maximum is 1024 encoded bytes.
Do not persist the password or saved hashing state. Changing password encoding
or KDF semantics requires a new documented version/profile.

`npm run benchmark:argon2` was run on macOS/arm64, Node 26.7.0 at
2026-12-22T17:40:26.965Z. One sequential synthetic-input run per profile,
without warmup: 64 MiB **352 ms**, 128 MiB **648 ms**, 256 MiB **1223 ms**.
These are local wall-clock observations, not browser/mobile performance,
percentiles, memory measurements or a basis for a production default.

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

Phase 2 vendors and executes 36 selected FIPS203/FIPS204 ACVP cases against
the pinned dependency/adapter, including pure/prehash and
deterministic/randomized signing and valid/invalid verification samples.
Four NIST AES-256-GCM KATs, seven published SHA-384 HKDF cases, RFC 9106
Argon2id, RFC 5869 SHA-256 reference and RFC 6234 SHA-2 values are also tested.
Exact sources, hashes, IDs, license notices and coverage boundaries are in
[fixture provenance](../tests/vectors/README.md). Tests run offline on Node.
Remaining gates include full relevant suites/errata review, independent
implementation interoperability and production-browser validation.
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

The owner approved standardized HashML-DSA-65 with SHA-512 for large files under
a separate suite/context. The current bounded-message implementation supports
the standard interface but not streaming large files. Signing a hand-rolled file
hash with pure ML-DSA is not the same thing and is not an implicit fallback.

## Review and limitations

Experimental format/provider/output decisions are approved; production audit,
protocol review and measured browser defaults are not. No independent review of PQVault has occurred.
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
