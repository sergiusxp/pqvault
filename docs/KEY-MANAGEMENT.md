# PQVault key management and draft key container

Status: experimental protected seed container implemented in Phase 4;
not independently reviewed. Expanded-private encoding remains unsupported.
Updated: 2026-12-22.

## Key types, ownership and recovery

Keep ML-KEM-768 and ML-DSA-65 pairs separate at every layer. Generation may
request both pairs but produces separate containers and worker handles.
ML-KEM is not a signing algorithm and ML-DSA is not an encapsulation algorithm.
The sender needs only a recipient public key.

The worker owns private bytes; React holds opaque handles and public display
information. No key bytes, passwords or files in localStorage, IndexedDB, Cache
API, service-worker caches, URLs, telemetry or logs. Best-effort clearing does
not guarantee erasure from JS strings, engine copies, browser/OS swap or dumps.

Public export is an explicit user download. Private export defaults to
password-protected output. Unencrypted export requires an explicit warning and
confirmation for each export and uses a visibly distinct protection mode. No
automatic recovery/escrow exists. Losing the private key or its export password
can permanently prevent recovery; losing a signing key prevents future signing,
not verification with an existing public key.

## Encoding and interoperability boundary

Propose `.pqvkey` for the binary container. This is a PQVault-specific envelope,
**not** an established PEM/DER/JWK interoperability format. Future standardized
SPKI/PKCS#8 adapters must specify exact algorithm identifiers and test against
independent implementations before claiming interoperability.

Initial encoding ID `1` means final-standard raw public or expanded private
bytes, never a library-specific seed. FIPS 203 ML-KEM-768 uses 1184-byte public,
2400-byte expanded private and 1088-byte encapsulation bytes. FIPS 204
ML-DSA-65 uses 1952-byte public, 4032-byte expanded private and 3309-byte
signatures. Seed and expanded-key encodings must never be accepted
interchangeably merely because a provider accepts both.

### Phase 2 seed-only primitives

The experimental adapter imports/exports private material explicitly as
`encoding: "seed"`: 64 bytes for ML-KEM-768 (`d || z`), 32 bytes for ML-DSA-65.
Upstream key generation expands the seed and produces a matching public key.
It imports/exports public bytes as `encoding: "raw-public"`, with exact standard
lengths and upstream canonical ML-KEM public-key checks.

Expanded-private import is deliberately unavailable: the selected provider's
public-key extraction alone is not full expanded-private validation. Do not
silently accept or re-label seeds as draft container encoding `1`. A future
seed container needs its own explicit reviewed encoding identifier/version and
interoperability fixtures, or a provider with adequate expanded-key validation.
No `.pqvkey` parsing, serialization, protected export or UI confirmation exists
in Phase 2. Raw seed export is an explicit low-level operation, not a production
user-facing unencrypted download.

Keys are owned by provider WeakMaps. Phase 3 hosts the provider in a dedicated
worker with a bounded opaque-ID registry; direct engine calls still own their
own provider. Public/private frozen handles are separate and provider-bound.
Destroying a private handle best-effort wipes owned seed/expanded/public copies
and invalidates it without invalidating the separate public handle. Explicit
exports return caller-owned copies; callers must clear them. Handles do not
isolate a compromised script, force GC or revoke browser-native CryptoKeys.

## Fingerprints

Proposed public fingerprint:
SHA-384 over `UTF8("PQVault/public-key/v1") || algorithmU16 || encodingU16 ||
publicKeyBytes`, where integers are big-endian and the algorithm fixes the
exact public byte length. Algorithm `1` is ML-KEM-768; `2` is ML-DSA-65.
Never hash private key bytes to make a fingerprint.

Display algorithm, encoding, full hexadecimal fingerprint, optional generation
date provenance, and explicit export status. Group hex for readability without
changing the underlying 48 bytes; compare full fingerprints. Algorithm and
encoding prefixes prevent ambiguous cross-type display but do not establish
real-world ownership. Compare through an independently authenticated channel.
Generation date is informational, not a trusted timestamp.

## Proposed `.pqvkey` v1 framing

All fields are unsigned big-endian; exact length matching and bounds checks
apply before allocation. Maximum total container size: 64 KiB.

| Header field, in order      | Encoding / constraint                                                         |
| --------------------------- | ----------------------------------------------------------------------------- |
| Magic                       | 8 bytes, ASCII `PQVKEYS` followed by `00`                                     |
| Version                     | u16, `1`                                                                      |
| Header length               | u32, exact total header bytes                                                 |
| Algorithm                   | u16, `1` ML-KEM-768 or `2` ML-DSA-65                                          |
| Usage                       | u8, `1` encapsulation or `2` signing; must match algorithm                    |
| Key kind                    | u8, `1` public or `2` private                                                 |
| Encoding                    | u16, `1` final-standard raw/expanded                                          |
| Protection                  | u8, `0` unprotected or `1` Argon2id/HKDF-SHA-384/AES-256-GCM                  |
| Flags                       | u8, `0`                                                                       |
| Generation time             | u64, UTC epoch milliseconds or `0` unknown; not identity evidence             |
| Public byte length          | u16, exact algorithm-specific length                                          |
| Public bytes                | Exact final-standard raw public bytes                                         |
| Fingerprint                 | 48 bytes, recomputed; a redundant integrity/display check, not a trust anchor |
| Protection parameter length | u16, `0` unprotected or `74` protected                                        |
| Protection parameters       | Protected block described below; absent otherwise                             |
| Payload length              | u32, exact remaining bytes up to EOF                                          |

Public-only containers must have protection `0`, payload length `0`.
Unprotected private containers have expanded-private bytes as payload.
Protected private containers have expanded-private ciphertext plus the 16-byte
tag as payload. Private lengths come from algorithm, never a free encoding size.
No labels, paths, arbitrary object properties, compression or hidden extensions.

The 74-byte protected block is Argon2 version u8 (`0x13`), memory KiB u32,
passes u32, lanes u32, salt-length u8 (`16`), 16 random salt bytes,
32 random HKDF salt bytes, and 12 random AES-GCM nonce bytes.
Argon2id produces 32 bytes. Parameters must match an approved profile before
allocation, with limits described in [cryptography](CRYPTOGRAPHY.md).

Compute SHA-384 of exact header bytes (including Payload length). Derive a
32-byte wrapping key using HKDF-SHA-384 with the separate 32-byte HKDF salt and
`info = UTF8("PQVault/private-key/v1/wrap") || headerDigest`.
Use AES-256-GCM with the stored 12-byte nonce, 128-bit tag and **the exact header
bytes as AAD**. Each export uses fresh Argon2 salt, HKDF salt and nonce. Never
reuse file-encryption domains/keys for key wrapping.

This design intentionally leaves public key, algorithm and generation time
visible in a private-key export. It protects the private bytes, not recipient
anonymity. A future confidential-key-metadata format would need its own version.
Header fields are untrusted before successful authentication; unprotected and
public-only headers have no authenticity protection at all.

## Import and export validation

Reject wrong magic, unsupported versions, unknown properties/flags, algorithm-
usage mismatch, invalid protection combinations, incorrect public/private
lengths, out-of-policy costs, inconsistent fingerprints and trailing bytes.
Use approved provider key-validation routines and public/private pair consistency
checks; exact length alone is insufficient. Verify protected-key authentication
before interpreting private material or creating a usable key handle.

If a chosen provider cannot validate the expanded encoding or establish pair
consistency, the adapter is not approved; do not invent a weaker check. Wrong
password or modified protected content produces a generic authentication error,
not private bytes or a successful imported state.

Test generation -> protected export -> worker clear -> import -> operation
using official primitive vectors and independent encoding interoperability
where claimed. Include incorrect passwords, tampered fields, malformed UTF-8
where relevant, mismatched key types, limits and cancelled exports. Phase 4
implements the seed-container subset below. Engine seed/public import/export,
ownership, destruction, usage separation and operations are tested separately;
independent encoding interoperability remains future work.

## Phase 4 implementation decision

The approved draft reserved encoding `1` for raw public / expanded private.
The experimental implementation adds **encoding `2` for private seeds** rather
than mislabelling seeds or weakening expanded-private validation. Public-only
containers use kind `1`, encoding `1`, protection `0`, no payload. Private
containers use kind `2`, encoding `2`, protection `1`, with 64-byte ML-KEM seeds
or 32-byte ML-DSA seeds plus a 16-byte authentication tag. Expanded-private and
unprotected-private containers are rejected. Optional unencrypted private export
is deliberately unavailable, including in the worker API. Generation time is
`0` (unknown); no historical date is invented during export.

All other header, wrapping-domain and protected-parameter fields above apply.
Imports authenticate before expanding seeds, derive the public key anew and
compare it with the stored public key; fingerprints are recomputed. Passwords
require an explicit bounded profile on export. Workers expose `import-container`
and `export-container`; private bytes never return to React. Recovery tests
destroy original handles, reimport protected containers and perform the relevant
KEM/signature operation, with wrong-password, corruption, framing and cancellation
checks. These proprietary seed containers do not claim SPKI/PKCS#8 interoperability.
