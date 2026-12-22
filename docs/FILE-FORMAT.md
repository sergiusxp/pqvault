# PQVault draft file and signature formats

Status: **experimental v1 engine implemented; not a reviewed or stable protocol**.
Updated: 2026-12-22. Local deterministic fixtures and functional reference checks
exist; no independent protocol review or external implementation interoperability
has been established. Do not use this format to protect real data.

The purpose is to make review questions explicit before a stable release. The
proposed streaming layer follows the published STREAM construction rather than
independently concatenating AES-GCM encryptions. This PQVault framing, KEM/KDF
composition, metadata layout and limit profile are **not themselves covered by
the STREAM paper or an upstream audit**. The owner approved experimental
implementation and fixtures; specialist review is still required before stable
use. If a reviewed existing file protocol can satisfy the
requirements, prefer adopting it over maintaining a new protocol.

## Conventions and rejection rules

All integers are unsigned big-endian. `u8/u16/u32/u64` name exact widths.
Lengths are byte lengths, excluding their own width unless stated otherwise.
Use BigInt/checked arithmetic for u64 values; convert to JS Number only after
checking the application cap. Reject overflow, out-of-bounds offset sums,
truncation, unknown flags/versions/suites, inconsistent lengths, invalid UTF-8,
extra fields, extra records and trailing bytes. UTF-8 validation applies only to
text fields; original file content is arbitrary binary. No compression, executable
content interpretation, unbounded TLVs, JSON merging, MIME-based dispatch, or
extension trust.

Implemented experimental caps, not measured browser capabilities:

| Item                     | Proposed limit                                                |
| ------------------------ | ------------------------------------------------------------- |
| Entire clear header      | 65,536 bytes including magic/length fields                    |
| Plaintext file           | 1 GiB (1,073,741,824 bytes) per independent operation key     |
| Content record plaintext | Exactly 1 MiB except final record                             |
| Metadata plaintext       | At most 266 bytes in this draft                               |
| Filename                 | 0 to 255 UTF-8 bytes; optional, encrypted                     |
| Content record count     | 1 to 1024, including one empty final record for an empty file |
| In-flight crypto         | One record at a time; bounded input/output buffers            |
| In-memory download       | 64 MiB total output including framing overhead                |

These are not measured browser capabilities or a claim that the suite can
encrypt arbitrary amounts under one key. Larger limits/rekeying need separate
review and a versioned profile.

## Encrypted `.pqvault` envelope, proposed v1

Header fields appear in exactly this order:

| Field                 | Encoding / required meaning                                                             |
| --------------------- | --------------------------------------------------------------------------------------- |
| Magic                 | 8 bytes, ASCII `PQVAULT` followed by `00`                                               |
| Version               | u16, `1`                                                                                |
| Header length         | u32, length of the entire header including this field                                   |
| Mode                  | u8, `1` = ML-KEM public-key, `2` = password                                             |
| Suite                 | u16, `1` = ML-KEM-768/HKDF-SHA-384/AES-256-GCM; `2` = Argon2id/HKDF-SHA-384/AES-256-GCM |
| Flags                 | u8, `0`; all other values rejected                                                      |
| HKDF salt             | 32 random bytes, fresh per operation                                                    |
| STREAM nonce prefix   | 7 random bytes, fresh per operation                                                     |
| Chunk plaintext size  | u32, exactly 1,048,576 in this profile                                                  |
| KDF ID                | u8, `0` in KEM mode; `1` in password mode                                               |
| KDF parameter length  | u16, `0` in KEM mode; `30` in password mode                                             |
| KDF parameters        | Absent for KEM; password block described below                                          |
| KEM ciphertext length | u16, `1088` in KEM mode; `0` in password mode                                           |
| KEM ciphertext        | Exactly indicated length; final FIPS 203 ML-KEM-768 encoding                            |

Mode and suite must match; never infer or try another algorithm on failure.
Header length must equal the bytes actually parsed, not merely be under the cap.
Original name, MIME type and timestamps are not in the clear header. The
container still reveals mode, public parameters, ciphertext length and framing.

The password parameter block is exactly:
Argon2 version u8 (`0x13`), memory KiB u32, passes u32, lanes u32,
salt-length u8 (`16`), and 16 random salt bytes. Output length is fixed to 32
bytes by the suite, not attacker-selectable. Only approved parameter tuples are
accepted. The experimental allowlist is v19, p1, t3, 64/128/256 MiB;
encryption requires an explicit profile and import never silently downgrades.
No production default has been chosen. See [KDF policy](CRYPTOGRAPHY.md).

### Key derivation and domains

The KEM mode's input keying material is a fresh encapsulation's 32-byte shared
secret. The password mode's input keying material is the Argon2id output, never
the password itself. Compute `headerDigest` with SHA-384 over **the exact stored
header bytes**, not reconstructed fields. Proposed stream key derivation uses
HKDF-SHA-384 with the header's 32-byte salt and a 32-byte output:
`info = UTF8("PQVault/file/v1/stream") || headerDigest`.
This is a fixed ASCII domain followed by a fixed-length digest, not a
locale-dependent string or ambiguous variable-length field concatenation.

Authenticate the header as associated data in every record as specified below.
Parsing an untrusted header does not authenticate it. Do not expose metadata
until its AEAD verification succeeds, and do not claim file authentication until
the whole stream and EOF are verified.

Key protection uses a different magic and KDF domain, never this stream key.
Signing uses independent ML-DSA keys and context. No key, nonce or shared secret
is reused across independent encryption operations. Retrying encryption means
starting a new operation with new randomness; no stream resume or append.

### Published STREAM profile candidate

Use the STREAM-BE32 layout described by the
[RustCrypto aead 0.5.2 STREAM documentation](https://docs.rs/aead/0.5.2/aead/stream/index.html)
and the referenced
[Online Authenticated-Encryption paper](https://eprint.iacr.org/2015/189).
This is a construction reference, not a dependency decision or permission to
hand-implement a primitive.

For AES-GCM, the 12-byte nonce is the 7-byte per-operation prefix, then the
4-byte big-endian record index, then a 1-byte last-record flag (`0` or `1`).
Index starts at zero and increases exactly once per encrypted record, including
the metadata record. Never wrap or reuse an index. The final flag is part of
the nonce, not an unauthenticated parsing hint. Application record limits are
far below the counter width.

Each on-disk record contains, in order:

| Field              | Encoding                                   |
| ------------------ | ------------------------------------------ |
| Index              | u32, exact next expected index             |
| Type               | u8: `1` metadata or `2` content            |
| Last flag          | u8: exactly `0` or `1`                     |
| Ciphertext length  | u32, ciphertext including 16-byte GCM tag  |
| Ciphertext and tag | Exact declared number of bytes; tag at end |

The record associated data is exactly:
`UTF8("PQVault/file/v1/record") || headerDigest || recordPrefix`,
where `recordPrefix` is the exact 10 bytes from Index through Ciphertext length.
Thus index, type, terminal status, length and all security-critical header fields
are authenticated. Never normalize/re-encode the header or record prefix before
verification. Never use independent random per-record nonces or accept a
caller-supplied sequence as the expected sequence.

### Encrypted metadata and terminal semantics

Record zero is mandatory metadata, type `1`, last flag `0`. Its plaintext is
flags u8 (`0`), file size u64, filename byte length u16, then filename bytes.
No other properties are present. File size must obey the cap before deriving
record counts; filename is optional strict UTF-8. Download names are separately
sanitized. Do not render HTML/SVG or trust filesystem paths inside names.

The remaining records are type `2`, beginning at index `1`. For nonempty input,
there are exactly `ceil(fileSize / chunkSize)` content records; all nonfinal
records are exactly chunkSize plaintext bytes and the final record has the
remaining 1..chunkSize bytes. Exact multiples use a full final record, not an
extra empty record. For an empty file, there is exactly one content record with
zero plaintext and a 16-byte tag. Only the final content record has last flag
`1`. Metadata and content lengths must agree exactly with authenticated file size.

The reader tracks its own next index, type and expected length. A successful
last-record tag is necessary but not sufficient: verify declared size, counts,
record ordering, terminal status and exact EOF. Reject a missing final record,
records after the final record, duplicated metadata, gaps, reordering,
duplication and truncation. No chunk is a completed file by itself.

### Plaintext release and errors

AEAD failures never produce a completed plaintext output or "verification
successful" result. Return a localized generic authentication failure for
incorrect credentials or modified authenticating bytes; a structurally invalid
container and unsupported version may have distinct pre-authentication errors.
Do not leak raw key/provider internals in error messages.

For small outputs, keep operation-local plaintext until whole-file verification.
For large files, the proposed authenticate-first/two-pass transactional save
policy and browser constraints are in [architecture](ARCHITECTURE.md).
The UI must not expose partial plaintext as a completed download, including on
cancel, late EOF errors, failed writes or a final tag failure.

## Signed file `.pqvsig`, proposed v1

This is a separate **unencrypted attached-content** format, not a `.pqvault`
encryption mode. Signing does not hide content or metadata.

| Header field, in order | Encoding / meaning                                                          |
| ---------------------- | --------------------------------------------------------------------------- |
| Magic                  | 8 bytes, ASCII `PQVSIGN` followed by `00`                                   |
| Version                | u16, `1`                                                                    |
| Signature suite        | u16: `1` pure ML-DSA-65; `2` HashML-DSA-65 with SHA-512                     |
| Flags                  | u8, `0` (attached content only)                                             |
| Header length          | u32, entire signed header; at most 1024 bytes                               |
| Signer fingerprint     | 48 bytes, recomputed from trusted public key using key format rules         |
| Content length         | u64, subject to the 64 MiB total signed-container cap below                 |
| Metadata length        | u16                                                                         |
| Metadata               | filename length u16 and 0..255 strict UTF-8 filename bytes, no other fields |

After the header come exactly Content length content bytes and one 3309-byte
ML-DSA-65 signature, then EOF. Header length and Metadata length must match the
exact fixed layout and encoded filename size. No arbitrary JSON or external
content URL. A future detached form needs separately specified framing and must
not be guessed from missing content.

The signed message is exactly `headerBytes || contentBytes`, including magic,
version, suite, flags, lengths, fingerprint and public metadata. The FIPS 204
context is the ASCII bytes `PQVault/signed-file/v1`.
Suite `2` uses **the standardized HashML-DSA external interface with SHA-512**,
including its required prehash encoding; hashing independently and passing the
digest to pure ML-DSA is not equivalent. The provider must implement and pass
vectors for the exact external/context/prehash combination.

The owner accepted the current 64 MiB sign/verify bound on 2026-12-22.
Phase 3 conservatively applies **64 MiB to the entire signed container**, including
header and 3309-byte signature; the content limit is correspondingly lower.
The signed transcript is therefore also below the provider's 64 MiB message cap.
The exact output boundary and one-byte-over rejection are tested.

Prefer suite `2` for streaming large files only if an approved provider supports
the exact standardized interface incrementally. Pure ML-DSA suite `1` remains
bounded by the provider's memory behavior; do not silently load a large file or
substitute suite `2`. Both approved draft suites remain explicit, with no fallback.
Current sign/verify deliberately assemble a bounded transcript; they are not
large-file streaming signatures. Raising the cap requires a reviewed provider
interface preserving standardized HashML semantics, not custom digest-then-sign.

Users import a trusted public key independently. Recompute its fingerprint;
never select a trust anchor solely from the embedded fingerprint or a claimed
name. Check the exact content bytes, signature and context, with signature
success displayed only after completion. A match proves correspondence to the
supplied key/content, not the signer's human identity. File modification time
is not a trusted signing timestamp and is deliberately omitted.

## Phase 3 implementation and output contract

`src/crypto/formats` implements this framing through library/Web Crypto
primitives. AES uses the STREAM nonce/index/last mapping above, not the separate
Phase 2 random-nonce convenience API. One context permits metadata plus at most
1024 content records (1025 distinct nonces); it closes permanently on failure or
the last record. Header and record bytes are authenticated without re-encoding.

Inputs are immutable Blob snapshots, read in bounded slices. Encryption and
decryption hold one record at a time; signed transcripts are the explicit
64 MiB exception. Decryption authenticates and discards the **entire** first pass,
including metadata, final tag, counts and EOF, before exposing metadata or
plaintext. A second authenticated pass writes to a caller-supplied transactional
sink. Any pre-commit failure/cancellation aborts staged output. No sink write
occurs for corrupted/wrong-credential input in the first pass.

`TransactionalSink.write` borrows bytes until its promise settles; consumers
must copy or finish consuming them before resolving. `commit` must atomically
publish staged output and must not report failure after publishing. Cancellation
is checked immediately before commit; once atomic commit begins, cancellation
cannot promise rollback. Worker cancellation is explicitly rejected during that
phase. Abort failure is surfaced, not silently reported as a successful cleanup.

The supplied memory sink caps **total output** at 64 MiB and makes its Blob
accessible only after commit. Larger encryption/decryption needs a compliant
external transactional consumer; no filesystem/UI adapter exists yet. The future
user-selected disk sink must disclose plaintext staging. No OPFS, persistence,
service worker, upload or hidden disk staging is introduced.

Names are preserved strict UTF-8 data (including BOM), not trusted paths or HTML.
The future download UI must independently sanitize them. Protocol progress
contains only phase/counts; metadata is published only after full decryption or
signature authentication. See the [worker contract](ARCHITECTURE.md#implemented-worker-protocol-v1).

## Fixtures and remaining review checklist

After approval, freeze a specification revision and publish deterministic
nonsecret fixtures with full hex bytes, explicit test entropy, expected parsed
fields, expected authentication/signature result and generator version. Cover
empty, one byte, boundary-minus-one, exact chunk, boundary-plus-one, binary and
Unicode-name cases in both encryption modes, as well as key import/export.
Test the signed transcript byte-for-byte, including metadata changes.

Negative cases must include all framing/length/version/suite errors, malicious
KDF settings, wrong credentials, modified header/tag/metadata/content, missing,
duplicate, reordered and appended records, missing terminal flags, exact EOF
violations and late cancellation. Fixture corruption tests are functional
correctness checks, not new cryptanalytic research.

Phase 3 adds 14 deterministic format vectors: six encrypted sizes per mode
(0, 1, 17, 1 MiB-1, 1 MiB, 1 MiB+1), plus each signature suite. Small vectors
include full hex; large boundary vectors include exact SHA-256 outputs and a
fully specified byte/entropy generator rather than committing megabytes of hex.
This packaging distinction is explicit in the fixture, not a claim of full
external vector coverage. Independent test code maps selected fixture bytes
directly to Web Crypto HKDF/AES-GCM and upstream signature interfaces.
See [fixture provenance and reproduction](../tests/vectors/README.md).

Independent review must approve the existing-construction mapping, AAD
encoding, KDF domains, AES-GCM usage limits, metadata handling, output commit
semantics, password profiles, signature variants and interoperable key encoding.
Until then this remains a proposal and must not be marketed as production-ready.
