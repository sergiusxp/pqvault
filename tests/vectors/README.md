# Functional correctness fixtures

These are public synthetic test keys/messages, never user secrets. They test
functional correctness and interoperability with published outputs, not the
hardness of any cryptographic problem or the security of an implementation.
Passing a sample does not provide ACVP certification, FIPS validation, an audit,
exhaustive coverage or independent end-to-end file interoperability.

## Reproduction and provenance

Run `npm run vectors:vendor` with Node 26.7.0 and Python 3 available. This
explicit maintenance command downloads public source data; tests use only
vendored local fixtures and never fetch anything. The application does not
import the script or fixtures.

`provenance.json` records exact source URLs, immutable Git revisions where
available, and SHA-256 digests of the complete downloaded sources. Review any
diff after regeneration. The NIST GCM download is an unversioned official ZIP;
its recorded digest identifies the selected snapshot, not an immutable URL.
Python's standard ZIP reader reads only the named response file into memory;
no archive member is extracted to disk.

The generator preserves source test/group IDs and joins ACVP prompt/expected
results by `tgId` and `tcId`. It selects the first three cases in each relevant
ML-KEM-768/ML-DSA-65 keygen/encapsulation/decapsulation/pure-signing group, external
SHA2-512 prehash signing cases, and all external pure/SHA2-512 verification
cases for ML-DSA-65. Internal interfaces, other parameter sets and key-check
groups are not included. Selection currently produces **36 ACVP cases**.

Deterministic keygen, encapsulation entropy and deterministic/randomized signing
entropy are passed to upstream APIs **only in conformance tests**. The production
provider has no entropy override. Keygen public outputs and signature verification
also exercise the adapter; expanded-private conformance, deterministic
encapsulation and exact signature generation exercise the pinned dependency
directly. Seed-only adapter operations have separate round-trip/lifecycle tests.

## Sources and notices

| Fixture             | Source and scope                                                                                                                                                                                                                                                                                                      |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nist-acvp.json`    | [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files), pinned FIPS203/FIPS204 revision groups. Retained notice: `NIST-NOTICE.txt`.                                                                                                            |
| `nist-aes-gcm.json` | [NIST CAVP GCM response archive](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip), `gcmEncryptExtIV256.rsp`: Count 0 for each combination of 0/128-bit plaintext and AAD, 96-bit IV, 256-bit key, 128-bit tag. Four encryption/decryption KATs. |
| `hkdf-sha384.json`  | [C2SP/Wycheproof SHA-384 HKDF](https://github.com/C2SP/wycheproof/blob/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1/hkdf_sha384_test.json), seven valid published expected-output cases only, including empty/nonempty salt/info and output lengths 20/42/64. Apache-2.0 notice: `WYCHEPROOF-LICENSE.txt`. |
| Inline RFC 5869     | [Appendix A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1), SHA-256 Web Crypto reference. RFC 5869 does **not** contain SHA-384 vectors; this is not labelled a test of the SHA-384 adapter.                                                                                                                 |
| Inline RFC 9106     | [Section 5.3](https://www.rfc-editor.org/rfc/rfc9106#section-5.3), Argon2id v19, 32 KiB, t3, p4, including secret and associated data. Runs upstream; these small-memory parameters are not accepted application profiles.                                                                                            |
| Inline SHA-2 `abc`  | [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234), standard SHA-256/384/512 expected digests split over incremental adapter updates.                                                                                                                                                                                 |

RFC numeric test values are transcribed, not their reference implementations.
AES-GCM vectors come from NIST, not a purported RFC AES-GCM vector or GCM-SIV.
The original NIST acknowledgement and complete ACVP license notice are retained;
derived selection/repackaging is identified as a modification in that notice.

## PQVault experimental format vectors

`pqvault-v1.json` is **PQVault-generated**, not NIST material or independent
protocol approval. It contains public test seeds/password, explicit captured
entropy buffers and input generation rules. Never use these values to protect
data. Production APIs have no deterministic-entropy override; the generator mocks
the browser RNG only inside its test context.

Regenerate with:

```sh
PQVAULT_UPDATE_FIXTURES=1 npm test -- src/crypto/formats.test.ts
```

Fourteen cases cover both encryption modes at 0/1/17/1MiB-1/1MiB/1MiB+1 bytes,
Unicode names and both attached signature suites. Small cases retain full
container hex. Large cases retain exact-output SHA-256 plus reproducible
plaintext/entropy rules to avoid megabytes of committed hex. The generator test
also executes the corresponding round trips; separate code checks selected
stored bytes against the specified Web Crypto STREAM mapping and standard
signature transcript without using the container implementation.

Normal tests compare exact bytes/digests to this committed snapshot and exercise
malformed framing, arbitrary byte corpora, structured header mutations, ordering,
duplication, truncation, credentials, output failures, both-pass cancellation,
strict names, actual memory/output thresholds and worker lifecycle controls.
