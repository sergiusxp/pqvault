# PQVault

Your files. Your keys. Your privacy.

Open-source, browser-based post-quantum cryptographic security platform.
**Experimental local application. Not production-ready or independently audited.**
Do not use this project to protect real files or keys.

## Architecture review

- [Master specification](docs/SPEC.md) — original requirements, preserved verbatim.
- [Architecture and approval decisions](docs/ARCHITECTURE.md).
- [Architecture diagram](docs/ARCHITECTURE-DIAGRAM.md).
- [Threat model](docs/THREAT-MODEL.md).
- [Cryptographic dependency evaluation and official vector sources](docs/CRYPTOGRAPHY.md).
- [Experimental file and signature formats](docs/FILE-FORMAT.md).
- [Key management and experimental key format](docs/KEY-MANAGEMENT.md).

The owner approved an experimental Noble JavaScript provider for Phase 2,
behind a replaceable adapter. This is not a production approval: the audited,
maintained WASM requirement remains an unresolved release gate. File protocols
are experimentally implemented drafts, not reviewed or stable protocols.

`src/crypto` contains isolated ML-KEM-768/ML-DSA-65 and bounded HashML-DSA-65
operations, raw-public/seed key primitives, Web Crypto AES-256-GCM and
HKDF-SHA-384, Argon2id and incremental SHA-256/384/512. Phase 3 adds experimental
encrypted/signed containers, transactional output interfaces and dedicated
workers. Phase 4 adds protected seed key containers; Phase 5 adds verification
reports; Phase 6 provides the English responsive UI and bounded worker broker.
In particular, bounded-message HashML
support is **not** large-file signature support. See
[implementation limits and dependency evidence](docs/CRYPTOGRAPHY.md).

## Local development

Use Node **26.7.0** and npm **11.19.0**, as pinned in the manifest and
`.node-version`. All direct dependencies are exact-pinned; commit the lockfile
with dependency changes. No runtime third-party services are required.

```sh
npm ci --ignore-scripts
npm run dev
```

The dev server binds to loopback. `npm run preview` serves `npm run build`
output for local inspection, not a production-hardened deployment.

```sh
npm run lint
npm run typecheck
npm test
npm run build
npm run format:check
npm audit
```

`npm run format` formats source and docs but deliberately excludes the verbatim
master specification. Tests include 36 pinned NIST ACVP samples, four NIST
AES-GCM cases, seven published SHA-384 HKDF cases, RFC reference values and
engine lifecycle/validation cases. See [fixture provenance](tests/vectors/README.md).
Phase 3 adds deterministic container fixtures, reference framing checks and
malformed-input, output-boundary and worker-lifecycle tests.
These Node tests do not establish browser compatibility, privacy, accessibility,
production headers, an audit or certification.

`npm run vectors:vendor` explicitly regenerates public fixtures and requires
Python 3 for the NIST response ZIP. It is not part of normal tests or builds.
`npm run benchmark:argon2` measures the three bounded profiles with synthetic
inputs. No production password-KDF default has been chosen.

Installation was verified using the environment's configured package registry.
Direct public npm access had transport/version-resolution errors; a clean
public-registry reproduction is still required before release. Registry URLs
are omitted from the lockfile while integrity hashes are retained. The project
does not commit registry credentials or depend on an internal registry URL.

## Status and license

No code has been pushed and nothing has been deployed. The approved hosting is
the owner's Nginx/Caddy static origin behind a hardened Cloudflare proxy;
[origin/edge requirements](docs/ARCHITECTURE.md#hosting-and-security-header-architecture)
are documented, not applied to a live server. Six-language UI, the download/save
disk-save adapter, packaged offline distribution, CI and deployed security headers remain future work.
There has been no independent audit or FIPS 140-3 validation.

Copyright 2026 Sergio Meloni. Licensed under [Apache-2.0](LICENSE).
