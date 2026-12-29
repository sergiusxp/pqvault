# PQVault

Your files. Your keys. Your privacy.

Open-source, browser-based post-quantum cryptographic security platform.
**Experimental browser application. Not production-ready or independently audited.**
Do not use this project to protect real files or keys.

## Architecture review

- [Master specification](docs/SPEC.md) — original requirements, preserved verbatim.
- [Architecture and approval decisions](docs/ARCHITECTURE.md).
- [Architecture diagram](docs/ARCHITECTURE-DIAGRAM.md).
- [Threat model](docs/THREAT-MODEL.md).
- [Cryptographic dependency evaluation and official vector sources](docs/CRYPTOGRAPHY.md).
- [Experimental file and signature formats](docs/FILE-FORMAT.md).
- [Key management and experimental key format](docs/KEY-MANAGEMENT.md).
- [Security hardening, browser checks and operator templates](docs/HARDENING.md).

The owner approved an experimental Noble JavaScript provider for Phase 2,
behind a replaceable adapter. This is not a production approval: the audited,
maintained WASM requirement remains an unresolved production gate. File protocols
are experimentally implemented drafts, not reviewed or stable protocols.

`src/crypto` contains isolated ML-KEM-768/ML-DSA-65 and bounded HashML-DSA-65
operations, raw-public/seed key primitives, Web Crypto AES-256-GCM and
HKDF-SHA-384, Argon2id and incremental SHA-256/384/512. Phase 3 adds experimental
encrypted/signed containers, transactional output interfaces and dedicated
workers. Phase 4 adds protected seed key containers; Phase 5 adds verification
reports; Phases 6-7 provide the six-language responsive UI and bounded worker
broker; Phase 8 adds localized static educational pages. Phase 9 adds strict
header templates, browser/privacy checks, bounded parser cases, an SBOM and
local reproducibility checks.
Phase 10 adds public-registry CI, verified offline/deployment packaging,
aaPanel operator instructions and tag-only build provenance.
In particular, bounded-message HashML
support is **not** large-file signature support. See
[implementation limits and dependency evidence](docs/CRYPTOGRAPHY.md).

## Local development

Use Node **24.24.0** and npm **11.21.3**, as pinned in the manifest and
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
npm run test:browser
npm run test:repro
```

`npm run format` formats source and docs but deliberately excludes the verbatim
master specification. Tests include 36 pinned NIST ACVP samples, four NIST
AES-GCM cases, seven published SHA-384 HKDF cases, RFC reference values and
engine lifecycle/validation cases. See [fixture provenance](tests/vectors/README.md).
Phase 3 adds deterministic container fixtures, reference framing checks and
malformed-input, output-boundary and worker-lifecycle tests.
The separate Playwright suite uses production assets on local HTTPS with the
strict response policy. Install its browsers explicitly as described in
[hardening](docs/HARDENING.md). Node/browser tests do not establish an audit,
certification, real mobile compatibility or deployed edge security.

`npm run vectors:vendor` explicitly regenerates public fixtures and requires
Python 3 for the NIST response ZIP. It is not part of normal tests or builds.
`npm run benchmark:argon2` measures the three bounded profiles with synthetic
inputs. No production password-KDF default has been chosen.

Clean Ubuntu CI verifies every exact pin against public npm and installs using
that registry with lifecycle scripts disabled. The initial local registry
transport/version-resolution failures did not reproduce there. Registry URLs
are omitted from the lockfile while integrity hashes are retained. The project
does not commit registry credentials or depend on an internal registry URL.

## Status and license

Public experimental source: https://github.com/sergiusxp/pqvault .
Version **0.1.0-alpha** is experimental, not production approval.
Nothing has been deployed. The approved hosting is
the owner's Nginx/Caddy static origin behind a hardened Cloudflare proxy;
[origin/edge requirements](docs/ARCHITECTURE.md#hosting-and-security-header-architecture)
are documented, not applied to a live server. The transactional disk-save adapter
and live origin/edge header validation remain future work.
The UI safely refuses outputs above 64 MiB total. The owner approved
indexable pages while retaining experimental warnings and truthful draft
attribution. [aaPanel/operator deployment](docs/DEPLOYMENT.md) is manual;
[offline bundle instructions](docs/OFFLINE.md) describe the local static server.
CI checks lint, types, unit tests, all three browser engines, dependency advisories,
SBOM generation and local reproducibility. Release artifacts must come from a
passing public-registry CI build.
There has been no independent audit or FIPS 140-3 validation.

Copyright 2026 Sergio Meloni. Licensed under [Apache-2.0](LICENSE).
