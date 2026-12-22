# PQVault

Your files. Your keys. Your privacy.

Open-source, browser-based post-quantum cryptographic security platform.
**Phase 1 architecture preview only. Cryptographic operations are not implemented.**
Do not use this scaffold to protect files or keys.

## Architecture review

- [Master specification](docs/SPEC.md) — original requirements, preserved verbatim.
- [Architecture and approval decisions](docs/ARCHITECTURE.md).
- [Architecture diagram](docs/ARCHITECTURE-DIAGRAM.md).
- [Threat model](docs/THREAT-MODEL.md).
- [Cryptographic dependency evaluation and official vector sources](docs/CRYPTOGRAPHY.md).
- [Experimental file and signature formats](docs/FILE-FORMAT.md).
- [Key management and experimental key format](docs/KEY-MANAGEMENT.md).

No cryptographic provider is approved. The audited, maintained WASM requirement
remains an unresolved gate; available JS/WASM candidates must not be described
as audited production dependencies. File protocols are unreviewed drafts.
Phase 2 requires architecture approval.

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
master specification. The smoke test checks the preview disclosure; it does not
test cryptography, browser privacy, network isolation, accessibility, SEO or
production security headers.

Installation was verified using the environment's configured package registry.
Direct public npm access had transport/version-resolution errors; a clean
public-registry reproduction is still required before release. Registry URLs
are omitted from the lockfile while integrity hashes are retained. The project
does not commit registry credentials or depend on an internal registry URL.

## Status and license

No GitHub repository was created, no code was pushed, and nothing was deployed
in Phase 1. Six-language UI, workers, crypto, offline distribution, CI and
security headers remain future work. There has been no independent audit or
FIPS 140-3 validation, and this is not production-ready.

Copyright 2026 Sergio Meloni. Licensed under [Apache-2.0](LICENSE).
