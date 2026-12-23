# PQVault 0.1.0-alpha — experimental offline bundle

**Unaudited. Do not use this prerelease to protect real files or keys.**
The JavaScript post-quantum provider and PQVault formats are experimental.
Source: https://github.com/sergiusxp/pqvault . Apache-2.0; see LICENSE.

Verify the archive against the release's SHA256SUMS before extracting. For
publisher/build provenance also use `gh attestation verify ARCHIVE --repo
sergiusxp/pqvault` when the release supplies a GitHub attestation. Checksums alone
do not establish publisher identity if both files were replaced.

Install Node 24.24.0 and OpenSSL on the offline device beforehand. No npm install,
account, internet connection or third-party assets are needed to run this bundle.
From the extracted directory:

```sh
node scripts/serve-built.ts
```

Open https://127.0.0.1:4175/en/ in a browser. The static server binds only to
loopback and prints a fresh test-certificate fingerprint. Accept a certificate
exception **only for this loopback address**, after comparing that fingerprint.
Do not install this disposable certificate as a system-wide authority. Never
ignore certificate errors on the public production site. Stop with Ctrl+C.
Double-clicking HTML (`file://`) is unsupported.

This helper only serves bundled public assets, rejects uploads and does not
perform cryptography or store user data. Files, passwords and private keys stay
in the browser. Downloads are saved only when requested. The 64 MiB total-output
and signing limits remain; no transactional disk-save adapter is included.
Clearing is best effort, not guaranteed erasure. An untrusted device, extension,
browser or modified bundle can expose secrets. A locally generated TLS
certificate does not authenticate the publisher; verify the downloaded archive
first. Keep public fingerprints on an independently trusted channel.
