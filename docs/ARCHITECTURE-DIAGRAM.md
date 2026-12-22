# PQVault proposed architecture

Phase 1 design, not implemented features. Solid lines show runtime ownership and
data flow; the build pipeline handles public content only. No user-data backend.

```mermaid
flowchart TD
  Build["Pinned static build"] --> Host["HTTPS static host"]
  Build --> Pages["Localized public HTML"]
  Pages --> Host
  Host --> App["React application"]
  App --> Routes["Locale route manifest"]
  App --> UI["Accessible operation UI"]
  Input["Local files and keys"] --> UI
  UI --> Broker["Bounded worker broker"]
  Broker --> Worker["Dedicated operation worker"]
  Worker --> Parser["Strict format parser"]
  Worker --> Crypto["Reviewed crypto adapters"]
  Crypto --> WebCrypto["Web Crypto"]
  Crypto --> WASM["Bundled WASM gate"]
  Worker --> Output["Authenticated save gate"]
```

Files, passwords and keys never flow back to the host. The output gate permits
completed downloads only after authentication; large transactional saves and the
WASM provider still need approval. Workers do not defeat same-origin compromise.
