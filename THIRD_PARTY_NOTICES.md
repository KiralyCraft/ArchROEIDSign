# Third-Party Notices

## hofill/rocei_cli

- Source: https://github.com/hofill/rocei_cli
- Included as Git submodule: `third_party/rocei_cli`
- Used component: `third_party/rocei_cli/rocei_pkcs11`
- Pinned tag: `v1.0.1`
- Pinned commit: `7a7f1c8b378d926b4992097f76cfaf760e61d5fb`

The PKCS#11 module talks directly to the Romanian CEI card over PC/SC and exposes the CEI signing key/certificate through PKCS#11. The upstream repository describes the implementation as clean-room and notes that Linux support was not verified against real hardware by the upstream author at the time of `v1.0.1`.

The upstream repository did not include a top-level license file at the pinned revision. Keep this component isolated under `third_party/` so it can be audited, replaced, or removed independently.

## PDF.js

- Source: https://mozilla.github.io/pdf.js/
- Vendored files: `web_assets/pdf.min.js`, `web_assets/pdf.worker.min.js`
- Version: 3.11.174
- License: Apache License 2.0

PDF.js is used by the local browser UI to render PDFs and choose the visible signature banner placement without relying on a public CDN at runtime.
