# Vendored @onixus/apex-tokens 0.1.0

Copied from `onixus/unified-platform` `design-system/` at commit
`4c9b7d155d417d1245c5fcca651dbcd89d732ace` (recorded in `UPSTREAM`).
The package is not published: `publishConfig` points at GitHub Packages and
unified-platform#117 still lists publication as open, so a registry install
would make `npm ci` depend on a token this repository does not have.

Do not edit generated files (`tokens.css`, `tailwind-v3.cjs`, `tailwind-v4.css`,
`apex_tokens.rs`). Refresh the whole directory from that path, then:

```
cd web-next/vendor/apex-tokens
node --test tests/*.test.mjs
```

Font files must match the SHA-256 hashes in `fonts/provenance.json`.
Licenses: `LICENSE` (package, MIT) and `fonts/*-OFL.txt` (SIL OFL 1.1).
