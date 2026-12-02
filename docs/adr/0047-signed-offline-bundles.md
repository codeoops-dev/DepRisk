# ADR 0047: Signed offline data bundles (`deprisk bundle create|verify|import`)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

DepRisk runs completely offline during analysis (`scan`, `match`, `rank`, `reach`, `plan`, `verify`, `ci`). In air-gapped or restricted-network environments, teams collect advisory feeds (OSV, EPSS, KEV), symbol maps, candidate catalogs, and calibrated risk parameters on a connected staging host and transfer them into the isolated environment. Without cryptographic integrity over the whole transfer archive, an attacker or corrupted transfer could silently drop advisories or tamper with feeds.

## Decision

### 1. Bundle archive format (`bundle.v1`)

A DepRisk offline bundle is a deterministic ZIP archive containing:
- `manifest.dsse.json`: a **DSSE v1 envelope** (`DepRisk.Audit.Dsse`, ECDSA P-256 SHA-256 DER, ADR 0021) with `payloadType = "application/vnd.deprisk.bundle-manifest+json"` signing a canonical JSON manifest matching `schemas/bundle-manifest.v1.schema.json`:
  - `schemaVersion = 1`
  - `tool` (`name`, `version`)
  - `createdAt` (explicit `--timestamp` RFC 3339 or UTC now)
  - `files[]`: sorted list of `{ role, path, sha256, bytes }`, where `role ∈ { advisories, epss, kev, symbols, catalog, risk-params }` and `path` is a safe relative forward-slash path under `files/<role>/...`.
- The payload files stored at the exact `path` entries declared in the signed manifest.

### 2. Strict verification before extraction (`OfflineBundle`)

Both `deprisk bundle verify` and `deprisk bundle import` enforce:
1. Bounded archive size and entry count (`MaxFiles = 4096`, `MaxTotalUncompressedBytes = 1 GiB`).
2. DSSE signature verification with the caller-supplied `--pubkey <pem>` (rejects wrong key, wrong `payloadType`, or malformed envelope with `AuditException` -> exit code `3`).
3. Path safety: rejects absolute paths, `..` traversal, backslashes, duplicate entries, or paths outside `files/`.
4. Exact set equality: every file listed in the signed manifest must exist in the ZIP with matching byte length and SHA-256, and **no extra unlisted files** are allowed in the ZIP (any mismatch throws `AuditException` -> exit code `3`).
5. `import` verifies the **entire** archive in memory/stream **before** writing a single file to `--dest <dir>`, and refuses to overwrite an existing non-empty destination unless `--force` is passed.

### 3. CLI commands (`deprisk bundle`)

- `deprisk bundle create --key <pem> --out <bundle.zip> [--advisories <file|dir>] [--epss <file>] [--kev <file>] [--symbols <file|dir>] [--catalog <file>] [--risk-params <file>] [--timestamp <rfc3339>]`
- `deprisk bundle verify <bundle.zip> --pubkey <pem> [--format table|json]`
- `deprisk bundle import <bundle.zip> --pubkey <pem> --dest <dir> [--force] [--format table|json]`

Every subcommand records an entry in the signed audit log when `.deprisk/` is initialized.

## Consequences

- Teams can package, sign, transfer, verify, and unpack all DepRisk offline inputs in one tamper-evident archive using the same ECDSA P-256 + DSSE standard already used for OpenVEX.
- Zero external NuGet dependencies (`System.IO.Compression.ZipArchive` + `DepRisk.Audit.Dsse`).
