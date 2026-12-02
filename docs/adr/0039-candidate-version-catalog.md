# ADR 0039: Offline candidate version catalog (`catalog.v1`) and deterministic pruning

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

v0.3 introduces remediation planning (`deprisk plan`, `docs/method.md` sections 5–7): choosing a new version `v ∈ V_p` for each package `p` that minimizes expected risk plus CVaR under an effort budget while keeping every dependency hyperedge consistent. A lockfile or `project.assets.json` records only the *installed* version `v0`, not the candidate versions `V_p` or their declared dependency constraints. Because DepRisk analysis commands are strictly offline (D8, D35), candidate version metadata must enter as a validated local file.

## Decision

### 1. Catalog file format (`schemas/catalog.v1.schema.json`)

```json
{
  "schemaVersion": 1,
  "ecosystem": "nuget",
  "source": "local-nuget-cache",
  "packages": [
    {
      "id": "Newtonsoft.Json",
      "versions": [
        {
          "version": "13.0.1",
          "license": "MIT",
          "dependencies": {
            "Microsoft.CSharp": "[4.3.0, )"
          }
        }
      ]
    }
  ]
}
```

- **Strict and bounded:** `schemaVersion` must be `1` (unknown major versions exit 4); `ecosystem` is `"nuget"` or `"npm"`; every `version` must parse under that ecosystem's version rules; `additionalProperties: false`; max 64 MiB, max depth 16, max 50,000 packages, no symlinks; URL credentials in dependency ranges are masked via `UrlCredentials.Mask`.
- **Deterministic serialization:** packages sorted case-insensitively by id, versions sorted ascending by version order, dependencies sorted ordinally by id, LF line endings.

### 2. Offline local-cache producer (`deprisk catalog build` & `deprisk catalog check`)

- `deprisk catalog build [path] --cache <nuget-global-packages-dir> [--all] [--out <file>]` reads `.nuspec` files from a local NuGet package cache (with XML DTD processing prohibited, no symlinks, zero network), filtered to the packages of the scanned project by default (or `--all`), and writes a deterministic `catalog.v1` JSON file. Audited as `catalog-build`.
- `deprisk catalog check <catalog.json>` validates any `catalog.v1` file offline and reports ecosystem, package/version counts, and SHA-256 (exit 4 on any error).
- Other producers (such as a separate connected script querying NuGet v3 or the npm registry) can produce the same `catalog.v1` schema for air-gapped transfer.

### 3. Deterministic candidate pruning (`DepRisk.Core.Planning.CandidatePruner`)

Per `docs/method.md` section 6, before optimization each package's candidate set `V_p` is deterministically pruned to keep MILP size small while preserving optimal fixes:

1. Always keep the current version `v0` (even if absent from the catalog, so keeping the current version is always feasible).
2. Exclude non-current candidates forbidden by policy (`noMajor`: higher major version than `v0`; `allowedLicenses`: missing or disallowed SPDX license).
3. From the remaining candidates, keep:
   - the lowest non-prerelease version that fixes each advisory affecting `p`;
   - the lowest non-prerelease version that fixes *all* advisories affecting `p`;
   - the latest non-prerelease version in the same major line as `v0`;
   - the latest overall non-prerelease version (when allowed by policy).

## Consequences

- `deprisk plan` (upcoming in v0.3) stays 100% offline and deterministic, with a single SHA-256 digest over the candidate catalog recorded in plans and audit entries.
- Developers can generate a real `catalog.v1` locally from their NuGet cache without network access.

## Known limits

- `catalog build` currently reads a local NuGet package cache (`.nuspec` XML); npm registry / NuGet v3 feed producers are separate steps outside the offline analysis core.
- Multi-target `.nuspec` `<group targetFramework="...">` dependency groups are merged conservatively across target frameworks when a single target is not specified.
