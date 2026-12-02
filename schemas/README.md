# Schemas (public contracts)

Every file DepRisk writes for other tools or for later runs is described here with a JSON Schema (draft 2020-12), carries a `schemaVersion` field, and is validated by `check-jsonschema` in CI (**21/21 schemas covered**).

| Schema | Used by | Status |
|---|---|---|
| [`audit-entry.v1.schema.json`](audit-entry.v1.schema.json) | audit log (`.deprisk/audit.log`, one JSON object per line; [`docs/audit-log.md`](../docs/audit-log.md)) | stable (v1.0) |
| [`bench-manifest.v1.schema.json`](bench-manifest.v1.schema.json) | `deprisk bench --cases` (input; [`docs/benchmarks.md`](../docs/benchmarks.md)) | stable (v1.0) |
| [`bench-result.v1.schema.json`](bench-result.v1.schema.json) | `deprisk bench --format json` | stable (v1.0) |
| [`bundle-manifest.v1.schema.json`](bundle-manifest.v1.schema.json) | DSSE-signed offline bundle manifest (`deprisk bundle create\|verify\|import`, ADR 0047) | stable (v1.0) |
| [`catalog.v1.schema.json`](catalog.v1.schema.json) | offline candidate version catalog (`deprisk catalog build\|check`, ADR 0039) | stable (v1.0) |
| [`doctor.v1.schema.json`](doctor.v1.schema.json) | `deprisk doctor --format json` (machine-specific) | stable (v1.0) |
| [`explain.v1.schema.json`](explain.v1.schema.json) | `deprisk explain --format json` | stable (v1.0) |
| [`findings.v1.schema.json`](findings.v1.schema.json) | `deprisk match --format json` | stable (v1.0) |
| [`graph.v1.schema.json`](graph.v1.schema.json) | `deprisk graph --format json` | stable (v1.0) |
| [`kernel-verdict.v1.schema.json`](kernel-verdict.v1.schema.json) | `deprisk verify --format json` (ADR 0044, ADR 0046) | stable (v1.0) |
| [`optimize-request.v1.schema.json`](optimize-request.v1.schema.json) | untrusted optimizer process request (ADR 0041, ADR 0043) | stable (v1.0) |
| [`optimize-result.v1.schema.json`](optimize-result.v1.schema.json) | untrusted optimizer process result (ADR 0041) | stable (v1.0) |
| [`plan.v1.schema.json`](plan.v1.schema.json) | remediation plan output (`deprisk plan --format json`, ADR 0040, ADR 0042) | stable (v1.0) |
| [`ranking.v1.schema.json`](ranking.v1.schema.json) | `deprisk rank --format json` and `deprisk ci --format json` | stable (v1.0) |
| [`reach-request.v1.schema.json`](reach-request.v1.schema.json) | reachability analyzer stdin protocol (ADR 0012, ADR 0019) | stable (v1.0) |
| [`reach-result.v1.schema.json`](reach-result.v1.schema.json) | reachability analyzer stdout protocol (ADR 0012, ADR 0019) | stable (v1.0) |
| [`reachability.v1.schema.json`](reachability.v1.schema.json) | `deprisk reach --format json` | stable (v1.0) |
| [`risk-params.v1.schema.json`](risk-params.v1.schema.json) | `--risk-params <file>` and `deprisk bench calibrate` output (ADR 0015, ADR 0018) | stable (v1.0) |
| [`scan-result.v1.schema.json`](scan-result.v1.schema.json) | `deprisk scan --format json` | stable (v1.0) |
| [`store-baseline.v1.schema.json`](store-baseline.v1.schema.json) | local store baseline snapshot (`.deprisk/store/baseline.json`, ADR 0036) | stable (v1.0) |
| [`symbol-map.v1.schema.json`](symbol-map.v1.schema.json) | curated vulnerable symbol maps (`--symbols`, [`docs/symbol-maps.md`](../docs/symbol-maps.md)) | stable (v1.0) |

## Rules (frozen in v1.0 — see [`docs/stability.md`](../docs/stability.md))

1. **Additive changes** (new optional fields) keep the same `schemaVersion`.
2. **Breaking changes** (removed or renamed fields, changed meaning or type) require a new `schemaVersion`, a new schema file (`...v2...`), and an ADR.
3. Readers reject unknown **major** schema versions with a clear error (exit code 4).
4. Contract tests validate real outputs against all 21 schemas in CI.
5. The Ada/SPARK verification kernel does **not** read JSON; its integer-only interchange format (`kernel-input.v1`) is specified in ADR 0044.
