# ADR 0064: Offline SPDX License Policy Gate

- **Status:** Accepted (S68, `v1.5.0`)
- **Context:** Organizations running DepRisk in CI and air-gapped environments need deterministic SPDX license compliance checks (e.g., permitting `MIT`/`Apache-2.0`/`BSD-3-Clause` and blocking copyleft licenses such as `GPL-3.0-only`/`AGPL-3.0-only`) without calling external package registries.

## Decision

1. **Offline License Evaluator (`DepRisk.Core.Policy.LicensePolicyEvaluator`):**
   - Evaluates each resolved package's SPDX expression (supporting single IDs and compound `OR` / `AND` expressions) against `--allow` and `--deny` lists (case-insensitive).
   - Missing, `NONE`, `NOASSERTION`, `UNKNOWN`, or `UNLICENSED` metadata is classified as `unknown` — never silently treated as allowed when `--fail-on-unknown` (or `license-unknown` in `ci`) is active.
2. **Offline Metadata Extractor (`DepRisk.Data.LicenseService`):**
   - Extracts SPDX license metadata strictly offline from CycloneDX/SPDX SBOMs, `catalog.v1`, `composer.lock`, `package-lock.json`, `pnpm-lock.yaml`, and XXE-hardened `pom.xml`.
3. **CLI Command, CI Terms, Config, and MCP:**
   - Add `deprisk license [path]` (`--ecosystem`, `--allow`, `--deny`, `--fail-on-unknown`, `--catalog`, `--format table|json|md|html`, `--out`, exit `1` on violation).
   - Add `license-denied` and `license-unknown` policy terms to `deprisk ci --fail-on`, `--license-allow`/`--license-deny` flags on `ci`, and `license_deny` under `[policy]` in `deprisk.toml`.
   - Expose read-only `deprisk_license` in `deprisk mcp` and document it in `skills/deprisk/SKILL.md` and `docs/ai-agents.md`.

## Consequences

- Teams can enforce vulnerability and SPDX license gates in a single offline `deprisk ci` pipeline or dedicated `deprisk license` step with HTML, Markdown, JSON, and table outputs.
- Zero network calls and zero new NuGet dependencies; verified inside the Linux `unshare -n` `offline-proof` CI job.
