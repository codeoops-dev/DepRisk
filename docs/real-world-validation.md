# Real-World Validation Guide

DepRisk makes zero network calls during analysis. To evaluate DepRisk on a real .NET (NuGet) or Node.js (npm) repository and record reproducible evidence of its behavior, follow this four-step protocol.

## 1. Download offline feeds (on a connected machine)

| Feed | URL |
|---|---|
| OSV NuGet advisories | `https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip` |
| OSV npm advisories | `https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip` |
| CISA KEV catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| FIRST EPSS scores | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` |

Optional: bundle and sign all downloaded feeds once with `deprisk bundle create` so the exact same feed snapshot can be verified (`deprisk bundle verify`) and replayed in CI or air-gapped environments.

## 2. Starter real-world symbol maps

`data/symbols/` ships starter curated symbol maps for well-known real NuGet and npm advisories:

- `data/symbols/nuget-starter.json` (`Newtonsoft.Json`, `System.Text.Json`, `System.Formats.Asn1`, `System.IdentityModel.Tokens.Jwt`)
- `data/symbols/npm-starter.json` (`lodash`, `minimist`, `semver`, `axios`)

Every starter entry intentionally sets `"complete": false` so DepRisk can prove **`reachable`** on real call paths without ever claiming an unverified `unreachable`. To expand coverage for advisories affecting your own project, run:

```bash
deprisk symbols template path/to/project --advisories NuGet-all.zip --symbols data/symbols/ --out draft-symbols.json
```

## 3. Run the reproducible validation harness

On Windows (PowerShell):

```powershell
.\scripts\validate-real-project.ps1 `
  -ProjectPath "C:\path\to\your-project" `
  -Advisories "C:\feeds\NuGet-all.zip" `
  -Epss "C:\feeds\epss_scores-current.csv.gz" `
  -Kev "C:\feeds\known_exploited_vulnerabilities.json" `
  -Symbols ".\data\symbols\nuget-starter.json" `
  -Kernel ".\kernel\spark\bin\deprisk-kernel.exe" `
  -Budget "6h" `
  -OutDir ".\validation-out"
```

On Linux / macOS:

```bash
./scripts/validate-real-project.sh /path/to/your-project /feeds/NuGet-all.zip ./validation-out ./kernel/spark/bin/deprisk-kernel
```

## 4. Inspecting the evidence

The harness writes a complete, audit-logged evidence folder:

- `validation-report.md`: step-by-step exit codes and wall-clock durations.
- `scan.json` & `graph.dot`: resolved dependency graph and Graphviz DOT hypergraph (`dot -Tsvg graph.dot -o graph.svg`).
- `match.json` & `rank.json`: matched advisories ranked by KEV → EPSS → CVSS (and reachability verdicts where symbols exist).
- `catalog.json` & `plan.json`: offline candidate versions from the local NuGet cache and the MILP+CVaR remediation plan within `--budget`.
- `verdict.json`: independent verification verdict (`spark-kernel` P1–P6 when `--kernel` is passed, or `csharp-reference` P1–P5).
- `.deprisk/audit.log`: hash-chained, ECDSA-signed audit trail verified by `deprisk audit verify`.

## Honesty rules for published validation reports

- Never edit `validation-report.md`, `rank.json`, `plan.json`, or `verdict.json` by hand.
- Always record the exact feed SHA-256 digests (`advisoriesDigest`, `catalogDigest`, `planDigest`) and DepRisk version (`deprisk --version`).
- Report negative results (missing symbols, false positives, unfixable transitive pins) alongside positive results.

## 5. Published validation reports

Reproducible dogfooding and distribution verification reports are recorded in [docs/validation-results/README.md](validation-results/README.md).
