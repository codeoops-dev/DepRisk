# DepRisk

Reachability-aware, uncertainty-driven dependency vulnerability triage and verified remediation planning, from your terminal.

> **Status: stable (`1.5.0`).** This release ships across three zero-telemetry channels (NuGet global tool, standalone self-contained Linux/macOS/Windows archives on GitHub Releases, and official non-root Docker image `ghcr.io/codeoops-dev/deprisk`), reads NuGet (`project.assets.json`, `packages.lock.json`), npm/pnpm/Yarn (`package-lock.json` v1–v3, `pnpm-lock.yaml` v6/v9, `yarn.lock` v1/Berry), Python/PyPI (`uv.lock`, `poetry.lock`, pinned `requirements.txt`), Rust/Cargo (`Cargo.lock`), Go (`go.mod`), Java/Maven (`pom.xml`, `gradle.lockfile`), PHP/Composer (`composer.lock`), and CycloneDX/SPDX SBOMs, matches against local OSV advisories, ranks findings (KEV, EPSS, CVSS v3.x and v4.0, or seeded Monte Carlo uncertainty), checks reachability (C#, JS/TS, Python, and Java via the bundled analyzer with run-time SHA-256 verification), drafts/checks/mines symbol maps (`symbols template|check|mine`), explains rankings, exports signed OpenVEX (DSSE/in-toto), offline HTML & GitHub PR Markdown reports (`--format html|md`), enforces offline SPDX license policies (`deprisk license` + `ci --fail-on license-denied,license-unknown`), reads `deprisk.toml`, gates CI (`--fail-on`, calibrated risk quantiles, `--only-new`, `--max-data-age`) with a local store under `.deprisk/store/`, builds/validates offline candidate version catalogs (`catalog build|check`), computes and independently verifies remediation plans under an effort budget (`plan --solver greedy|milp|external`, `verify [--kernel <spark-bin>]`, `apply --dry-run|--write`), ships the GNATprove-verified Ada/SPARK kernel (`kernel/spark/`, P1–P6), packages/verifies/imports DSSE-signed offline data bundles (`bundle create|verify|import`), exposes a read-only offline MCP stdio server for AI agents (`deprisk mcp` + `skills/deprisk/SKILL.md`), includes an official GitHub Action on Marketplace (`action.yml` with `step-summary: true`), and keeps a signed, optionally passphrase-encrypted audit log. All 21 `v1` JSON schemas and exit codes `0..5` are frozen under `docs/stability.md`. Everything works offline.
>
> **Note on reachability & risk defaults:** `data/symbols/` ships conservative starter symbol maps (`complete: false`), and the built-in Monte Carlo risk priors remain uncalibrated defaults until calibrated on labeled cases with `deprisk bench calibrate`.

```bash
dotnet tool install -g DepRisk.Cli

dotnet restore                                # NuGet; for npm, a package-lock.json is enough
deprisk scan .                                # resolved dependency graph (--ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer)
deprisk match --advisories NuGet.zip          # known vulnerabilities in those versions (npm: npm.zip)
deprisk rank --advisories NuGet.zip --kev known_exploited_vulnerabilities.json --epss epss_scores-current.csv.gz
deprisk symbols template --advisories NuGet.zip --out draft.json   # which advisory/package pairs still need a symbol map entry
deprisk symbols check --advisories NuGet.zip --symbols symbols/   # do the maps still fit this project?
deprisk symbols mine --repo ../lib-clone --commit abc1234 --advisory GHSA-xxxx-xxxx-xxxx --package Example.Lib --out draft.json   # draft candidate symbols from a fix commit (offline)
deprisk reach --advisories NuGet.zip --symbols symbols/   # can the vulnerable code be reached? (see docs/symbol-maps.md)
deprisk ci --advisories NuGet.zip --fail-on "kev&fixable,cvss>=9" --format sarif --out deprisk.sarif
deprisk vex --product pkg:nuget/App@1.0.0 --author "Example Corp" --advisories NuGet.zip --symbols symbols/ --sign --key vex.key --subject-file App.nupkg --out vex.intoto.json
deprisk vex verify vex.intoto.json --pubkey vex.pub
deprisk catalog build . --out catalog.json                            # build offline candidate catalog from local NuGet cache
deprisk plan . --advisories NuGet.zip --catalog catalog.json --budget 6h --solver milp --format json --out plan.json
deprisk verify plan.json . --advisories NuGet.zip --catalog catalog.json   # pass --kernel <deprisk-kernel> for SPARK P1–P6 proof
deprisk apply plan.json --dry-run                                     # preview manifest edits without touching files
deprisk bundle create --key bundle.key --out offline.zip --advisories NuGet.zip   # DSSE-signed offline bundle
deprisk bundle verify offline.zip --pubkey bundle.pub                 # verify signature & SHA-256s (exit 3 on tamper)
deprisk mcp                                                           # offline, read-only MCP stdio server for AI agents
deprisk doctor
```

The reachability analyzer is bundled with this package for linux-x64, linux-musl-x64 (Alpine), linux-arm64, osx-x64, osx-arm64, win-x64, and win-arm64; its SHA-256 is embedded in `deprisk.dll` at pack time and verified before every run (exit code 3 on mismatch). On another platform build it from source (`cargo build --release --locked` in `analyzers/reach`) and pass `--analyzer <path>`. `deprisk doctor` shows which one is used.

Nothing is downloaded by the tool. Get the data on a connected machine and pass the files in (or set their paths and policy defaults in `deprisk.toml`; `--config <file>` / `--no-config`):
OSV dumps (`https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip` or `.../npm/all.zip`), the EPSS scores CSV, and the CISA KEV JSON.

Exit codes: 0 success, 1 policy gate failed, 2 plan verification failed (P1–P5), 3 integrity failure (audit log, a signed VEX document that does not verify, or a bundled analyzer checksum mismatch), 4 input or configuration error, 5 internal error.

- Source, documentation, standalone binaries (no .NET required), official Docker image (`ghcr.io/codeoops-dev/deprisk`), and roadmap: https://github.com/codeoops-dev/DepRisk
- License: Apache-2.0
