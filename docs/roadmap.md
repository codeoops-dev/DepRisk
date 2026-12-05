# Roadmap: what is done and what remains

This page is the working list behind the short [Roadmap](../README.md#roadmap) in the README. It says what each phase still needs, in the order it is done, and which items wait on data from the maintainer. Release versions follow the phases: pre-release `-alpha.N` until a phase is complete, and no new release is cut until the work below it is done.

## How the phases are kept compatible

Later versions extend; they do not change what earlier ones accept or produce.

- A new option, field, subcommand or output is **added**. An input that was accepted keeps its meaning; an output field keeps its name, type and meaning.
- When two commands disagree, the more accepting rule becomes the shared one (as with whole-number options), so no command line that worked stops working.
- A breaking change to a file format needs a new `schemaVersion` and a note in the ADR; until then a format only grows.
- Code that must serve both old and new callers keeps the old entry point and adds an overload or an optional parameter.
- Documentation moves with the code: every change sweeps the README (status marks, present-tense sentences, Usage table, `--help`), and tests fail when the command list, the status legend, links or ADR references drift.

## v0.2: two milestones

1. **v0.2 code-complete** (this page, below): everything in the tables that needs no real data. The next release (`0.2.0-alpha.2`) is cut only after this.
2. **v0.2 research-complete**: real symbol maps, a first labeled dataset, a first benchmark result, calibrated parameters. This depends on the maintainer's data and is published with v0.4 ("first published benchmark results" in the README roadmap); it does not block v0.3.

Done: C# and JS/TS reachability, the uncertainty model, `explain`, signed OpenVEX, the benchmark harness, the bundled analyzer, `symbols template` (ADR 0024), `symbols check` (ADR 0025), the checks that stop an incomplete list or a contradictory answer from becoming `unreachable` (ADR 0023, ADR 0026), one way to read option values and whole numbers in every command, one set of risk-model options for `rank`, `ci`, `explain`, `vex` and `bench`, NuGet `packages.lock.json` and npm lockfileVersion 1 ingest (ADR 0027), CVSS v4.0 base scoring (ADR 0028), CycloneDX and SPDX SBOM ingest (ADR 0029), the audit key passphrase and key location, `doctor --format json`, streaming `audit verify` (ADR 0030), a pinned Rust toolchain for every workflow (ADR 0031), a build cache for CI that a release never uses (ADR 0032), analyzers for linux-musl-x64 and win-arm64 (ADR 0033), run-time SHA-256 verification of the bundled analyzer (ADR 0034), `deprisk.toml` configuration in a strict TOML subset (ADR 0035), local store under `.deprisk/store/`, gate on new findings only (`--save-baseline`, `--only-new`), and data freshness policy (`--max-data-age`, ADR 0036), path and symbol consistency checks on analyzer answers (ADR 0037), offline fix-commit symbol mining via `deprisk symbols mine` (ADR 0038). **v0.2 is now code-complete.** A periodic chore stays: bump the pin in `analyzers/reach/rust-toolchain.toml` on purpose when the compiler has a security fix or a lint worth having.

### Order of the remaining v0.2 work

Each line is one slice; the order follows the dependencies (docs first, then inputs, then distribution, then the pieces v0.3 leans on).

| Slice | Work | Needs |
|---|---|---|
| S22 | Documentation sweep: the README status legend with the experimental mark, labels on design-only sections, the stale sentences, the `ci --help` text, the contributor checklist, and the documentation consistency tests | Code (small) and docs |
| S23 | NuGet `packages.lock.json` and npm `package-lock.json` lockfileVersion 1 ingest | Code |
| S24 | CVSS v4.0 scoring | Code |
| S25 | CycloneDX and SPDX SBOM ingest (components with a package URL for NuGet and npm) | Code |
| S26 | Small v0.1 items: `doctor --format json`, a key location for `init`, streaming `audit verify`; passphrase-protected audit key | Code |
| S27 | Pinned Rust toolchain (`rust-toolchain.toml`, used by every workflow) | Code and CI |
| S28 | Analyzers for `linux-musl-x64` and `win-arm64` (build matrix, runtime identifier mapping, packaging) | Code and CI runners; verified only by CI |
| S29 | Run-time checksum of the bundled analyzer | Code |
| S30 | `deprisk.toml` configuration (strict TOML subset) | Code |
| S31 | Local store under `.deprisk/`, gate on new findings only, data freshness policy | Code |
| S32 | Analyzer answers: path consistency (ADR 0026 limit) | Code, careful |
| S33 | `deprisk symbols mine` from a local clone (the last v0.2 slice) | Code and a trust boundary decision for running `git` |

Items that wait for real data and are not scheduled until it exists: the micro-averaged metrics view and the provenance check in the leakage guard (bench polish), the hierarchical Reach fit, correlated sampling, risk quantiles as gate terms (only with calibrated parameters), and per-asset impact (after S30).

### Needs the maintainer's data

| Item | Notes |
|---|---|
| Real symbol maps for real npm and NuGet advisories | Start from `deprisk symbols template`, keep them honest with `deprisk symbols check`. This is the bottleneck of the research claim |
| First real labeled benchmark dataset, then calibration and fitting of Exploit and Impact | Goes under `benchmarks/datasets/` with the first dataset |

## Decisions taken (2026-11-23)

| Subject | Decision | Why and conditions |
|---|---|---|
| Status marks in the README | Four marks: ✅ built and documented, 🧪 built but not validated on real data, 🚧 unfinished code, 🗺️ planned | Honest about both progress and evidence; no accuracy figure appears until a real benchmark has produced one |
| Design-only README sections | Kept and labeled *(planned)*; commands and files that do not exist are not shown as if they did | The vision stays visible without overstating what is built |
| Documentation drift | A sweep in every slice (CONTRIBUTING checklist) and consistency tests in the normal test run | A forgotten README becomes a failing build |
| Configuration | `deprisk.toml`, a strict TOML subset read by DepRisk itself: no dependency, anything outside the subset is an error | The product projects have no package dependencies today, which is part of the trust story |
| Local store | Plain files under `.deprisk/` first behind the storage interface; SQLite and PostgreSQL later as further implementations of it | Enough for "seen before" and freshness; adds no dependency |
| Symbol mining | `deprisk symbols mine` from a clone the user provides, offline; its drafts stay `complete: null` and need a person to decide | Same rule as `symbols template`: a machine never declares a list complete. Running `git` against a clone needs its own explicit trust-boundary note first |
| Risk quantiles in the gate | Only with a calibrated parameters file; otherwise an input error | A build must never fail on a placeholder number |
| Run-time checksum of the analyzer | The SHA-256 of each bundled analyzer is embedded in the CLI assembly at pack time and checked before every run; a mismatch refuses to run (exit code 3). A binary chosen with `--analyzer` is the user's own choice and is not checked | The hashes travel inside the signed NuGet package, so replacing only the binary is detected. Code signing of the binaries is a separate decision about certificates and money, needed before a release candidate |
| Audit key | Optional passphrase through encrypted PKCS#8 (built into .NET), read from an environment variable or a file, never from the command line; a key without a passphrase keeps working | Additive and non-interactive, so it works in CI |
| VEX signing | The key-based DSSE signing stays; no keyless signing (it needs the network); offline verification of Sigstore bundles may be added later | Keeps the offline guarantee |
| Candidate versions for plans (v0.3) | A catalog file of package versions and their requirements, produced by a separate step that may use the network and read offline by analysis. A local package cache may be one producer of the catalog, not the source | Plans must stay provably consistent with the dependency constraints; data DepRisk already has is not enough |
| Optimizer (v0.3) | A separate process with a JSON protocol, like the reachability analyzer; a solver-free baseline (greedy within the budget) comes first | The untrusted-optimizer boundary stays explicit and the solver stays swappable. The concrete solver is chosen by building and benchmarking, not assumed |
| `plan.v1`, policy file, effort model (v0.3) | As in `docs/method.md` sections 5 to 7: integer costs, only changed packages as `from -> to`, claimed fixed advisories, digests of inputs, seed and solver identity, `schemaVersion`; the policy file uses the configuration format; effort parameters declared uncalibrated | One ADR each, written before the code |

## v0.3: optimizer, plan format, `plan` and `apply --dry-run`

**Code-complete** (ADR 0039–0043). The design is in [`docs/method.md`](method.md), sections 5 to 7:

1. **S34 (DONE, ADR 0039): the catalog of candidate versions** (`catalog.v1`, `deprisk catalog build|check`, deterministic candidate pruning).
2. **S35 (DONE, ADR 0040): the effort model** (`base(change class)` table and `use` default, integer scaled costs, uncalibrated) + **`plan.v1` and the `[plan]` policy config**.
3. **S36 (DONE, ADR 0041): the optimizer process and its JSON protocol**, plus the solver-free greedy baseline and independent P1–P5 plan verifier.
4. **S37 (DONE, ADR 0042): `deprisk plan` and `deprisk apply --dry-run`** with P1–P5 verification (exit 2 on failure) and audit entries.
5. **S38 (DONE, ADR 0043): the MILP and CVaR objective** (`CvarObjective`, `MilpCvarLpWriter`, `MilpCvarOptimizer`, and untrusted `ExternalOptimizer` behind `optimize-request.v1` / `optimize-result.v1`).

## v0.4: formally verified Ada/SPARK kernel and `deprisk verify`

**Code-complete** (ADR 0044–0046):

1. **S39 (DONE, ADR 0044): minimal integer-only kernel interchange format** (`kernel-input.v1`, `schemas/kernel-verdict.v1.schema.json`, `KernelInputEncoder`, `KernelOutputParser`).
2. **S40 (DONE, ADR 0045): the Ada/SPARK verification kernel** (`kernel/spark/`, P1–P6 formal contracts, GNATprove CI proof gate).
3. **S41 (DONE, ADR 0046): `deprisk verify <plan>`** (`KernelProcess` runner, `--kernel <exe>`, `VerifyPlanService`, `KernelVerdictJson`, audit log integration).

## v0.5: signed offline bundles and GitHub Action

**Code-complete** (ADR 0047–0048):

1. **S42 (DONE, ADR 0047): signed offline data bundles** (`bundle.v1`, `schemas/bundle-manifest.v1.schema.json`, `OfflineBundle`, `deprisk bundle create|verify|import`).
2. **S43 (DONE, ADR 0048): official GitHub Action wrapper** (`action.yml` + `github-action` CI self-test).

## v1.0: stabilization, real-world validation, and contract freeze

**Released in `1.0.0`** ([docs/stability.md](stability.md)):

1. **S44 (DONE, ADR 0049):** calibrated risk-quantile policy gate terms (`risk-mean>=`, `risk-p95>=`, `risk-cvar95>=`) and verified `deprisk apply --write` with atomic rollback.
2. **S45 (DONE):** lock all 21 JSON schema contracts in CI (`check-jsonschema`) + real E2E `deprisk plan` -> Ada/SPARK `deprisk-kernel` verify & `apply --write` CI gate.
3. **S46 (DONE):** hardening & stress test suite (MILP+CVaR brute-force oracle across 25 random instances, P0–P5 encoder/verifier parity, bundle zip-slip/DSSE replay/tamper matrix).
4. **S47 (DONE):** real-world validation kit (`data/symbols/nuget-starter.json`, `data/symbols/npm-starter.json`, `docs/real-world-validation.md`, `scripts/validate-real-project.ps1` and `.sh`).
5. **S48 (DONE):** v1.0 stability contract (`docs/stability.md`, `schemas/README.md`) and stable `1.0.0` release.

## v1.1: universal distribution, automated releases, and real-world validation

**Released in `1.1.0`:**

1. **S49 (DONE, ADR 0050):** automated GitHub Releases on `v*` tags (`release.yml` `github-release` job with `SHA256SUMS` and `--generate-notes`), live Shields.io version/download/CI badges in `README.md`, and zero-telemetry weekly public metrics snapshot workflow (`metrics-snapshot.yml`).
2. **S50 (DONE, ADR 0051):** standalone self-contained native archives (`linux-x64`, `osx-arm64`, `win-x64`) with bundled Rust reachability analyzer (ADR 0034 SHA-256 verified) and GNATprove-verified `deprisk-kernel` (`linux-x64`), `SHA256SUMS`, and build provenance attestations (Option B).
3. **S51 (DONE, ADR 0052):** official multi-stage non-root Docker image on GHCR (`ghcr.io/codeoops-dev/deprisk`, `linux/amd64`, Option C) bundling `deprisk`, `deprisk-reach` (ADR 0034 SHA-256 verified), and `deprisk-kernel`, with `--network none` CI smoke tests and OCI build provenance attestation.
4. **S52 (DONE):** recorded dogfooding & distribution validation results (`docs/validation-results/README.md`) and `1.1.0` release.

## v1.2: additional ecosystems and empirical calibration

**Released in `1.2.0`:**

1. **S53 (DONE, ADR 0053):** Python / PyPI ecosystem support (`--ecosystem pypi`, `uv.lock`, `poetry.lock`, pinned `requirements.txt`, PEP 440 versions/ranges, PEP 503 normalization, OSV `PyPI` matching, hypergraph, `pkg:pypi` SBOM/OpenVEX, and schema contract tests).
2. **S54 (DONE, ADR 0054):** Rust / Cargo (`--ecosystem cargo`, `Cargo.lock`, OSV `crates.io`, `pkg:cargo` SBOM/OpenVEX) and Go (`--ecosystem go`, `go.mod`, OSV `Go`, `pkg:golang` SBOM/OpenVEX) ecosystem support and CI schema contract tests.
3. **S55 (DONE):** reproducible benchmark & calibration scripts (`benchmarks/README.md`, `run-benchmark.ps1`/`.sh`), technical paper artifact guide (`paper/README.md`), 5-ecosystem dogfooding validation report (`docs/validation-results/README.md`), and `1.2.0` release.

## v1.3: deep security self-audit, red-team, and zero-leakage assurance

**Released in `1.3.0`:**

1. **S56 (DONE, ADR 0055):** static network/process/zero-NuGet API ban tests (`SecurityStaticBanTests`) + kernel-level Linux `unshare -n` offline CI proof across all 26 CLI commands (`offline-proof` job).
2. **S57 (DONE, ADR 0056):** secret zero-leakage canary suite (`SecretZeroLeakageTests`) + config-smuggling, JSON depth bomb, zip-slip, symlink-escape, and ANSI/CRLF injection red-team tests (`RedTeamSecurityTests`, `MaliciousRepoRedTeamTests`).
3. **S58 (DONE, ADR 0057):** Rust `#![forbid(unsafe_code)]`, `cargo audit` in CI, adversarial fuzzing for Rust `deprisk-reach` and Ada/SPARK `deprisk-kernel` (including bounded 4096-byte kernel line input), and deterministic CycloneDX 1.5 Self-SBOM (`build/generate-self-sbom.py`) published and attested on every release.
4. **S59 (DONE):** reproducible security assurance dossier (`docs/security-assurance.md`), updated `docs/threat-model.md` traceability closure, and `1.3.0` release.

## v1.4: modern frontend, high-CVE enterprise ecosystems, and AI agent integration

**Released in `1.4.0`:**

1. **S60 (DONE, ADR 0058):** modern frontend lockfiles (`pnpm-lock.yaml` v6/v9 and `yarn.lock` Classic v1 / Berry v2+) under `Ecosystem.Npm` with full JS/TS `reach`, `graph`, `vex`, and `ci` support.
2. **S61 (DONE, ADR 0059):** Java / Maven (`--ecosystem maven`, XXE-hardened `pom.xml`, `gradle.lockfile`, OSV `Maven`, `pkg:maven` SBOM/OpenVEX) and PHP / Composer (`--ecosystem composer`, `composer.lock`, OSV `Packagist`, `pkg:composer` SBOM/OpenVEX) ecosystem support.
3. **S62 (DONE, ADR 0060):** native offline AI agent integration (`deprisk mcp` read-only stdio MCP server + `skills/deprisk/SKILL.md` + `docs/ai-agents.md`).
4. **S63 (DONE):** Node 24 GitHub Actions upgrade, validation & documentation sync, and `1.4.0` release.

## v1.5: multi-language reachability, curated symbol pack, offline reports, and SPDX license gate

**Released in `1.5.0`:**

1. **S64 (DONE):** Dependabot grouping (`github-actions`, `dotnet-test-dependencies`, `tree-sitter`, `rust-crates`), Actions upgraded (`upload-artifact@v7`, `download-artifact@v8`, `attest-build-provenance@v4`), `protect-main` Ruleset, GitHub Topics, and `DepRisk Security Gate` published to GitHub Marketplace.
2. **S65 (DONE, ADR 0061):** Python (`tree-sitter-python`) and Java (`tree-sitter-java`) conservative static reachability in Rust (`#![forbid(unsafe_code)]`, 119 Rust tests + adversarial fuzzing) wired into `.NET` CLI, `symbols mine`, schemas, and `deprisk mcp`.
3. **S66 (DONE, ADR 0062):** 32-CVE curated 4-language symbol pack (`data/symbols/curated/`) and reproducible 4-language benchmark/calibration corpus (`benchmarks/datasets/v1.5-curated/`, untouched outputs in `benchmarks/results/`).
4. **S67 (DONE, ADR 0063):** Self-contained offline HTML (`default-src 'none'` CSP, pure-C# XSS encoding) and GitHub PR Markdown reports (`--format html|md`) across `rank`, `ci`, `plan`, `explain`, and `license`, plus `step-summary: true` in `action.yml`.
5. **S68 (DONE, ADR 0064):** Offline SPDX license inventory and policy gate (`deprisk license`, `ci --fail-on license-denied,license-unknown`, `[policy] license_deny`, and read-only `deprisk_license` MCP tool).
6. **S69 (DONE):** Full pre-tag audit, documentation & `--help` sync, and `1.5.0` release.

## Rules that stay true in every phase

Offline analysis, no execution of scanned code, every command audited, every output deterministic and schema-validated, and no verdict quieter than the evidence for it.
