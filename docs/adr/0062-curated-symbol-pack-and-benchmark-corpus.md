# ADR 0062: Curated Multi-Language Symbol Pack and Reproducible Benchmark Corpus

- **Status:** Accepted (S66, `v1.5.0`)
- **Context:** Starter symbol maps in `data/symbols/` (`nuget-starter.json`, `npm-starter.json`) intentionally keep `complete: false` for a handful of advisories so new users can smoke-test `deprisk reach` without risking unsound `unreachable` verdicts. Users adopting DepRisk across NuGet, npm/pnpm, PyPI, and Maven need a broader, provenance-documented symbol pack, plus a self-contained reproducible benchmark corpus exercising `deprisk bench` and `deprisk bench calibrate` across all four reachability-enabled languages.

## Decision

1. **Curated Symbol Pack (`data/symbols/curated/`):**
   - Preserve `data/symbols/nuget-starter.json` and `data/symbols/npm-starter.json` untouched with `complete: false` (invariant).
   - Add four curated symbol map files under `data/symbols/curated/` covering **32 high-impact real CVEs/GHSAs**:
     - `nuget-curated.json` (12 NuGet/C# advisories)
     - `npm-curated.json` (12 npm/JS/TS advisories)
     - `pypi-curated.json` (4 PyPI/Python advisories)
     - `java-curated.json` (4 Maven/Java advisories)
   - Every entry cites its CVE/GHSA advisory and upstream fix provenance in `source`. `complete: true` is set **only** where the vulnerable surface is strictly closed to the listed public entrypoints (e.g., `lodash::template` for CVE-2021-23337, `jsonwebtoken::verify` for CVE-2022-23529, `System.Text.Json.JsonSerializer.DeserializeAsyncEnumerable` for CVE-2024-30105, `PyYAML` unsafe loaders for CVE-2020-14343, `SnakeYAML` constructors/loaders for CVE-2022-1471, `commons-text` `StringSubstitutor` for CVE-2022-42889). Broader advisories remain `complete: false`.

2. **Reproducible 4-Language Benchmark Corpus (`benchmarks/datasets/v1.5-curated/`):**
   - Provide a self-contained offline corpus of 12 micro-projects (`8 dev`, `4 test`) spanning NuGet/C#, npm/JS, PyPI/Python, and Maven/Java, paired with temporal-leakage-safe EPSS/KEV snapshots (`signalsAsOf: 2025-12-31`, `outcomeWindow: 2026-01-01..2026-06-30`) and the curated symbol packs.
   - Commit the untouched JSON outputs produced by running `deprisk bench` and `deprisk bench calibrate` with the compiled `deprisk-reach` analyzer under `benchmarks/results/`:
     - `benchmarks/results/bench-v1.5.0-dev.json`
     - `benchmarks/results/risk-params.calibrated.json`
     - `benchmarks/results/bench-v1.5.0-test.json`
   - **Strict Honesty:** Because the corpus uses constructed micro-projects rather than longitudinal production incident telemetry, `manifest.json` explicitly sets `"synthetic": true`, so every emitted benchmark and calibration artifact carries DepRisk's built-in non-evidence notice.

## Consequences

- Users can immediately point `--symbols data/symbols/curated` at C#, JS/TS, Python, and Java projects.
- Contributors and auditors can reproduce the entire 4-language `bench` → `bench calibrate` → held-out `test` pipeline offline in one command with zero fabricated numbers.
- `CuratedSymbolPackTests` validates all curated and starter maps in CI on every commit.
