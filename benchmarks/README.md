# DepRisk Benchmark & Calibration Kit

This directory contains the reproducible evaluation harness scripts and protocol for benchmarking DepRisk's baselines (`B1` CVSS-only, `B2` KEV/EPSS/CVSS, `B3` naive/conservative reachability) against the seeded Monte Carlo risk model (`deprisk bench`) and fitting calibrated Reach parameters (`deprisk bench calibrate`, ADR 0017, ADR 0018).

> **Honesty rule:** Benchmark numbers are **never** hand-written. Only untouched JSON files emitted by `deprisk bench` on a labeled dataset with `"synthetic": false` are reported as empirical results under `benchmarks/results/`.

## 1. Dataset manifest format

Every benchmark dataset is described by a JSON manifest validated against [`schemas/bench-manifest.v1.schema.json`](../schemas/bench-manifest.v1.schema.json):

- `dataset.synthetic`: must be `false` for real empirical datasets (`true` is reserved for test fixtures and triggers an explicit warning in every output).
- `signalsAsOf`: ISO-8601 date of the EPSS/KEV/advisory snapshot.
- `outcomeWindow.from` / `outcomeWindow.to`: strictly **after** `signalsAsOf` (enforced by DepRisk's temporal leakage guard; exit code `4` on leakage).
- `cases[]`: pinned projects with `split` (`"dev"` or `"test"`) and ground-truth exploitation/reachability labels.

## 2. One-command reproducible run

On Windows (PowerShell):

```powershell
.\benchmarks\run-benchmark.ps1 -Manifest .\benchmarks\datasets\my-dataset.json -OutDir .\benchmarks\results\my-run
```

On Linux / macOS:

```bash
./benchmarks/run-benchmark.sh benchmarks/datasets/my-dataset.json benchmarks/results/my-run
```

The script performs three deterministic offline steps:
1. Evaluates uncalibrated defaults on `--split dev` (`bench-dev-uncalibrated.json`).
2. Fits the Beta posterior Reach parameters on `--split dev` (`risk-params.calibrated.json`) via `deprisk bench calibrate`.
3. Evaluates the fitted parameters on the held-out `--split test` (`bench-test-calibrated.json`) so calibration is never judged on training data.

## 3. Using calibrated parameters in CI gates

Once `risk-params.calibrated.json` has been evaluated on a held-out real `test` split, it can be passed to `deprisk ci --model risk --risk-params risk-params.calibrated.json --fail-on "risk-cvar95>=0.5"` (ADR 0049). Uncalibrated placeholder defaults are always refused with exit code `4`.
