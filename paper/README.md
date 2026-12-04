# DepRisk Technical Paper & Artifact Evaluation Guide

This directory tracks the academic manuscript and reproducibility artifact for **DepRisk** (*Risk-Aware, Uncertainty-Driven Prioritization and Formally Verified Remediation of Software Dependency Vulnerabilities*).

## Research Questions

1. **RQ1 (Tail-risk decision optimization):** Does optimizing expected residual risk plus Rockafellar–Uryasev CVaR (`deprisk plan --solver milp`) produce lower residual risk at equal engineering effort than point-score baselines (`B1` CVSS, `B2` KEV+EPSS+CVSS, `B3` reachability filtering)?
2. **RQ2 (Hypergraph consistency):** How often do multi-package hyperedge constraints (`deprisk graph` + `PlanVerifier` P2) prevent inconsistent upgrades that pairwise dependency models allow?
3. **RQ3 (Fix-commit symbol mining):** How closely do candidate vulnerable symbols mined offline from upstream fix commits (`deprisk symbols mine`) approximate curated symbol maps (`data/symbols/`) in conservative reachability analysis (`analyzers/reach`)?
4. **RQ4 (Formally verified plan checking cost):** What is the practical wall-clock cost and proof burden of checking untrusted optimizer plans with an integer-only Ada/SPARK verification kernel proven free of runtime errors (`kernel/spark/`, P1–P6 via GNATprove `--mode=prove --level=2 --warnings=error`)?

## Artifact Reproducibility Checklist

- **Mathematical specification:** [docs/method.md](../docs/method.md)
- **Frozen `v1` schemas & exit codes:** [docs/stability.md](../docs/stability.md) and [schemas/README.md](../schemas/README.md)
- **Formal proof reproduction:** `cd kernel/spark && alr -n build && alr -n exec -- gnatprove -P deprisk_kernel.gpr --mode=prove --level=2 --warnings=error`
- **Benchmark & calibration reproduction:** [benchmarks/README.md](../benchmarks/README.md)
- **Validation & dogfooding reports:** [docs/validation-results/README.md](../docs/validation-results/README.md)
- **Citation metadata:** [CITATION.cff](../CITATION.cff)

> **Status:** Manuscript draft in preparation; empirical tables will be populated exclusively from untouched `deprisk bench` JSON runs under `benchmarks/results/` once the labeled real-world dataset is finalized.
