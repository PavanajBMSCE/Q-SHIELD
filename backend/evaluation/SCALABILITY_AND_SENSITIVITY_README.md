# Q-SHIELD controlled evaluation artifacts

## 1. Synthetic comparison scalability

Run from `backend/`:

```bash
python tools/evaluate_comparison_scalability.py
```

The script generates `evaluation/experiment_runs/synthetic_comparison_scalability.json`.

- Synthetic Python projects: 10, 25 and 50 files per version.
- 20 source lines per file.
- One warm-up run is excluded.
- Three measured repetitions are reported.
- Time is measured with `time.perf_counter_ns()`.
- Memory is peak Python-managed allocation measured with `tracemalloc`; it is not process RSS.
- Before and after source files are identical and contain one controlled RSA source finding per file.

Observed mean scan/compare times in the recorded run were approximately 175.08 ms, 417.92 ms and 760.32 ms for 10, 25 and 50 files. These values are specific to the test environment and synthetic fixture. They are not a claim about all projects or larger production repositories.

## 2. Readiness parameter sensitivity

Run from `backend/`:

```bash
python tools/analyze_readiness_sensitivity.py
```

The script generates `evaluation/experiment_runs/readiness_sensitivity.json`.

It tests global +/-20% changes to weights and caps and +/-5 point changes to risk thresholds. Profiles are synthetic and illustrative. This analysis shows how sensitive scores and risk labels are to parameter changes; it does not prove that the current weights are correct. Independent expert labels are still required for calibration.

## 3. Independent scanner annotation

`scanner_corpus/independent_annotation_template.csv` lists the 33 developer-curated samples and their expected labels. A separate reviewer should inspect the source files and fill the reviewer columns without relying solely on the developer's labels. The CSV is an annotation worksheet, not a completed independent benchmark.
