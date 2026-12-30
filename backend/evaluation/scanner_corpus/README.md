# Q-SHIELD controlled scanner corpus v1

This is a small, developer-curated regression/evaluation corpus created to check expected detector behaviour across supported source and configuration formats. It includes positive examples and negative controls containing cryptographic terms in comments or explanatory strings.

The `ground_truth.json` file records the expected scanner labels for each file. Labels were prepared by the project developers and have **not yet been independently annotated**. Therefore, the results from this corpus are exploratory implementation checks only. They must not be described as an independent or representative benchmark dataset, nor used to claim general detection accuracy across all languages or real-world repositories.

Before using the metrics as primary research results, have a reviewer who did not implement the scanner independently annotate a larger corpus, resolve disagreements, and record the annotation protocol. Include cryptographic usages, non-cryptographic lookalikes, dependencies, configuration variants, and edge cases.

Run from the backend directory:

```bash
python tools/evaluate_scanner_corpus.py
```
