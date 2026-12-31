# Accuracy, iteration 2: what was measured when

| Step | Commit | Data | Scanner version | Status of the result |
|---|---|---|---|---|
| 1 | `8d9939c` | set 2: 1,970 cases, SonarSource and Checkov tests | frozen | **held-out**, one run: `set2_iter2_heldout.json`, iteration-1 scanner in `set2_iter1_heldout.json` |
| 2 | `4b838c5` | errors of step 1 read, rules added | changed | set 2 is development data from here on |
| 3 | `7a2d0ff` | set 3: 74 programs, Bearer tests; labels committed before any run | `4b838c5` | **held-out**, one run: `set3_*_heldout.json` |
| 4 | `cb500a1` | 175 configuration files labelled by running servers; labels committed before any run | `4b838c5` | **held-out**, one run: `executed_*.json` |
| 5 | `e2d91e0`, `a7a7f93` | misses of steps 3 and 4, false alarms seen in curl | shipped version | `shipped_*.json`: **not** held-out, all sets had been seen |

Held-out claims use steps 1, 3 and 4 only.

* Set 3 does not separate the scanner versions: all three find the same 59 of 65 weak programs. With 9 negative programs it gives no useful false-positive rate.
* A few lines of the Spring `.properties` and SonarJS fixtures were seen while the loader of set 2 was written. Trivy checks (43 cases) were development data from the start.
* Set 1 (iteration 1) stays as published: `v2_heldout.json`. Terraform rules were rewritten after its Terraform recall (29.6 %) was known, so only set 2 is evidence for Terraform.
* Executed configurations: the authors chose the programs and enumerated the documented values; the software decided the label by completing or refusing obsolete handshakes. Most false positives are files that request an obsolete protocol or cipher which the installed library build then refuses.
* Disagreements left as they are: DSA with 2048 bits or more (withdrawn by FIPS 186-5, accepted by S4426), digests of file contents and truncated digests (accepted by S4790), `SSL_OP_NO_*` masks in Node.js (the default minimum is TLS 1.2 since Node.js 12).
* Semgrep runs with its registry rules for CWE-326, 327 and 328; Bandit with its cryptography plugins, on Python only.
