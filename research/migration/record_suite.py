"""pytest plugin: write each test's outcome and first error line.  QS_RECORD=out.json python -m pytest -p record_suite tests"""
import json, os
seen = {}
def pytest_runtest_logreport(report):
    if report.when == "call" or report.outcome != "passed":
        line = "" if report.passed or not report.longrepr else str(getattr(getattr(report.longrepr, "reprcrash", None), "message", report.longrepr)).split("\n")[0][:240]
        seen[report.nodeid] = {"outcome": "error" if report.failed and report.when != "call" else report.outcome, "why": line}
def pytest_collectreport(report):
    if report.failed: seen[report.nodeid] = {"outcome": "not_loadable", "why": str(report.longrepr).strip().split("\n")[-1][:240]}
def pytest_sessionfinish():
    count = {}
    for r in seen.values(): count[r["outcome"]] = count.get(r["outcome"], 0) + 1
    json.dump({"counts": count, "not_passed": {k: v for k, v in seen.items() if v["outcome"] not in ("passed", "skipped")}, "passed": sorted(k for k, v in seen.items() if v["outcome"] == "passed")}, open(os.environ["QS_RECORD"], "w"), indent=1)
