"""Measure Q-SHIELD's in-process static analysis on its own source tree.

This is a single-repository engineering baseline, not a multi-project or
independent scanner-accuracy evaluation. psutil is optional for RSS sampling.
Run from backend/: python tools/evaluate_self_repository_scale.py
"""
from __future__ import annotations
import json, os, platform, statistics, sys, threading, time
from datetime import datetime, timezone
from pathlib import Path
from comparison.engine import _analyse
from scanner.crypto_detector import SUPPORTED_EXTENSIONS

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / 'backend'
OUTPUT = BACKEND / 'evaluation' / 'experiment_runs' / 'qshield_self_scan_scale.json'
EXCLUDED = {'node_modules','.venv','venv','__pycache__','.pytest_cache','uploads','database','dist','build','evaluation','test_sample','test_sample_remediated','module710_sample'}
REPETITIONS = 5
WARMUPS = 1

def percentile(values, p):
    ordered=sorted(values)
    if len(ordered)==1:return ordered[0]
    pos=(len(ordered)-1)*p;lo=int(pos);hi=min(lo+1,len(ordered)-1);frac=pos-lo
    return ordered[lo]*(1-frac)+ordered[hi]*frac

def summary(values, suffix):
    return {'samples':len(values),f'mean_{suffix}':round(statistics.fmean(values),3),f'median_{suffix}':round(statistics.median(values),3),
            f'stdev_{suffix}':round(statistics.stdev(values),3) if len(values)>1 else 0.0,
            f'p95_{suffix}':round(percentile(values,.95),3),f'min_{suffix}':round(min(values),3),f'max_{suffix}':round(max(values),3)}

def collect_sources():
    files={}
    for base in (BACKEND, ROOT/'frontend'/'src'):
        for path in base.rglob('*'):
            if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if any(part in EXCLUDED for part in path.parts) or path.name.endswith('.min.js'):
                continue
            files[path.relative_to(ROOT).as_posix()]=path.read_text(encoding='utf-8',errors='replace')
    return files

def main():
    files=collect_sources()
    if not files: raise SystemExit('No supported source files found.')
    try:
        import psutil
        process=psutil.Process(os.getpid())
        psutil_enabled=True
    except ImportError:
        process=None;psutil_enabled=False
    times=[];rss_deltas=[];last=None
    for attempt in range(WARMUPS+REPETITIONS):
        stop=threading.Event();samples=[]
        def sample_rss():
            if not process:return
            while not stop.is_set():
                try:samples.append(process.memory_info().rss)
                except Exception:pass
                stop.wait(.01)
        worker=threading.Thread(target=sample_rss,daemon=True);worker.start()
        baseline=process.memory_info().rss if process else None
        start=time.perf_counter_ns();last=_analyse(files);elapsed=(time.perf_counter_ns()-start)/1_000_000
        stop.set();worker.join()
        if attempt>=WARMUPS:
            times.append(elapsed)
            if baseline is not None and samples:
                rss_deltas.append(max(0,max(samples)-baseline))
    report={'product':'Q-SHIELD','experiment':'Q-SHIELD own-source scan scalability baseline','created_at':datetime.now(timezone.utc).isoformat(),
      'dataset':{'description':'Backend source plus frontend/src; generated evaluation results, runtime uploads, test sample archives and vendor directories excluded.','source_file_count':len(files),'source_bytes':sum(len(x.encode('utf-8')) for x in files.values()),'source_lines':sum(x.count('\n')+1 for x in files.values()),'raw_scanner_findings':last['total_findings']},
      'method':{'warmups_excluded':WARMUPS,'measured_repetitions':REPETITIONS,'timer':'time.perf_counter_ns','memory':'Optional psutil process RSS sampled every 10 ms; reports sampled peak delta over baseline.'},
      'analysis_time':summary(times,'ms'),'process_rss_delta':summary(rss_deltas,'bytes') if rss_deltas else None,
      'environment':{'python_version':sys.version.split()[0],'operating_system':platform.platform(),'machine':platform.machine(),'logical_cpu_count':os.cpu_count()},
      'limitations':['Single self-scan only; this does not satisfy the editor request for multiple independent realistic projects.','Q-SHIELD source is not independently annotated; finding counts cannot be used to estimate scanner precision or recall.','RSS sampling may miss short-lived peaks.','Measures in-process static analysis only; excludes ZIP upload, database persistence, PDF generation, frontend and application runtime.']}
    OUTPUT.parent.mkdir(parents=True,exist_ok=True);OUTPUT.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
