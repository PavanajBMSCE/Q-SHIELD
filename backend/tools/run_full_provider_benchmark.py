"""Run all algorithms exposed by the installed Python cryptography provider."""
from __future__ import annotations
import json
from pathlib import Path
from benchmarking.engine import SUPPORTED_ALGORITHMS, UNAVAILABLE_ALGORITHMS, run_comparative_benchmark

OUT=Path(__file__).resolve().parents[1]/'evaluation'/'experiment_runs'/'current_provider_benchmark.json'
report=run_comparative_benchmark(repetitions=30,warmups=3,algorithms=SUPPORTED_ALGORITHMS)
report['unavailable_algorithms_in_provider']=UNAVAILABLE_ALGORITHMS
report['scope_note']='Provider-level local microbenchmark. X25519 key agreement is not a KEM. KEM operations are reported separately. Results do not represent uploaded application performance.'
OUT.parent.mkdir(parents=True,exist_ok=True);OUT.write_text(json.dumps(report,indent=2),encoding='utf-8')
print('Saved:',OUT)
print('Python cryptography provider algorithms:',', '.join(SUPPORTED_ALGORITHMS))
print('Unavailable algorithms:',', '.join(UNAVAILABLE_ALGORITHMS) if UNAVAILABLE_ALGORITHMS else 'None')
for result in report['results']:
 print('\n'+result['algorithm'], '-',result['operation_model'])
 for name,stats in result['operations'].items():
  print(f"  {name}: mean={stats['mean_ms']:.6f} ms, median={stats['median_ms']:.6f} ms, sd={stats['stdev_ms']:.6f} ms, p95={stats['p95_ms']:.6f} ms, n={stats['samples']}")
