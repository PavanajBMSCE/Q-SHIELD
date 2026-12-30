"""Sensitivity analysis for Q-SHIELD's manually configured readiness heuristic.

Uses transparent synthetic finding profiles. It measures score sensitivity only;
it does NOT calibrate weights or validate risk labels against an independent dataset.
Run from backend/: python tools/analyze_readiness_sensitivity.py
"""
from __future__ import annotations
import json, statistics
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / 'evaluation' / 'experiment_runs' / 'readiness_sensitivity.json'
BASE = {
    'quantum_vulnerable': {'points': 20, 'cap': 40},
    'deprecated_algorithms': {'points': 10, 'cap': 30},
    'critical_findings': {'points': 5, 'cap': 15},
    'weak_configurations': {'points': 5, 'cap': 15},
}
PROFILES = {
    'empty_control': {'quantum_vulnerable': 0, 'deprecated_algorithms': 0, 'critical_findings': 0, 'weak_configurations': 0},
    'one_RSA_record': {'quantum_vulnerable': 1, 'deprecated_algorithms': 0, 'critical_findings': 0, 'weak_configurations': 0},
    'partial_migration': {'quantum_vulnerable': 1, 'deprecated_algorithms': 2, 'critical_findings': 1, 'weak_configurations': 3},
    'paper_control_profile': {'quantum_vulnerable': 2, 'deprecated_algorithms': 4, 'critical_findings': 2, 'weak_configurations': 7},
    'high_exposure': {'quantum_vulnerable': 5, 'deprecated_algorithms': 6, 'critical_findings': 8, 'weak_configurations': 10},
}

def risk(score, thresholds=(80, 60, 40)):
    low, moderate, high = thresholds
    return 'LOW' if score >= low else 'MODERATE' if score >= moderate else 'HIGH' if score >= high else 'CRITICAL'

def score(profile, weights, caps):
    deductions = {k: min(profile[k] * weights[k], caps[k]) for k in BASE}
    return round(max(0, 100 - sum(deductions.values())), 2), deductions

def main():
    baseline_w = {k: v['points'] for k, v in BASE.items()}
    baseline_c = {k: v['cap'] for k, v in BASE.items()}
    scenarios = [
        ('baseline', baseline_w, baseline_c, (80,60,40)),
        ('all_weights_minus_20pct', {k: max(1, round(v*.8,2)) for k,v in baseline_w.items()}, baseline_c, (80,60,40)),
        ('all_weights_plus_20pct', {k: round(v*1.2,2) for k,v in baseline_w.items()}, baseline_c, (80,60,40)),
        ('all_caps_minus_20pct', baseline_w, {k: round(v*.8,2) for k,v in baseline_c.items()}, (80,60,40)),
        ('all_caps_plus_20pct', baseline_w, {k: round(v*1.2,2) for k,v in baseline_c.items()}, (80,60,40)),
        ('thresholds_plus_5', baseline_w, baseline_c, (85,65,45)),
        ('thresholds_minus_5', baseline_w, baseline_c, (75,55,35)),
    ]
    results=[]
    for pname, prof in PROFILES.items():
        baseline_score, _ = score(prof, baseline_w, baseline_c)
        row={'profile':pname,'counts':prof,'baseline_score':baseline_score,'baseline_risk':risk(baseline_score),'scenarios':[]}
        for name, weights, caps, thresholds in scenarios[1:]:
            sc, ded = score(prof, weights, caps)
            row['scenarios'].append({'scenario':name,'score':sc,'risk':risk(sc,thresholds),'score_delta':round(sc-baseline_score,2),'deductions':ded,'thresholds':thresholds})
        row['max_absolute_score_change']=max(abs(x['score_delta']) for x in row['scenarios'])
        row['risk_class_changed_scenarios']=[x['scenario'] for x in row['scenarios'] if x['risk'] != row['baseline_risk']]
        results.append(row)
    report={
        'product':'Q-SHIELD','experiment':'Readiness heuristic parameter sensitivity analysis',
        'created_at':datetime.now(timezone.utc).isoformat(),
        'baseline_formula':'max(0,100-sum(min(count*points_per_record,deduction_cap)))',
        'baseline_weights_and_caps':BASE,
        'profiles_note':'Illustrative synthetic count profiles; paper_control_profile uses the counts described in the previous manuscript. Other profiles are constructed for sensitivity exploration.',
        'scenario_note':'Global +/-20% weight or cap changes and +/-5-point risk-threshold changes are exploratory perturbations, not statistically calibrated alternatives.',
        'results':results,
        'limitations':['No independent expert risk labels were available.','This analysis tests sensitivity of the score to parameter changes; it does not establish that the baseline weights are correct.','Synthetic profiles are not a representative sample of software projects.']
    }
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(OUT)
    for r in results:
        print(r['profile'], 'baseline=', r['baseline_score'], r['baseline_risk'], 'max_delta=',r['max_absolute_score_change'],'risk_changes=',len(r['risk_class_changed_scenarios']))
if __name__=='__main__': main()
