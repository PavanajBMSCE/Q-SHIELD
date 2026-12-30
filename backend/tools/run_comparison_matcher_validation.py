"""Controlled validation cases for source-level finding reconciliation.

Run from backend/: python tools/run_comparison_matcher_validation.py
These cases validate matcher behavior on constructed examples, not on real projects.
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from pathlib import Path
from comparison.finding_matcher import compare_findings

OUT = Path(__file__).resolve().parents[1] / 'evaluation' / 'experiment_runs' / 'comparison_matcher_validation.json'

def f(path, algorithm='RSA', usage='private_key = rsa.generate_private_key(key_size=2048)', finding='RSA key generation', line=10):
    return {'file_name':path,'line_number':line,'algorithm':algorithm,'detected_usage':usage,'finding':finding,'severity':'HIGH'}

CASES = [
 ('unchanged_same_file',[f('src/crypto.py')],[f('src/crypto.py')],(0,1,0,0)),
 ('unchanged_after_file_rename',[f('old/crypto.py')],[f('new/crypto.py')],(0,1,0,0)),
 ('line_moved_and_whitespace_changed',[f('src/crypto.py',usage='private_key = rsa.generate_private_key()',line=7)],[f('src/crypto.py',usage='private_key=rsa.generate_private_key()',line=90)],(0,1,0,0)),
 ('finding_description_changed',[f('src/crypto.py',finding='Original description')],[f('src/crypto.py',finding='Reworded description')],(0,1,0,0)),
 ('small_source_parameter_edit',[f('src/crypto.py',usage='rsa.generate_private_key(key_size=2048)')],[f('src/crypto.py',usage='rsa.generate_private_key(key_size=3072)')],(0,1,0,0)),
 ('ambiguous_algorithm_rewrite',[f('old.py',usage='rsa.generate_private_key(key_size=2048)')],[f('new.py',usage='RSA.import_key(existing_key)')],(0,1,0,1)),
 ('algorithm_replacement_rsa_to_mlkem',[f('src/crypto.py')],[f('src/crypto.py',algorithm='ML-KEM',usage='MLKEM768PrivateKey.generate()',finding='ML-KEM key generation')],(1,0,1,0)),
 ('source_finding_removed',[f('src/crypto.py')],[],(1,0,0,0)),
 ('new_algorithm_finding_introduced',[],[f('src/new_crypto.py',algorithm='AES',usage='Cipher(AES(key), GCM(nonce))',finding='AES encryption')],(0,0,1,0)),
]

def main():
    rows=[]
    for name,before,after,expected in CASES:
        r=compare_findings(before,after)
        c=r['counts']
        observed=(c['resolved'],c['remaining'],c['new'],c['review_required'])
        rows.append({'case':name,'expected':{'resolved':expected[0],'remaining':expected[1],'new':expected[2],'review_required':expected[3]},
                     'observed':{'resolved':observed[0],'remaining':observed[1],'new':observed[2],'review_required':observed[3]},
                     'pass':observed==expected,
                     'matched_methods':[x['match_method'] for x in r['matched']],
                     'review_methods':[x['match_method'] for x in r['review_required']],
                     'resolved_scope':'NOT_DETECTED_IN_AFTER_SOURCE' if r['resolved'] else None})
    report={'product':'Q-SHIELD','experiment':'Controlled finding matcher validation','created_at':datetime.now(timezone.utc).isoformat(),
            'method':'Nine constructed before/after finding pairs exercise identity, rename, line movement, wording edits, source edits, ambiguity, algorithm replacement, removal and introduction.',
            'expected_outcome_order':['resolved','remaining','new','review_required'],
            'results':rows,'passed_cases':sum(x['pass'] for x in rows),'total_cases':len(rows),
            'limitation':'Constructed matcher tests validate deterministic behavior on known cases. They do not establish real-world remediation detection accuracy or application-level vulnerability fixes.'}
    OUT.parent.mkdir(parents=True,exist_ok=True); OUT.write_text(json.dumps(report,indent=2),encoding='utf-8')
    for x in rows: print(x['case'], 'PASS' if x['pass'] else 'FAIL', x['observed'])
    print(f"TOTAL: {report['passed_cases']}/{report['total_cases']} passed")
if __name__=='__main__': main()
