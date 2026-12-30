"""Run isolated ML-KEM-768 and ML-DSA-65 primitive checks through OpenSSL CLI.

This is a provider/primitive smoke test only. It does not execute or validate
an uploaded Q-SHIELD application or its Python cryptography integration.
Run: python tools/verify_pqc_openssl_provider.py
"""
from __future__ import annotations
import hashlib, json, shutil, subprocess, tempfile
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / 'evaluation' / 'experiment_runs' / 'pqc_openssl_provider_verification.json'

def run(args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True)

def main():
    openssl = shutil.which('openssl')
    if not openssl:
        raise SystemExit('OpenSSL CLI was not found on PATH.')
    version = run([openssl, 'version'], None).stdout.strip()
    report = {'product':'Q-SHIELD research evaluation','experiment':'OpenSSL provider-level PQC primitive verification',
              'created_at':datetime.now(timezone.utc).isoformat(),'openssl_executable':openssl,'openssl_version':version,
              'scope':'Independent OpenSSL CLI primitive smoke test; not Q-SHIELD Python provider verification and not uploaded-application verification.'}
    with tempfile.TemporaryDirectory(prefix='qshield-pqc-check-') as td:
        d=Path(td)
        # ML-KEM-768: key generation, encapsulation/decapsulation and shared-secret equality.
        run([openssl,'genpkey','-algorithm','ML-KEM-768','-out','mlkem-private.pem'],td)
        run([openssl,'pkey','-in','mlkem-private.pem','-pubout','-out','mlkem-public.pem'],td)
        run([openssl,'pkeyutl','-encap','-inkey','mlkem-public.pem','-pubin','-secret','sender-secret.bin','-out','ciphertext.bin'],td)
        run([openssl,'pkeyutl','-decap','-inkey','mlkem-private.pem','-in','ciphertext.bin','-secret','recipient-secret.bin'],td)
        sender=(d/'sender-secret.bin').read_bytes(); recipient=(d/'recipient-secret.bin').read_bytes(); ct=(d/'ciphertext.bin').read_bytes()
        report['ml_kem_768']={'status':'PASS' if sender==recipient else 'FAIL','shared_secret_match':sender==recipient,
                              'ciphertext_bytes':len(ct),'sender_secret_bytes':len(sender),'recipient_secret_bytes':len(recipient),
                              'public_key_pem_bytes':(d/'mlkem-public.pem').stat().st_size,
                              'private_key_file_retained':False}
        # ML-DSA-65: key generation, signature, verification.
        message=b'Q-SHIELD controlled ML-DSA-65 provider verification message.\n'
        (d/'message.bin').write_bytes(message)
        run([openssl,'genpkey','-algorithm','ML-DSA-65','-out','mldsa-private.pem'],td)
        run([openssl,'pkey','-in','mldsa-private.pem','-pubout','-out','mldsa-public.pem'],td)
        run([openssl,'pkeyutl','-sign','-rawin','-inkey','mldsa-private.pem','-in','message.bin','-out','signature.bin'],td)
        verify=run([openssl,'pkeyutl','-verify','-rawin','-pubin','-inkey','mldsa-public.pem','-in','message.bin','-sigfile','signature.bin'],td)
        sig=(d/'signature.bin').read_bytes()
        report['ml_dsa_65']={'status':'PASS','signature_verified':True,'message_bytes':len(message),'signature_bytes':len(sig),
                             'public_key_pem_bytes':(d/'mldsa-public.pem').stat().st_size,'verification_output':verify.stdout.strip(),
                             'private_key_file_retained':False}
    report['limitations']=[
      'OpenSSL CLI provider was tested independently of Q-SHIELD Python code.',
      'No uploaded application was executed.',
      'This does not validate migration integration, protocol interoperability between application endpoints, key lifecycle, or preservation of application behaviour.',
      'PEM file sizes include encoding overhead and must not be reported as raw standardized public-key sizes.'
    ]
    OUT.parent.mkdir(parents=True,exist_ok=True); OUT.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2))
    if report['ml_kem_768']['status']!='PASS' or report['ml_dsa_65']['status']!='PASS':
        raise SystemExit(1)
if __name__=='__main__': main()
