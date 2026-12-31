# Independent annotation kit

Status: **not yet annotated**. No agreement figure or human-judged accuracy may be reported until two people
who did not develop the scanner have completed it.

1. Give each annotator a copy of `kit.csv` only. Do not show `key.json` or any Q-SHIELD output.
2. For every marked line choose one label:
   - `UNACCEPTABLE`: the line performs or configures cryptography that NIST SP 800-131A Rev. 2 or RFC 8996 disallows
     for its apparent purpose (for example MD5 or SHA-1 for security, DES, RC4, ECB, RSA below 2048 bits, TLS below 1.2)
   - `ACCEPTABLE`: cryptography that is allowed today (quantum vulnerability alone does not make it unacceptable)
   - `NOT_CRYPTO`: a name, comment, constant or call with no cryptographic effect
   - `UNSURE`: the excerpt is not sufficient
3. Annotators work alone. Record who they are, their experience and the date.
4. `python agreement.py annotator1.csv annotator2.csv key.json` reports Cohen's kappa and the items to adjudicate.
   Published figures should use the labels after adjudication and state the kappa from before it.
