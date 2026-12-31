# Exchange between two computers

Test run by the authors on 30 December 2026, reported in Section VIII-E of the article.

| | |
|---|---|
| Computers | two Windows computers in one local network, TCP connection |
| Software | Python 3.15.2, cryptography 51.0.1 on both |
| Methods | ML-KEM-768 with HKDF-SHA256, and RSA-3072 OAEP, each with AES-256-GCM |
| Cases per method | normal, empty and Unicode message; altered ciphertext, altered associated data, altered key data, wrong recipient |
| Result | 14 of 14 as expected, judged by the receiver |
| Not shown | peer authentication, protection against an active attacker, independent implementations |

This is the second version of the test. The first accepted any exception as a correct rejection and was replaced.

The receiver (PC1) judges each case and returns the verdict; the sender (PC2) saves what it receives. The two
records therefore agree by design and are not two independent judgements.

**Files**
- `qshield_g16_cross_machine_v2.py`: the script, identical on both computers (same SHA-256 printed on both).
- `pc1_receiver_evidence_v2.json`: the original record of PC1.
- `check.py`: compares the files with the SHA-256 values that the authors recorded after the test.

The original file of PC2 (`pc2_sender_evidence_v2.json`) is not included. Its content follows from the script and the
record of PC1, and the SHA-256 of that content equals the value that PC2 printed after the test
(`0091355c...74eafa`); `check.py` repeats this comparison.
