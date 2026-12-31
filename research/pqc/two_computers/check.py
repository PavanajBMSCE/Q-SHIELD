"""Check the records of the test between two computers.   python check.py

PC2 saved the results that it received from PC1, together with fixed fields.  The content of its file
therefore follows from PC1's file and can be compared with the hash that PC2 printed after the test."""
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RECORDED = {"qshield_g16_cross_machine_v2.py": "1d23afee90d38f09d55487162326716be57b44e121983e45b13760135e263a6b",
            "pc1_receiver_evidence_v2.json": "27d05f2adee7e7c251d1a42247dac93e81fb35e79b33d29b2a3caab66a42522d",
            "pc2_sender_evidence_v2.json": "0091355c6e120a90e4b8c0dcd027b393cca332e7eb190f6bb1c64cd90074eafa"}


def main():
    data = {}
    for name in ("qshield_g16_cross_machine_v2.py", "pc1_receiver_evidence_v2.json"):
        with open(os.path.join(HERE, name), "rb") as handle: data[name] = handle.read()
    pc1 = json.loads(data["pc1_receiver_evidence_v2.json"])
    pc2 = {"experiment": pc1["experiment"], "role": "sender", "receiver": "192.168.0.214", "results": pc1["results"], "passed": pc1["passed"], "total": pc1["total"]}
    data["pc2_sender_evidence_v2.json"] = json.dumps(pc2, indent=2).replace("\n", "\r\n").encode()       # Windows line ends
    ok = True
    for name, content in data.items():
        same = hashlib.sha256(content).hexdigest() == RECORDED[name]; ok &= same
        print("ok      " if same else "DIFFERS ", name, "(content derived)" if name.startswith("pc2") else "")
    results = [r["result"] for r in pc1["results"]]
    print(results.count("PASS"), "of", len(results), "cases as expected"); return 0 if ok and results.count("PASS") == len(results) == 14 else 1


if __name__ == "__main__": raise SystemExit(main())
