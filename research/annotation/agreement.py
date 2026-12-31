"""Agreement between two completed kits, and Q-SHIELD's performance against their consensus.
    python agreement.py annotator1.csv annotator2.csv key.json"""
import csv, json, sys
OK = {"UNACCEPTABLE", "ACCEPTABLE", "NOT_CRYPTO", "UNSURE"}


def read(p):
    out = {r[0]: r[3].strip().upper() for r in list(csv.reader(open(p, encoding="utf-8-sig", newline="")))[1:]}
    bad = {k: v for k, v in out.items() if v not in OK}
    if bad: sys.exit(f"{p}: {len(bad)} items without a valid label, e.g. {list(bad.items())[:3]}")
    return out


def kappa(x, y):
    n = len(x); labels = set(x) | set(y); po = sum(a == b for a, b in zip(x, y)) / n; pe = sum((x.count(l) / n) * (y.count(l) / n) for l in labels)
    return po, (po - pe) / (1 - pe) if pe < 1 else 1.0


def main(a, b, k):
    x, y, key = read(a), read(b), json.load(open(k)); ids = sorted(x.keys() & y.keys() & key.keys(), key=int)
    po, ka = kappa([x[i] for i in ids], [y[i] for i in ids]); agreed = [i for i in ids if x[i] == y[i] != "UNSURE"]
    tp = fp = fn = tn = 0.0; raw = [0, 0, 0, 0]
    for i in agreed:
        w, p, t = key[i]["sampling_weight"], key[i]["qshield_unacceptable"], x[i] == "UNACCEPTABLE"
        j = 0 if p and t else 1 if p else 2 if t else 3; raw[j] += 1; tp += w * (j == 0); fp += w * (j == 1); fn += w * (j == 2); tn += w * (j == 3)
    d = lambda n, m: round(n / m, 3) if m else None
    return {"items": len(ids), "raw_agreement": round(po, 3), "cohen_kappa": round(ka, 3), "consensus_items": len(agreed), "to_adjudicate": [i for i in ids if i not in agreed], "sample_counts": dict(zip(("tp", "fp", "fn", "tn"), raw)),
            "weighted_precision": d(tp, tp + fp), "weighted_recall_among_lines_mentioning_cryptography": d(tp, tp + fn), "weighted_false_positive_rate": d(fp, fp + tn)}


if __name__ == "__main__": print(json.dumps(main(*sys.argv[1:4]), indent=1))
