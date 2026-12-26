"""Trains Spinykit's program model from feature files (numbers only) and writes pe_model.txt: the average of the shipped
model and one trained on the new files, so what earlier samples taught it is kept.
Test split: the newest 20% of malware by first_seen (what "brand-new" means), and 20% of clean programs held out by
folder (so near-copies of one product never sit on both sides).
The false alarm rate counts signed programs too, though the app never warns about those: they stand in for the
unsigned programs this PC does not have.
usage: python -P train.py <scratch dir> <out pe_model.txt> <shipped pe_model.txt> [max false alarm rate, default 0.005]"""
import hashlib, os, sys
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

S, OUT, SHIPPED = sys.argv[1:4]
FA = float(sys.argv[4]) if len(sys.argv) > 4 else 0.005
DIM = 1 << 16


def rows(path, cols):
    for line in open(path, encoding="utf-8", errors="replace"):
        p = line.rstrip("\n").split("\t")
        yield p[:cols], np.fromstring(p[cols], dtype=np.int32, sep=",")


mal = sorted(rows(os.path.join(S, "malware_feat.tsv"), 3), key=lambda r: r[0][2])  # by first_seen
ben = list(rows(os.path.join(S, "benign_feat.tsv"), 2))
ben = [((p[1],), f) for p, f in ben]
# dedupe identical clean files (same features, e.g. WinSxS copies)
seen, b2 = set(), []
for p, f in ben:
    k = hashlib.md5(f.tobytes()).digest()
    if k not in seen:
        seen.add(k)
        b2.append((p, f))
ben = b2


def group(path):
    parts = path.lower().replace("/", "\\").split("\\")
    return parts[min(3, len(parts) - 2)] if "system32" not in parts and "syswow64" not in parts else parts[-1][:3]


def held(path):
    return hashlib.md5(group(path).encode()).digest()[0] < 51  # ~20%


cut = int(len(mal) * 0.8)
mal_tr, mal_te = mal[:cut], mal[cut:]
ben_tr = [r for r in ben if not held(r[0][0])]
ben_te = [r for r in ben if held(r[0][0])]
print(f"malware train {len(mal_tr)} test {len(mal_te)} (test first_seen from {mal_te[0][0][2] if mal_te else '-'}); "
      f"clean train {len(ben_tr)} test {len(ben_te)}")


def matrix(rs):
    ind = np.concatenate([f for _, f in rs])
    ptr = np.r_[0, np.cumsum([len(f) for _, f in rs])]
    return csr_matrix((np.ones(len(ind), dtype=np.float32), ind, ptr), shape=(len(rs), DIM))


def fit(m, b, c):
    X = matrix(m + b)
    y = np.r_[np.ones(len(m)), np.zeros(len(b))]
    # clean programs weigh more: a false alarm costs more than a miss the other layers may still catch
    w = np.r_[np.ones(len(m)), np.full(len(b), len(m) / len(b) * 3)]
    return LogisticRegression(penalty="l1", C=c, solver="liblinear", max_iter=2000).fit(X, y, sample_weight=w)


head, *lines = open(SHIPPED).read().split("\n")
old = np.zeros(DIM)
for l in filter(None, lines):
    old[int(l.split()[0])] = float(l.split()[1])
old_bias, p = map(float, head.split())
clf = fit(mal_tr, ben_tr, 1.0)
coef, bias = (old + clf.coef_[0]) / 2, (old_bias + clf.intercept_[0]) / 2

for name, w, b, thr in (("shipped", old, old_bias, np.log(p / (1 - p))), ("new", coef, bias, None)):
    sb, sm = matrix(ben_te) @ w + b, matrix(mal_te) @ w + b
    thr = np.quantile(sb, 1 - FA) if thr is None else thr
    print(f"{name}: held-out new malware caught {(sm > thr).mean():.1%} at {(sb > thr).mean():.2%} false alarms on held-out clean programs")

# the threshold stays at 85%, where the app's text and its rule for UPX expect it; the bias moves instead
bias += np.log(0.85 / 0.15) - thr
nz = np.nonzero(np.abs(coef) > 1e-6)[0]
with open(OUT, "w", newline="\n") as f:
    f.write(f"{bias:.6f} 0.850000\n")
    for i in nz:
        f.write(f"{i} {coef[i]:.6f}\n")
print(f"{len(nz)} weights")
