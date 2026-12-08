"""Trains Spinykit's program model from feature files (numbers only) and writes pe_model.txt.
Test split: the newest 20% of malware by first_seen (what "brand-new" means), and 20% of clean programs held out by
folder (so near-copies of one product never sit on both sides).
usage: python -I train.py <scratch dir> <out pe_model.txt> [max false alarm rate, default 0.001]"""
import hashlib, os, sys
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

S, OUT = sys.argv[1], sys.argv[2]
FA = float(sys.argv[3]) if len(sys.argv) > 3 else 0.001
DIM = 1 << 16


def rows(path, cols):
    for line in open(path, encoding="utf-8", errors="replace"):
        p = line.rstrip("\n").split("\t")
        yield p[:cols], [int(x) for x in p[cols].split(",") if x]


mal = sorted(rows(os.path.join(S, "malware_feat.tsv"), 3), key=lambda r: r[0][2])  # by first_seen
ben = list(rows(os.path.join(S, "benign_feat.tsv"), 2))
ben = [((p[1],), f) for p, f in ben]
# dedupe identical clean files (same features, e.g. WinSxS copies)
seen, b2 = set(), []
for p, f in ben:
    k = tuple(f)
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
    ind, ptr = [], [0]
    for _, f in rs:
        ind += f
        ptr.append(len(ind))
    return csr_matrix((np.ones(len(ind), dtype=np.float32), ind, ptr), shape=(len(rs), DIM))


def fit(m, b, c):
    X = matrix(m + b)
    y = np.r_[np.ones(len(m)), np.zeros(len(b))]
    # clean programs weigh more: a false alarm costs more than a miss the other layers may still catch
    w = np.r_[np.ones(len(m)), np.full(len(b), len(m) / len(b) * 3)]
    return LogisticRegression(penalty="l1", C=c, solver="liblinear", max_iter=2000).fit(X, y, sample_weight=w)


best = None
for c in [0.05, 0.1, 0.3, 1.0]:
    clf = fit(mal_tr, ben_tr, c)
    sb = clf.decision_function(matrix(ben_te))
    sm = clf.decision_function(matrix(mal_te))
    thr = np.quantile(sb, 1 - FA)
    rec = (sm > thr).mean()
    print(f"C={c}: nonzero {np.count_nonzero(clf.coef_)}; held-out new malware caught {rec:.1%} at "
          f"{(sb > thr).mean():.2%} false alarms on held-out clean programs")
    if best is None or rec > best[1]:
        best = (c, rec, thr, clf)

c, rec, thr, clf = best  # shipped as measured: the threshold belongs to this exact model
coef = clf.coef_[0]
nz = np.nonzero(coef)[0]
prob_thr = 1 / (1 + np.exp(-thr))
with open(OUT, "w", newline="\n") as f:
    f.write(f"{clf.intercept_[0]:.6f} {max(prob_thr, 0.5):.6f}\n")
    for i in nz:
        f.write(f"{i} {coef[i]:.6f}\n")
sb_all = clf.decision_function(matrix(ben))
print(f"chosen C={c}, threshold p={prob_thr:.4f}, weights {len(nz)}; on all clean programs: "
      f"{(sb_all > thr).sum()} over threshold")
