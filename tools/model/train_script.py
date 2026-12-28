"""Trains Spinykit's two script models (JavaScript, PowerShell) from feature files (numbers only) and writes script_model.bin.
Malware is split by day: train on the days before `val from`, set the threshold on the days up to `exam from`, and with
--exam measure once on the days after it. Clean scripts are split by package, so copies of one library never sit on two sides.
The scratch dir holds what the test `script_features_out` prints: malware.tsv (day, name, rule hits, features), clean.tsv
(FEAT, path, rule hits, features) and groups.tsv (path, package).
hard.txt there names packages that gave false alarms: they go to the training part, unless they belong to the test part.
usage: python -P train_script.py <scratch dir> <out script_model.bin> <val from, MM-DD> <exam from, MM-DD> [--exam]"""
import hashlib, os, sys
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

S, OUT, VAL, EXAM = sys.argv[1:5]
DIM = 1 << 18
TYPES = {"js": "js", "jse": "js", "ps1": "ps1"}


def lines(name):
    for l in open(os.path.join(S, name), encoding="utf-8", errors="replace"):
        yield l.rstrip("\n").split("\t")


def numbers(text):
    return np.array(text.split(","), dtype=np.int32)


def side(group):
    n = hashlib.md5(group.encode()).digest()[0]
    return "test" if n < 50 else "val" if n < 100 and group not in hard else "train"


hard = set(open(os.path.join(S, "hard.txt"), encoding="utf-8").read().splitlines())
# each row: (day or side, type, caught by the rules, features, name)
mal = [(d, TYPES[n.rsplit(".", 1)[1]], int(r) > 0, numbers(f), n) for d, n, r, f in lines("malware.tsv") if n.rsplit(".", 1)[1] in TYPES]
groups = dict(lines("groups.tsv"))
clean = {}
for p in lines("clean.tsv"):
    if len(p) == 4 and p[0].endswith("FEAT") and p[1] in groups:
        clean.setdefault(p[3], (side(groups[p[1]]), p[1].rsplit(".", 1)[1].lower(), False, numbers(p[3]), p[1]))
clean = list(clean.values())


def matrix(rows):
    n = [len(r[3]) for r in rows]
    # every script counts the same however long it is
    return csr_matrix((np.repeat(1 / np.sqrt(n), n), np.concatenate([r[3] for r in rows]), np.r_[0, np.cumsum(n)]), shape=(len(rows), DIM))


m = {"train": [r for r in mal if r[0] < VAL], "val": [r for r in mal if VAL <= r[0] < EXAM], "test": [r for r in mal if r[0] >= EXAM]}
c = {k: [r for r in clean if r[0] == k] for k in m}
print({k: (len(m[k]), len(c[k])) for k in m}, "(malware, clean)")
out = b""
for t in ("js", "ps1"):
    a, b = ([r for r in part["train"] if r[1] == t] for part in (m, c))
    # clean scripts weigh more: a false alarm costs more than a miss the other layers may still catch
    weight = np.r_[np.ones(len(a)), np.full(len(b), len(a) / len(b) * 3)]
    clf = LogisticRegression(C=300, solver="liblinear", max_iter=3000).fit(
        matrix(a + b), np.r_[np.ones(len(a)), np.zeros(len(b))], sample_weight=weight)
    scale = np.abs(clf.coef_[0]).max() / 127
    w = np.round(clf.coef_[0] / scale).astype(np.int8)
    good = [r for r in c["val"] if r[1] == t]
    s = matrix(good) @ (w * scale)
    print(t, "highest clean:", [(round(s[i], 1), good[i][4][-90:]) for i in np.argsort(-s)[:5]])
    bias = -s.max() - 1.25  # above every clean script of the middle part, with room for the ones it never saw
    for k in ["val"] + ["test"] * ("--exam" in sys.argv):
        rows = [r for r in m[k] if r[1] == t]
        hit, rules = matrix(rows) @ (w * scale) + bias > 0, np.array([r[2] for r in rows])
        good = [r for r in c[k] if r[1] == t]
        wrong = matrix(good) @ (w * scale) + bias > 0
        print(f"{k} {t}: rules {rules.sum()}/{len(rows)}, model {hit.sum()}, together {(hit | rules).sum()}; false alarms {wrong.sum()}/{len(good)}",
              [r[4] for r, x in zip(good, wrong) if x][:8])
    out += np.array([bias, scale], dtype="<f4").tobytes() + w.tobytes()
open(OUT, "wb").write(out)
