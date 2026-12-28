"""Trains Spinykit's model for Java programs (jar) or Python scripts (py), which have too few samples for a separate tuning
part, from feature files (numbers only), and writes <kind>_model.bin.
Malware from before `split day` trains it, later malware measures it. Every clean file is also judged by a model that
never saw its package (8 rounds): the limit has to lie above all of those scores. The shipped model learns from all clean files.
The scratch dir holds <kind>_malware.tsv (day MM-DD, name, features) and <kind>_clean.tsv (path, features); the features are
what the tests `jar_features_out` and `script_features_out` print.
usage: python -P train_rounds.py <scratch dir> <jar|py> <out .bin> <split day, MM-DD> [limit, default 1]"""
import hashlib, os, re, sys
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

S, KIND, OUT, SPLIT = sys.argv[1:5]
LIMIT = float(sys.argv[5]) if len(sys.argv) > 5 else 1.0
DIM = 1 << 18


def numbers(text):
    return np.array(text.split(","), dtype=np.int32)


def package(path):
    path = path.lower().replace("\\", "/")
    if KIND == "jar":  # gson-2.11.0.jar and gson-2.8.9.jar are one package
        name = re.split(r"[-_]?\d", os.path.basename(path))[0]
    else:  # a library in site-packages or in Python itself, else the first folders
        found = re.search(r"/(?:site-packages|dist-packages|lib/python[\d.]*|python[\d.]*/lib)/(?!site-packages)([^/]+)", path)
        name = found[1].removesuffix(".py") if found else "/".join(path.split("/")[:6])
    return hashlib.md5(name.encode()).digest()[0]


def lines(name):
    return (l.rstrip("\n").split("\t") for l in open(os.path.join(S, name), encoding="utf-8", errors="replace"))


mal = list({n: (d, n, numbers(f)) for d, n, f in lines(KIND + "_malware.tsv")}.values())
clean = list({f: (package(p), p, numbers(f)) for p, f in lines(KIND + "_clean.tsv") if f}.values())


def matrix(rows):
    n = [len(r[2]) for r in rows]
    return csr_matrix((np.repeat(1 / np.sqrt(n), n), np.concatenate([r[2] for r in rows]), np.r_[0, np.cumsum(n)]), shape=(len(rows), DIM))


def fit(bad, good):
    # clean programs weigh more: a false alarm costs more than a miss the other layers may still catch
    weight = np.r_[np.ones(len(bad)), np.full(len(good), len(bad) / len(good) * 3)]
    return LogisticRegression(C=300, solver="liblinear", max_iter=3000).fit(
        matrix(bad + good), np.r_[np.ones(len(bad)), np.zeros(len(good))], sample_weight=weight)


old, new = [r for r in mal if r[0] < SPLIT], [r for r in mal if r[0] >= SPLIT]
scores, caught = [], []
for turn in range(8):
    clf = fit(old, [r for r in clean if r[0] % 8 != turn])
    unseen = [r for r in clean if r[0] % 8 == turn]
    scores += zip(clf.decision_function(matrix(unseen)), [os.path.basename(r[1]) for r in unseen])
    caught.append(int((clf.decision_function(matrix(new)) > LIMIT).sum()))
print("highest clean:", [(round(float(s), 1), n) for s, n in sorted(scores, reverse=True)[:5]])
print(f"new malware caught {min(caught)}-{max(caught)}/{len(new)}; false alarms {sum(s > LIMIT for s, _ in scores)}/{len(scores)}")

clf = fit(old, clean)
scale = np.abs(clf.coef_[0]).max() / 127
w = np.round(clf.coef_[0] / scale).astype(np.int8)
# rounding must not move the limit: the bias is what lines up the rounded scores with the exact ones
rows = matrix(new + clean)
exact, rounded = clf.decision_function(rows), rows @ (w * scale)
bias = np.median(exact - rounded) - LIMIT
hit = rounded + bias > 0
print(f"shipped: {hit[:len(new)].sum()}/{len(new)} new malware, {hit[len(new):].sum()}/{len(clean)} clean")
open(OUT, "wb").write(np.array([bias, scale], dtype="<f4").tobytes() + w.tobytes())
