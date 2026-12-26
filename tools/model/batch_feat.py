"""Model training data from MalwareBazaar's hourly packages (its recommended way for bulk downloads): each package is
downloaded into memory, its Windows programs are decrypted there and piped to Spinykit's `features_from_stdin` test.
Only feature numbers are written (malware_feat.tsv: sha256, "batch", first seen, features). Nothing is written to disk
and nothing is run.
usage: python -I batch_feat.py <scratch dir> <GB to download> <rust dir> <newest package, e.g. 2026-12-25-11>"""
import io, os, re, struct, subprocess, sys, threading, time, zipfile

S, BUDGET, RUST, NEWEST = sys.argv[1], float(sys.argv[2]) * (1 << 30), sys.argv[3], sys.argv[4]
URL = "https://datalake.abuse.ch/malware-bazaar/hourly/"
out_path = os.path.join(S, "malware_feat.tsv")
done = {l.split("\t", 1)[0] for l in open(out_path)} if os.path.exists(out_path) else set()


def curl(url):
    return subprocess.run(["curl", "-sf", "--max-time", "900", url], capture_output=True).stdout


names = sorted(set(re.findall(rb"(\d{4}-\d\d-\d\d-\d\d)\.zip", curl(URL))), reverse=True)
names = [n.decode() for n in names if n.decode() <= NEWEST]
p = subprocess.Popen(["cargo", "test", "--release", "features_from_stdin", "--", "--ignored", "--nocapture"], cwd=RUST,
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
seen, wrote = {}, 0
out = open(out_path, "a", encoding="utf-8")


def reader():
    global wrote
    for line in p.stdout:
        f = line.decode("utf-8", "replace").rstrip("\r\n").split("\t")
        if f[0] == "FEAT" and f[1] in seen and f[2]:
            out.write(f"{f[1][:-4]}\tbatch\t{seen[f[1]]}\t{f[2]}\n")
            out.flush()
            wrote += 1


t = threading.Thread(target=reader, daemon=True)
t.start()
got, start = 0, time.time()
for n in names:
    if got > BUDGET:
        break
    head = subprocess.run(["curl", "-sfI", "--max-time", "60", f"{URL}{n}.zip"], capture_output=True).stdout.lower()
    size = int((re.findall(rb"content-length: (\d+)", head) or [0])[-1])
    if size > 130 << 20:  # kept in memory whole
        continue
    try:
        b = curl(f"{URL}{n}.zip")
        z = zipfile.ZipFile(io.BytesIO(b))
        z.setpassword(b"infected")
    except Exception as e:
        print(n, "skipped", type(e).__name__, flush=True)
        continue
    got += len(b)
    k = 0
    for i in z.infolist():
        sha = os.path.basename(i.filename).split(".")[0]
        if sha in done or not 1024 < i.file_size < 8 << 20:
            continue
        try:
            with z.open(i) as f:
                if f.read(2) != b"MZ":
                    continue
                data = b"MZ" + f.read()
        except Exception:
            continue
        done.add(sha)
        name = sha + ".exe"
        seen[name] = n
        p.stdin.write(struct.pack("<I", len(name)) + name.encode() + struct.pack("<I", len(data)) + data)
        p.stdin.flush()
        k += 1
    print(n, f"{len(b) >> 20} MB, {k} programs; so far {got >> 20} MB, {len(seen)} programs, {time.time() - start:.0f} s", flush=True)
p.stdin.close()
p.wait()
t.join(timeout=60)
print("done, feature rows", wrote, flush=True)
