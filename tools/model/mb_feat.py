"""Model training data: Windows programs from MalwareBazaar, downloaded and decrypted in memory, piped to Spinykit's
`features_from_stdin` test. Only feature numbers are written (malware_feat.tsv: sha256, family, first_seen, features).
Nothing is written to disk and nothing is run.
usage: python -I mb_feat.py <scratch dir> <per family> <rust dir>"""
import concurrent.futures, csv, hashlib, json, os, struct, subprocess, sys, threading
sys.path.insert(0, sys.argv[1])
from mb_lib import KEY, unzip_aes

S, PER, RUST = sys.argv[1], int(sys.argv[2]), sys.argv[3]
FAMILIES = ["AgentTesla", "Formbook", "RemcosRAT", "AsyncRAT", "LummaStealer", "RedLineStealer", "Vidar", "SnakeKeylogger",
            "XWorm", "QuasarRAT", "njrat", "DCRat", "Stealc", "Amadey", "SmokeLoader", "GuLoader", "ValleyRAT",
            "CobaltStrike", "Rhadamanthys", "PureLogsStealer", "MassLogger", "VIPKeylogger", "NanoCore", "Phorpiex",
            "Neshta", "QakBot", "IcedID", "Emotet", "BumbleBee", "Latrodectus", "HijackLoader", "MeduzaStealer",
            "Sliver", "Meterpreter", "Mimikatz", "CoinMiner", "Babadeda", "Socks5Systemz", "PrivateLoader", "Glupteba",
            "Gh0stRAT", "PlugX", "Pikabot", "DarkGate", "NetSupport", "Lokibot", "Ramnit", "Sality", "Expiro", "Virut"]
used = set(open(os.path.join(S, "used.txt")).read().split())
done = set()
out_path = os.path.join(S, "malware_feat.tsv")
if os.path.exists(out_path):
    done = {l.split("\t", 1)[0] for l in open(out_path)}


def api(q):
    r = subprocess.run(["curl", "-s", "--max-time", "120", "-H", "Auth-Key: " + KEY, "-d", q, "https://mb-api.abuse.ch/api/v1/"],
                       capture_output=True)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


pick = []
if os.environ.get("REDO"):  # the same samples again (features changed); their 2nd download today
    pick = [tuple(l.split("	")[:3]) for l in open(os.environ["REDO"])]
for fam in ([] if pick else FAMILIES):
    data = api(f"query=get_siginfo&signature={fam}&limit=1000").get("data")
    rows = [d for d in data if d["file_type"] in ("exe", "dll") and d["sha256_hash"] not in used | done] if isinstance(data, list) else []
    print(fam, len(rows), flush=True)
    pick += [(d["sha256_hash"], fam, d["first_seen"]) for d in rows[:PER]]
print("to fetch", len(pick), flush=True)

p = subprocess.Popen(["cargo", "test", "--release", "features_from_stdin", "--", "--ignored", "--nocapture"], cwd=RUST,
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
meta = {f"{sha}.exe": (sha, fam, seen) for sha, fam, seen in pick}
out = open(out_path, "a", encoding="utf-8")


def reader():
    for line in p.stdout:
        parts = line.decode("utf-8", "replace").rstrip("\r\n").split("\t")
        if parts[0] == "FEAT" and parts[1] in meta and parts[2]:
            out.write("\t".join(meta[parts[1]]) + "\t" + parts[2] + "\n")
            out.flush()


t = threading.Thread(target=reader, daemon=True)
t.start()
lock = threading.Lock()


def get(row):
    sha = row[0]
    r = subprocess.run(["curl", "-s", "--max-time", "180", "-H", "Auth-Key: " + KEY, "-d", f"query=get_file&sha256_hash={sha}",
                        "https://mb-api.abuse.ch/api/v1/"], capture_output=True)
    try:
        data = unzip_aes(r.stdout)
        assert hashlib.sha256(data).hexdigest() == sha
    except Exception:
        return 0
    name = f"{sha}.exe".encode()
    with lock:
        p.stdin.write(struct.pack("<I", len(name)) + name + struct.pack("<I", len(data)) + data)
        p.stdin.flush()
    with open(os.path.join(S, "used.txt"), "a") as u, lock:
        u.write(sha + "\n")
    return 1


with concurrent.futures.ThreadPoolExecutor(4) as ex:
    ok = 0
    for i, n in enumerate(ex.map(get, pick)):
        ok += n
        if i % 100 == 0:
            print(f"{i}/{len(pick)} fetched ok {ok}", flush=True)
p.stdin.close()
p.wait()
t.join(timeout=30)
print("done, ok", ok, flush=True)
