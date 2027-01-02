# SPDX-License-Identifier: Apache-2.0
"""Fetch Node.js LTS, uv and Go as the vendors' release archives, each checked
against the vendor's published SHA-256, into <root>/tools. Run with python3 -I."""
import hashlib, json, os, re, sys, tarfile, urllib.request

root = sys.argv[1]
tools = os.path.join(root, "tools")
os.makedirs(tools, exist_ok=True)
UA = {"User-Agent": "lab-fetch/1"}


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def fetch_checked(url, sha, name):
    d = os.path.join(tools, "dl-" + name)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, url.rsplit("/", 1)[1])
    if not os.path.exists(path):
        data = get(url)
        open(path, "wb").write(data)
    got = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if got != sha:
        sys.exit(f"{name}: sha256 mismatch {got} != {sha}")
    print(f"TOOL {name} {url} sha256={sha}")
    return path


def unpack(path, dest):
    if os.path.isdir(dest):
        return
    os.makedirs(dest)
    with tarfile.open(path) as t:
        t.extractall(dest, filter="tar")


# Node.js: newest release of the newest LTS line (24 if LTS).
idx = json.loads(get("https://nodejs.org/dist/index.json"))
lts = [r for r in idx if r["lts"]]
node = lts[0]["version"]
sums = get(f"https://nodejs.org/dist/{node}/SHASUMS256.txt").decode()
fn = f"node-{node}-linux-x64.tar.xz"
sha = [l.split()[0] for l in sums.splitlines() if l.endswith("  " + fn)][0]
p = fetch_checked(f"https://nodejs.org/dist/{node}/{fn}", sha, "node")
unpack(p, os.path.join(tools, "node"))

# uv: latest GitHub release.
rel = json.loads(get("https://api.github.com/repos/astral-sh/uv/releases/latest"))
tag = rel["tag_name"]
base = f"https://github.com/astral-sh/uv/releases/download/{tag}/uv-x86_64-unknown-linux-gnu.tar.gz"
sha = get(base + ".sha256").decode().split()[0]
p = fetch_checked(base, sha, "uv")
unpack(p, os.path.join(tools, "uv"))

# Go: newest stable from go.dev's JSON.
dl = json.loads(get("https://go.dev/dl/?mode=json"))
g = [r for r in dl if r["stable"]][0]
f = [f for f in g["files"] if f["os"] == "linux" and f["arch"] == "amd64" and f["kind"] == "archive"][0]
p = fetch_checked("https://go.dev/dl/" + f["filename"], f["sha256"], "go")
unpack(p, os.path.join(tools, "go"))
print("TOOLS-OK", node, tag, g["version"])
