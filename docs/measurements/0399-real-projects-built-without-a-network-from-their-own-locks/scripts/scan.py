# SPDX-License-Identifier: Apache-2.0
"""Quick scan of a cloned candidate's lock. python3 -I scan.py <eco> <lock>"""
import json, sys, tomllib
eco, lock = sys.argv[1:3]
if eco == "npm":
    d = json.load(open(lock)); pk = d.get("packages", {})
    s = [k.rsplit("node_modules/",1)[-1] for k, e in pk.items() if e.get("hasInstallScript")]
    git = [e.get("resolved") for e in pk.values() if str(e.get("resolved","")).startswith(("git", "github"))]
    sha1 = [k for k, e in pk.items() if k and e.get("integrity","").startswith("sha1-")]
    print(f"v{d.get('lockfileVersion')} entries={len(pk)-1} scripts={s} git={len(git)} sha1={len(sha1)}")
elif eco in ("uv", "cargo"):
    d = tomllib.load(open(lock, "rb")); ps = d.get("package", [])
    if eco == "uv":
        sd = [p["name"] for p in ps if "sdist" in p and not p.get("wheels")]
        git = [p["name"] for p in ps if "git" in p.get("source", {})]
        print(f"entries={len(ps)} sdist_only={sd} git={git} requires-python={d.get('requires-python')}")
    else:
        git = [p["name"] + " " + p["source"] for p in ps if p.get("source", "").startswith("git+")]
        print(f"entries={len(ps)} git={git}")
else:
    print("go.sum lines", sum(1 for _ in open(lock)))
