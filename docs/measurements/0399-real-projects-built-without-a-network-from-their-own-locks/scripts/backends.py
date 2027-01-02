# SPDX-License-Identifier: Apache-2.0
"""Fetch a py3 wheel of each named build backend from PyPI's JSON API, checked
against the sha256 PyPI lists (NOT pinned by any uv.lock). Spec: name or name<N
(newest release whose major is below N). python3 -I."""
import hashlib, json, os, re, sys, urllib.request
out = sys.argv[1]; os.makedirs(out, exist_ok=True)
for spec in sys.argv[2:]:
    name, _, below = spec.partition("<")
    d = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=60))
    if below:
        vs = [v for v in d["releases"] if re.fullmatch(r"[0-9.]+", v) and int(v.split(".")[0]) < int(below)]
        v = max(vs, key=lambda v: tuple(int(x) for x in v.split(".")))
        files = d["releases"][v]
    else:
        files = d["urls"]
    w = [u for u in files if u["packagetype"] == "bdist_wheel" and u["filename"].endswith("-none-any.whl")][0]
    data = urllib.request.urlopen(w["url"], timeout=120).read()
    assert hashlib.sha256(data).hexdigest() == w["digests"]["sha256"]
    open(os.path.join(out, w["filename"]), "wb").write(data)
    print("BACKEND", w["filename"], w["digests"]["sha256"])
