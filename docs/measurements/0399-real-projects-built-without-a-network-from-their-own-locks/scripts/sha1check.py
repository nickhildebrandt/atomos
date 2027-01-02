# SPDX-License-Identifier: Apache-2.0
"""For each sha1-only npm lock entry: does the registry's version document list a
sha512 integrity, and does that sha512 match the tarball whose sha1 the lock pins?
python3 -I sha1check.py <package-lock.json>"""
import base64, concurrent.futures as cf, hashlib, json, sys, urllib.parse, urllib.request
l = json.load(open(sys.argv[1]))["packages"]
ents = [(k.rsplit("node_modules/", 1)[-1], e) for k, e in l.items() if e.get("integrity", "").startswith("sha1-")]
def one(a):
    name, e = a
    doc = json.load(urllib.request.urlopen("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@") + "/" + e["version"], timeout=60))
    integ = doc["dist"].get("integrity", "")
    if not integ.startswith("sha512-"):
        return "registry has no sha512"
    data = urllib.request.urlopen(e["resolved"], timeout=60).read()
    if base64.b64encode(hashlib.sha1(data).digest()).decode() != e["integrity"][5:]:
        return "tarball sha1 differs from lock"
    ok = base64.b64encode(hashlib.sha512(data).digest()).decode() == integ[7:]
    return "registry sha512 matches the sha1-pinned tarball" if ok else "registry sha512 differs"
from collections import Counter
with cf.ThreadPoolExecutor(32) as ex:
    print("SHA1CHECK", len(ents), Counter(ex.map(one, ents)))
