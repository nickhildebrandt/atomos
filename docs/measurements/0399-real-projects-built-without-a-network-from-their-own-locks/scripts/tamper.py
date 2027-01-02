# SPDX-License-Identifier: Apache-2.0
"""Tamper trials. python3 -I tamper.py zip <go module zip>  |  crate <vendored crate dir> <mode>"""
import json, os, sys, zipfile
if sys.argv[1] == "zip":
    p = sys.argv[2]; z = zipfile.ZipFile(p); items = [(i, z.read(i.filename)) for i in z.infolist()]; z.close()
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as o:
        done = False
        for i, data in items:
            if not done and i.filename.endswith(".go"):
                data += b"\n// tampered\n"; done = True; print("tampered", i.filename)
            o.writestr(i, data)
elif sys.argv[1] == "crate":
    d, mode = sys.argv[2:4]
    if mode == "package":
        f = os.path.join(d, ".cargo-checksum.json"); j = json.load(open(f)); j["package"] = "0" * 64; json.dump(j, open(f, "w")); print("package checksum changed")
    else:
        f = os.path.join(d, "src", "lib.rs"); open(f, "a").write("\n// tampered\n"); print("appended to", f)
if sys.argv[1] == "addfile":
    with zipfile.ZipFile(sys.argv[2], "a") as o:
        o.writestr("werkzeug/tampered.py", "X = 1\n"); print("added werkzeug/tampered.py (valid zip)")
