# SPDX-License-Identifier: Apache-2.0
set -u; M=$PWD/target/e-renames.load; touch "$M"
for i in $(seq $(( $(nproc) * 3 ))); do ( while [ -e "$M" ]; do timeout 5 yes > /dev/null; done ) & done
echo "== load: $(( $(nproc) * 3 )) yes"
R=$PWD/target/e-renames; rm -rf "$R"; mkdir -p "$R"
echo "host $(hostname) fs $(findmnt -no FSTYPE -T "$R") loadavg $(cat /proc/loadavg)"
for n in 1 26 26; do rm -rf "$R/$n"; mkdir "$R/$n"; python3 -I - "$R/$n" $n 3000 <<'PY'
# Cross-directory renames (lock_rename takes the file system's one
# s_vfs_rename_mutex), same-directory renames, and link+unlink, each by N
# processes at once on one file system: per process, the wall time of
# moving FILES files.
import os, sys, time, multiprocessing as mp
root, n, files = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def one(args):
    mode, i = args
    d = os.path.join(root, f"{mode}-{i}"); a, b = d + "/a", d + "/b"
    os.makedirs(a); os.makedirs(b)
    for k in range(files):
        open(f"{a}/{k}", "w").close()
    t = time.monotonic()
    for k in range(files):
        if mode == "cross":
            os.rename(f"{a}/{k}", f"{b}/{k}")
        elif mode == "same":
            os.rename(f"{a}/{k}", f"{a}/{k}.moved")
        elif mode == "link":
            os.link(f"{a}/{k}", f"{b}/{k}"); os.unlink(f"{a}/{k}")
        else:
            os.link(f"{a}/{k}", f"{b}/.moving-{k}"); os.rename(f"{b}/.moving-{k}", f"{b}/{k}"); os.unlink(f"{a}/{k}")
    return time.monotonic() - t
for mode in ("cross", "same", "link", "across"):
    with mp.Pool(n) as pool:
        t = time.monotonic(); took = pool.map(one, [(mode, i) for i in range(n)]); w = time.monotonic() - t
    took.sort()
    print(f"{mode}: {n} processes x {files} files: median {took[n//2]:.2f} s, slowest {took[-1]:.2f} s, alone-equivalent {sum(took)/n:.2f} s mean; load {open('/proc/loadavg').read().split()[0]}", flush=True)

PY
done
rm -rf "$R"
rm "$M"; wait; echo "load ended $(cat /proc/loadavg)"
