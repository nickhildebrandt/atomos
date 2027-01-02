# SPDX-License-Identifier: Apache-2.0
"""Measurement scratch (not shipped): the descriptor limits Chromium sets for
itself and the descriptors its processes hold, started under a given hard
limit. Only this run's own process tree is read."""
import os
import shutil
import resource
import subprocess
import sys
import tempfile
import time

PAGE = "data:text/html," + "".join(
    "<iframe src='data:text/html,<canvas id=c></canvas><script>c.getContext(\"webgl\")</script>frame%d'></iframe>" % i
    for i in range(24))


def tree(pid):
    out = [pid]
    try:
        for tid in os.listdir("/proc/%d/task" % pid):
            with open("/proc/%d/task/%s/children" % (pid, tid)) as f:
                for c in f.read().split():
                    out += tree(int(c))
    except OSError:
        pass
    return out


def row(pid):
    try:
        comm = open("/proc/%d/comm" % pid).read().strip()
        cmd = open("/proc/%d/cmdline" % pid, "rb").read().split(b"\0")
        kind = next((a.decode() for a in cmd if a.startswith(b"--type=")), "--type=browser")
        lim = [l for l in open("/proc/%d/limits" % pid) if l.startswith("Max open files")][0].split()[3:5]
        fds = len(os.listdir("/proc/%d/fd" % pid))
        return "%7d %-16s %-28s soft %-8s hard %-8s open %d" % (pid, comm, kind, lim[0], lim[1], fds)
    except OSError as e:
        return "%7d gone %s" % (pid, e)


for hard in (int(a) for a in sys.argv[1:]):
    d = tempfile.mkdtemp(dir=os.environ.get("TMPDIR", "/var/tmp"))

    def limit():
        resource.setrlimit(resource.RLIMIT_NOFILE, (1024, hard))

    p = subprocess.Popen(
        ["/usr/bin/chromium", "--headless=new", "--user-data-dir=" + d,
         "--remote-debugging-port=0", "--no-first-run", PAGE],
        preexec_fn=limit, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    peak = {}
    for _ in range(20):
        time.sleep(1)
        for q in tree(p.pid):
            try:
                n = len(os.listdir("/proc/%d/fd" % q))
            except OSError:
                continue
            peak[q] = max(peak.get(q, 0), n)
    print("== started under 1024:%d" % hard, flush=True)
    for q in tree(p.pid):
        print(row(q), " peak open %d" % peak.get(q, 0), flush=True)
    print("   total open, peak per process summed: %d" % sum(peak.values()), flush=True)
    p.terminate()
    try:
        _, err = p.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        _, err = p.communicate()
    tail = err.decode(errors="replace").strip().splitlines()[-5:]
    print("   exit", p.returncode, "stderr tail:", tail, flush=True)
    shutil.rmtree(d, ignore_errors=True)
