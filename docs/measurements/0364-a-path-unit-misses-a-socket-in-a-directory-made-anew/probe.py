# SPDX-License-Identifier: Apache-2.0
"""Does a PathExists= path unit see a socket in a directory made anew while
something still holds the old directory?  One round models the logout: the
socket made, the unit triggered; the socket unlinked and the triggered unit
stopped (the unit waits, watching the directory); the directory removed and
made anew, the socket bound in the new one; then up to BOUND seconds for the
unit to be triggered again.  The breaker: a process whose working directory
is the old directory, held from before the removal."""
import os, socket, subprocess, sys, time, shutil, uuid

BOUND = 8.0
ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 10
base = os.path.join(os.environ["XDG_RUNTIME_DIR"], "slprobe-" + uuid.uuid4().hex[:8])
os.mkdir(base)
d = os.path.join(base, "rt")
sock = os.path.join(d, "wayland-1")

def ctl(*a):
    return subprocess.run(["systemctl", "--user", *a], capture_output=True, text=True)

def active(unit):
    return ctl("is-active", unit).stdout.strip() == "active"

def wait_active(unit, bound):
    t = time.monotonic()
    while time.monotonic() - t < bound:
        if active(unit):
            return time.monotonic() - t
        time.sleep(0.02)
    return None

def bind():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(sock)
    s.listen()
    return s

def manager():
    cg = open("/proc/self/cgroup").read().strip().split("::", 1)[1]
    top = cg.split(".service/")[0] + ".service"
    while not top.rsplit("/", 1)[1].startswith("user@"):
        top = top.rsplit("/", 1)[0]
    return open(f"/sys/fs/cgroup{top}/init.scope/cgroup.procs").read().split()[0]

MANAGER = manager()

def watches(inodes):
    """The manager's inotify watches on any of `inodes` (name -> inode)."""
    by = {format(v, "x"): k for k, v in inodes.items()}
    out = []
    try:
        fds = os.listdir(f"/proc/{MANAGER}/fdinfo")
    except OSError as e:
        return [f"unreadable:{e.errno}"]
    for fd in fds:
        try:
            text = open(f"/proc/{MANAGER}/fdinfo/{fd}").read()
        except OSError:
            continue
        for line in text.splitlines():
            if line.startswith("inotify "):
                f = dict(x.split(":", 1) for x in line.split()[1:])
                if f["ino"] in by:
                    out.append(f"{by[f['ino']]}:mask={f['mask']}")
    return sorted(out)

results = {}
for mode in ("plain", "held"):
    fired = 0
    for n in range(ROUNDS):
        unit = f"slprobe-{uuid.uuid4().hex[:8]}"
        os.mkdir(d)
        s = bind()
        r = subprocess.run(["systemd-run", "--user", "--quiet", f"--unit={unit}",
                            f"--path-property=PathExists={sock}",
                            "-p", "Type=oneshot", "-p", "RemainAfterExit=yes", "/bin/true"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("systemd-run failed", r.stderr); sys.exit(2)
        first = wait_active(unit + ".service", BOUND)
        holder = None
        if mode == "held":
            holder = subprocess.Popen(["sleep", "600"], cwd=d)
        # the compositor's end: its socket unlinked, then the target stopped
        s.close(); os.unlink(sock)
        ctl("stop", unit + ".service")
        time.sleep(0.3)
        st = ctl("show", "-p", "ActiveState", "-p", "SubState", unit + ".path").stdout.split()
        old = os.stat(d).st_ino
        parent = os.stat(base).st_ino
        before = watches({"parent": parent, "old": old})
        # the unit's runtime directory removed, and made anew 0.35 s on
        shutil.rmtree(d)
        time.sleep(0.35)
        os.mkdir(d)
        time.sleep(0.25)
        s = bind()
        again = wait_active(unit + ".service", BOUND)
        after = watches({"parent": parent, "old": old, "new": os.stat(d).st_ino})
        later = None
        if holder is not None:
            holder.kill(); holder.wait()
            if again is None:
                later = wait_active(unit + ".service", BOUND)
        ok = again is not None
        fired += ok
        print(f"{'PASS' if ok else 'FAIL'} mode={mode} round={n} first={first} path-before={st} watched-before={before} watched-after={after} "
              f"again={again} after-holder-released={later}", flush=True)
        ctl("stop", unit + ".path", unit + ".service")
        s.close(); shutil.rmtree(d)
    results[mode] = fired
print(f"RESULT plain {results['plain']}/{ROUNDS} fired, held {results['held']}/{ROUNDS} fired")
os.rmdir(base)
