# SPDX-License-Identifier: Apache-2.0
"""Measurement scratch (not shipped): the kernel's count of descriptors in
flight over unix sockets, per kernel user, against the sender's soft
RLIMIT_NOFILE. Runs itself in a user namespace whose root is a subordinate
ID no other run uses (kuid BASE+65535), so that its hoards count against
that ID alone and never against the VM user's other runs."""
import errno
import json
import os
import pwd
import resource
import socket
import subprocess
import sys
import threading
import time

NOFILE = resource.RLIMIT_NOFILE
FD_MAX = 253
NULL = os.open("/dev/null", os.O_RDONLY)
HELD = []  # every socket a hoarder made, kept open while it holds


def say(*a):
    print(*a, flush=True)


def child(fn):
    """fn() in a forked child; its JSON answer read back; the child then waits
    for its release (the returned function), holding what it holds."""
    r, w = os.pipe()
    rr, rw = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        os.close(rw)
        try:
            out = fn()
        except Exception as e:  # noqa
            out = {"error": repr(e)}
        os.write(w, (json.dumps(out) + "\n").encode())
        os.close(w)
        os.read(rr, 1)
        os._exit(0)
    os.close(w)
    os.close(rr)
    data = b""
    while not data.endswith(b"\n"):
        chunk = os.read(r, 65536)
        if not chunk:
            break
        data += chunk
    os.close(r)

    def release():
        os.write(rw, b"x")
        os.close(rw)
        os.waitpid(pid, 0)

    return json.loads(data), release


def hoard(hard, threads=1, per=FD_MAX):
    resource.setrlimit(NOFILE, (hard, hard))
    sent = [0]
    errs = []
    lock = threading.Lock()
    kept = []
    barrier = threading.Barrier(threads)

    def pair():
        p = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        p[0].setblocking(False)
        with lock:
            kept.append(p)
            HELD.append(p)
        return p[0]

    firsts = [pair() for _ in range(threads)]

    def one(a):
        barrier.wait()
        while True:
            try:
                socket.send_fds(a, [b"x"], [NULL] * per)
            except BlockingIOError:
                try:
                    a = pair()
                except OSError as e:
                    with lock:
                        errs.append(e.errno)
                    return
                continue
            except OSError as e:
                with lock:
                    errs.append(e.errno)
                return
            with lock:
                sent[0] += per

    ts = [threading.Thread(target=one, args=(a,)) for a in firsts]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return {"sent": sent[0], "errnos": sorted(set(errs)), "pairs": len(kept),
            "uid": os.getuid(), "limits": resource.getrlimit(NOFILE)}


def probe(soft):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    h = resource.getrlimit(NOFILE)[1]
    resource.setrlimit(NOFILE, (soft, h))
    try:
        socket.send_fds(a, [b"x"], [NULL])
        return 0
    except OSError as e:
        return e.errno


def probe_in_child(soft):
    out, rel = child(lambda: {"errno": probe(soft)})
    rel()
    return out["errno"]


def count():
    """The smallest soft limit at which a sender of one descriptor is let
    through: the count of this kernel user's descriptors in flight (the
    kernel refuses where count > soft)."""
    lo, hi = 0, 1 << 20
    if probe_in_child(lo) == 0:
        return 0
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if probe_in_child(mid) == 0:
            hi = mid
        else:
            lo = mid
    return hi


def nested_same_id(fn):
    """fn() in a user namespace of its own that maps its root to this
    process's own ID: the same kernel user."""
    def run():
        step = "unshare"
        try:
            outer = os.getuid()
            os.unshare(os.CLONE_NEWUSER)
            step = "setgroups"
            with open("/proc/self/setgroups", "w") as f:
                f.write("deny")
            step = "uid_map"
            with open("/proc/self/uid_map", "w") as f:
                f.write("1000 %d 1" % outer)
        except OSError as e:
            return {"error": "%s: %r" % (step, e)}
        out = fn()
        out["kernel uid seen as"] = os.getuid()
        out["uid_map"] = open("/proc/self/uid_map").read().split()
        return out
    return run


def as_uid(uid, fn):
    def run():
        os.setuid(uid)
        return fn()
    return run


def inside():
    import ctypes
    os.setgid(0)
    os.setuid(0)
    # a change of IDs leaves a process undumpable, and its /proc files root's
    ctypes.CDLL(None, use_errno=True).prctl(4, 1, 0, 0, 0)
    say("inside: uid", os.getuid(), "uid_map", open("/proc/self/uid_map").read().split(),
        "limits", resource.getrlimit(NOFILE))
    say("A baseline count", count())
    if sys.argv[1:] == ["G"]:
        # The sender (uid 0) writes into a socket whose reading end only another user (uid 1) holds.
        def holder():
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            HELD.append((a, b))
            r, w = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r)
                a.close()
                os.setuid(1)
                os.write(w, b"r")
                time.sleep(3600)
                os._exit(0)
            os.close(w)
            os.read(r, 1)
            b.close()
            a.setblocking(False)
            sent = 0
            try:
                while sent < 2000:
                    socket.send_fds(a, [b"x"], [NULL] * FD_MAX)
                    sent += FD_MAX
            except OSError as e:
                return {"sent": sent, "stopped": e.errno, "reader": pid}
            return {"sent": sent, "reader": pid}
        out, rel = child(holder)
        say("G sender uid 0 into a socket only uid 1 reads (and never does): %s; count of uid 0 %d" % (out, count()))
        say("   uid 1 sender at soft 0: errno %d" % child(as_uid(1, lambda: {"e": probe(0)}))[0]["e"])
        os.kill(out["reader"], 9)
        rel()
        say("   released: count %d" % count())
        return
    if sys.argv[1:] == ["E"]:
        out, rel = child(nested_same_id(lambda: hoard(1024)))
        say("E hoarder in a nested user namespace mapping its root to the same ID: %s; count seen outside %d" % (out, count()))
        say("   sender outside at soft 1024: errno %d; at soft 1277: errno %d" % (probe_in_child(1024), probe_in_child(1277)))
        rel()
        say("   released: count %d" % count())
        return
    for hard in (64, 1024, 16384):
        out, rel = child(lambda: hoard(hard))
        c = count()
        say("B one hoarder at hard %d: %s; count %d (bound hard+253 = %d)" % (hard, out, c, hard + FD_MAX))
        out2, rel2 = child(lambda: hoard(hard))
        say("C a second hoarder at the same hard %d: %s; count %d" % (hard, out2, count()))
        out3, rel3 = child(lambda: hoard(hard // 2))
        say("C' a third at half that hard: %s; count %d" % (out3, count()))
        # a sender at a soft limit above the bound goes on; one at the hoarder's own is refused
        say("   sender at soft %d: errno %d; at soft %d: errno %d" % (
            hard + FD_MAX, probe_in_child(hard + FD_MAX), hard, probe_in_child(hard)))
        for r in (rel3, rel2, rel):
            r()
        say("   released: count %d" % count())
    for threads in (1, 8, 64, 256, 1024):
        out, rel = child(lambda: hoard(4096, threads=threads))
        c = count()
        say("D racing hoarder hard 4096, %d threads: %s; count %d (over hard+253 by %d)" % (
            threads, out, c, c - (4096 + FD_MAX)))
        rel()
    out, rel = child(nested_same_id(lambda: hoard(1024)))
    say("E hoarder in a nested user namespace mapping its root to the same ID: %s; count seen outside %d" % (out, count()))
    rel()
    out, rel = child(as_uid(1, lambda: hoard(1024)))
    say("F hoarder as another kernel user (namespace uid 1): %s; count seen by uid 0: %d" % (out, count()))
    rel()
    out, rel = child(lambda: hoard(4096))
    caps = open("/proc/self/status").read().split("CapEff:")[1].split()[0]
    say("H namespace root (CapEff %s in its namespace) at soft 0 while %d in flight: errno %d" % (
        caps, count(), probe_in_child(0)))
    rel()


def main():
    base_line = [l for l in open("/etc/subuid") if l.startswith(os.environ.get("USER", pwd.getpwuid(os.getuid()).pw_name) + ":")]
    say("uname", os.uname().release, "uid", os.getuid(), "subuid", base_line, "limits", resource.getrlimit(NOFILE))
    start, n = (int(x) for x in base_line[0].strip().split(":")[1:3])
    top = start + n - 1
    r, w = os.pipe()
    ur, uw = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w)
        os.close(ur)
        os.unshare(os.CLONE_NEWUSER)
        os.write(uw, b"u")
        os.read(r, 1)
        inside()
        os._exit(0)
    os.close(r)
    os.close(uw)
    os.read(ur, 1)
    subprocess.run(["/usr/bin/newuidmap", str(pid), "0", str(top), "1", "1", str(top - 1), "1"], check=True)
    g = [l for l in open("/etc/subgid") if l.startswith(os.environ.get("USER", pwd.getpwuid(os.getuid()).pw_name) + ":")][0]
    gs, gn = (int(x) for x in g.strip().split(":")[1:3])
    subprocess.run(["/usr/bin/newgidmap", str(pid), "0", str(gs + gn - 1), "1"], check=True)
    say("mapped namespace root to kuid", top, "and uid 1 to", top - 1)
    os.write(w, b"x")
    _, status = os.waitpid(pid, 0)
    say("exit status", status)


main()
