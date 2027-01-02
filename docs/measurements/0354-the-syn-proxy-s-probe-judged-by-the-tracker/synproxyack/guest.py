# SPDX-License-Identifier: Apache-2.0
"""PID 1 of the synproxyack lab's QEMU guest: Debian's generic kernel, the
build VM's root read-only over virtiofs, a writable share `out`.

Runs the flood oracle of atomos-modules' tests/filtering.rs (the test binary
named on the kernel command line) `lab_runs` times, `lab_par` at once, each
run with a world address of its own (GATEWAY, 5.1.0.101 on), while kprobe
events trace the SYN proxy's path for every packet of a world client:
  synack   synproxy_send_client_synack  (the SYN the proxy answers, its options)
  ack      synproxy_recv_client_ack     (each ACK judged; recv_seq = seq+1 in the hook path)
  ackret   its verdict
  ck/ckret __cookie_v4_check and the MSS it decoded (0: refused)
  out      ip_local_out of a SYN from a world client (the server's SYN)
  rx       __netif_rx of a world client's packet or the router's answer to it
  drop     sk_skb_reason_drop of such a packet, with its reason
  tcp      tcp_v4_rcv of a world client's SYN (the listener hears it)
Everything goes to out/: trace.txt, runs/<n>.txt, guest.txt.
"""

import ctypes
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

OUT = "/run/out"
T = "/sys/kernel/tracing"
libc = ctypes.CDLL(None, use_errno=True)
log = None


def say(text):
    line = f"@@guest {time.monotonic():.6f} {text}"
    print(line, flush=True)
    if log:
        log.write(line + "\n")
        log.flush()


def mount(kind, path, source=None, data=None):
    if not os.path.isdir(path):
        os.makedirs(path)
    if libc.mount((source or kind).encode(), path.encode(), kind.encode(), 0,
                  data.encode() if data else None) != 0:
        raise OSError(ctypes.get_errno(), f"mount {kind} {path}")


def run(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if check and done.returncode != 0:
        raise SystemExit(f"{' '.join(argv)}: {done.returncode} {done.stderr.strip()}")
    return done.stdout + done.stderr


def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def offset(struct, field, btf="/sys/kernel/btf/vmlinux"):
    shown = run("/usr/bin/pahole", "-C", struct, btf)
    for line in shown.splitlines():
        m = re.search(r"[\s*](\w+)(?:\[\w*\])?;\s+/\*\s+(\d+)", line)
        if m and m.group(1) == field:
            return int(m.group(2))
    raise SystemExit(f"no {struct}.{field} in:\n{shown}")


def probes():
    data = offset("sk_buff", "data")
    dev = offset("sk_buff", "dev")
    ifindex = offset("net_device", "ifindex")
    say(f"offsets sk_buff.data={data} sk_buff.dev={dev} net_device.ifindex={ifindex}")
    # IP header at skb->data (D); the TCP header 20 bytes on (no IP options
    # in this lab: every sender is a plain stack or packets.py's 20 bytes).
    def ip(reg):
        D = f"+{data}({reg})"
        return (f"skb={reg}:x64 dev=+{ifindex}(+{dev}({reg})):s32 sa=+12({D}):u32 da=+16({D}):u32 "
                f"sa0=+12({D}):u8 da0=+16({D}):u8 sport=+20({D}):u16 dport=+22({D}):u16 "
                f"seq=+24({D}):u32 ack=+28({D}):u32 flags=+33({D}):u8 win=+34({D}):u16")
    tcp_rcv_d = f"+{data}(%di)"
    events = [
        ("synack", "p synproxy_send_client_synack",
         "sa=-8(%dx):u32 sa0=-8(%dx):u8 sport=+0(%dx):u16 seq=+4(%dx):u32 "
         "options=+0(%cx):u8 wscale=+1(%cx):u8 mss_option=+2(%cx):u16 mss_encode=+4(%cx):u16 "
         "tsval=+8(%cx):u32 tsecr=+12(%cx):u32 jiffies=@jiffies_64:u64",
         "sa0 == 5"),
        ("ack", "p synproxy_recv_client_ack",
         "sa=-8(%dx):u32 sport=+0(%dx):u16 seq=+4(%dx):u32 ack=+8(%dx):u32 flags=+13(%dx):u8 "
         "win=+14(%dx):u16 options=+0(%cx):u8 tsval=+8(%cx):u32 tsecr=+12(%cx):u32 "
         "recv_seq=%r8:u32 jiffies=@jiffies_64:u64", None),
        ("ackret", "r synproxy_recv_client_ack", "ret=$retval:u8", None),
        ("ck", "p __cookie_v4_check",
         "sa=+12(%di):u32 sport=+0(%si):u16 seq=+4(%si):u32 ack=+8(%si):u32", None),
        ("ckret", "r __cookie_v4_check", "mss=$retval:s32", None),
        ("out", "p ip_local_out", ip("%dx"), "sa0 == 5 && dport == 36895 && flags == 2"),
        ("rx", "p __netif_rx", ip("%di"),
         "(sa0 == 5 && dport == 36895) || (da0 == 5 && sport == 36895)"),
        ("drop", "p sk_skb_reason_drop", ip("%si") + " reason=%dx:u32",
         "(sa0 == 5 && dport == 36895) || (da0 == 5 && sport == 36895)"),
        ("tcp", "p tcp_v4_rcv",
         f"skb=%di:x64 sa=-8({tcp_rcv_d}):u32 sa0=-8({tcp_rcv_d}):u8 sport=+0({tcp_rcv_d}):u16 "
         f"dport=+2({tcp_rcv_d}):u16 seq=+4({tcp_rcv_d}):u32 ack=+8({tcp_rcv_d}):u32 "
         f"flags=+13({tcp_rcv_d}):u8",
         "sa0 == 5 && dport == 36895 && flags == 2"),
    ]
    both = "(sa0 == 5 && dport == 36895) || (da0 == 5 && sport == 36895)"
    events += [
        ("confret", "r __nf_conntrack_confirm", "ret=$retval:u32 " + ip("$arg1"),
         f"ret == 0 && (({both}))"),
        ("ctinret", "r nf_conntrack_in", "ret=$retval:u32 " + ip("$arg1"), f"ret == 0 && (({both}))"),
        ("clash", "p nf_ct_resolve_clash", ip("%di"), both),
        ("seqadj", "p nf_ct_seq_adjust", ip("%di") + " ct=%si:x64 ctinfo=%dx:u32", both),
        ("cookie", "r __cookie_v4_init_sequence",
         "cookie=$retval:u32 sa0=-8($arg2):u8 sa=-8($arg2):u32 sport=+0($arg2):u16 seq=+4($arg2):u32",
         "sa0 == 5"),
    ]
    made = []
    for name, kind, args, flt in events:
        step = "define"
        try:
            fd = os.open(f"{T}/kprobe_events", os.O_WRONLY | os.O_APPEND)
            try:
                os.write(fd, f"{kind[0]}:lab/{name} {kind[2:]} {args}\n".encode())
            finally:
                os.close(fd)
            if flt:
                step = "filter"
                write(f"{T}/events/lab/{name}/filter", flt)
            step = "enable"
            write(f"{T}/events/lab/{name}/enable", "1")
            made.append(name)
        except OSError as why:
            why = f"{step}: {why!r}"
            with open(f"{T}/error_log") as f:
                said = f.read()[-600:].replace("\n", " ")
            say(f"probe {name} NOT MADE: {why} {said}")
    say("probes made " + " ".join(made))
    say("probes " + " | ".join(f"{n}: {a} [{f}]" for n, _, a, f in events))
    # The reasons' names, as the tracepoint's format says them.
    with open(f"{T}/events/skb/kfree_skb/format") as f:
        write(f"{OUT}/kfree_skb.format", f.read())


def reader(stop):
    with open(f"{T}/trace_pipe", "rb", buffering=0) as pipe, open(f"{OUT}/trace.txt", "wb") as out:
        os.set_blocking(pipe.fileno(), False)
        while True:
            try:
                chunk = pipe.read(1 << 20)
            except BlockingIOError:
                chunk = None
            if chunk:
                out.write(chunk)
                continue
            if stop.is_set():
                break
            time.sleep(0.05)


def one(n, slot, binary, test):
    gateway = f"5.1.0.{101 + slot}"
    env = dict(os.environ, GATEWAY=gateway, RUST_BACKTRACE="1", PATH="/usr/sbin:/usr/bin:/sbin:/bin")
    began = time.monotonic()
    done = subprocess.run(["timeout", "600", binary, "--ignored", "--exact", "--nocapture",
                           "--test-threads=1", test],
                          capture_output=True, text=True, env=env)
    ended = time.monotonic()
    write(f"{OUT}/runs/{n:04}.txt",
          f"run {n} slot {slot} gateway {gateway} began {began:.6f} ended {ended:.6f} "
          f"exit {done.returncode}\n{done.stdout}{done.stderr}")
    return done.returncode


def main():
    global log
    for path, kind in (("/proc", "proc"), ("/sys", "sysfs"), ("/dev", "devtmpfs"),
                       ("/run", "tmpfs"), ("/tmp", "tmpfs")):
        mount(kind, path)
    fd = os.open("/dev/console", os.O_RDWR)
    for n in (0, 1, 2):
        os.dup2(fd, n)
    mount("tracefs", T)
    mount("virtiofs", OUT, source="out")
    os.makedirs(f"{OUT}/runs", exist_ok=True)
    log = open(f"{OUT}/guest.txt", "w")
    binary, test = os.environ["lab_bin"], os.environ["lab_test"]
    runs, par = int(os.environ["lab_runs"]), int(os.environ["lab_par"])
    mount("tmpfs", os.environ["lab_tmp"])
    run("/usr/sbin/ip", "link", "set", "lo", "up")
    say(f"kernel {os.uname().release} cpus {os.cpu_count()} runs {runs} par {par} test {test}")
    with open(f"/boot/config-{os.uname().release}") as f:
        say("config " + " ".join(l.strip() for l in f if l.startswith(("CONFIG_HZ=", "CONFIG_NF_SYNPROXY"))))
    for module in ("nf_conntrack", "nf_synproxy_core", "nft_synproxy", "nft_limit"):
        run("/usr/sbin/modprobe", module)
    for sysctl in ("net/core/netdev_max_backlog", "net/core/dev_weight", "net/core/netdev_budget"):
        with open(f"/proc/sys/{sysctl}") as f:
            say(f"sysctl {sysctl} {f.read().strip()}")
    say("synproxy_options " + run("/usr/bin/pahole", "-C", "synproxy_options",
                                  "--btf_base", "/sys/kernel/btf/vmlinux",
                                  "/sys/kernel/btf/nf_synproxy_core", check=False).replace("\n", " | "))
    if os.environ.get("lab_hashsize"):
        write("/sys/module/nf_conntrack/parameters/hashsize", os.environ["lab_hashsize"])
    for sysctl in ("net/netfilter/nf_conntrack_buckets", "net/netfilter/nf_conntrack_max",
                   "net/netfilter/nf_conntrack_tcp_timeout_time_wait"):
        with open(f"/proc/sys/{sysctl}") as f:
            say(f"sysctl {sysctl} {f.read().strip()}")
    write(f"{T}/trace_clock", "mono")
    write(f"{T}/buffer_size_kb", "65536")
    probes()
    stop = threading.Event()
    pipe = threading.Thread(target=reader, args=(stop,))
    pipe.start()
    write(f"{T}/tracing_on", "1")
    with open("/proc/net/softnet_stat") as f:
        write(f"{OUT}/softnet-before.txt", f.read())
    say("BEGIN")
    if os.environ.get("lab_mode") == "repro":
        done = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(__file__), "repro.py")],
                              capture_output=True, text=True, timeout=1200)
        write(f"{OUT}/repro.txt", done.stdout + done.stderr)
        for line in (done.stdout + done.stderr).splitlines():
            say("repro " + line)
        runs = 0
    slots = list(range(par))
    lock = threading.Lock()

    def job(n):
        with lock:
            slot = slots.pop()
        try:
            return one(n, slot, binary, test)
        finally:
            with lock:
                slots.append(slot)

    with ThreadPoolExecutor(max(par, 1)) as pool:
        codes = list(pool.map(job, range(runs)))
    say(f"END exits {sorted(set(codes))} red {sum(1 for c in codes if c)} of {runs}")
    with open("/proc/net/softnet_stat") as f:
        write(f"{OUT}/softnet-after.txt", f.read())
    write(f"{T}/tracing_on", "0")
    time.sleep(1)
    stop.set()
    pipe.join()
    with open(f"{T}/per_cpu/cpu0/stats") as f:
        say("cpu0 stats " + f.read().replace("\n", " "))
    overruns = run("/usr/bin/grep", "-h", "overrun", *[f"{T}/per_cpu/{c}/stats" for c in os.listdir(f"{T}/per_cpu")], check=False)
    say("overruns " + " ".join(overruns.split()))
    say("DONE")
    log.close()
    os.sync()


if __name__ == "__main__":
    try:
        main()
    except BaseException as why:  # PID 1 must not end before it says why
        import traceback
        say(f"FAILED {why!r} {traceback.format_exc()}")
    os.sync()
    libc.reboot(0x4321FEDC)  # power off
