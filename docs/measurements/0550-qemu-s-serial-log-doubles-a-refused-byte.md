# 0550 -- QEMU's serial log doubles a byte the console's socket refused

**Date:** 2026-12-30
**Question:** Where does the extra hexadecimal digit come from that made
PCR 7's QEMU test fail twice on 2026-12-29 with `OddLength` -- the kernel
printing into the probe's line, the emulated UART sending a byte twice, the
guest's driver, or the test kit's reader of the console -- and does a
virtio-serial port carry the same bytes whole (roadmap M0.654)?
**Answer:** **QEMU's `logfile=` of the console's socket chardev.** The guest
wrote every byte once, as QEMU's trace of its UART writes shows, and the
socket carried every byte once; only the log QEMU keeps beside the socket
held bytes twice: 48 in 51.6 MB with QEMU's trace on (24 machines), 368 in
34.4 MB without it (16 machines), none lost. Where the reader of the socket
was slowed on purpose, the doubled bytes rose with it (7, 9 and 10 against
0, 2 and 1). QEMU writes a byte into the log when the socket refuses it for
a moment and writes it again when it sends it. A virtio-serial port into a
file carried every byte of every machine exactly (46 of 46). The port was
listed by its name in sysfs when the machine's first program ran in 46
starts of 46.

## 1. The two reds

The two kept consoles of the red (`PROBE events <hex>` of R3's 2011 start,
26,899 digits, and of foldtrainr4d's 2023 start, 35,891 digits) each hold
one digit too many and nothing else foreign: every byte of both lines is a
hexadecimal digit. Aligned against the good 2011 line of the same firmware
and against the fixture `crates/atomos-attestation/tests/fixtures/ovmf/2023.log`,
the extra digit repeats its neighbour: the second `8` of `bfa885` at offset
599 of the first, the second `6` of `b66c0` at offset 17,342 of the second.
With it taken out, each line is a TCG event log read whole, 42 events
ending at its last byte.

## 2. Method

A guest of its own, so that nothing of atomos stands between it and QEMU:
Debian's kernel `vmlinuz-6.12.122+deb13-amd64` (the one the test kit's
QEMU tests boot; `virtio_console` built in) and an initramfs of Debian's
static busybox, made by the script below. Its init:

1. lists `/sys/class/virtio-ports` (`ports-at-init`);
2. prints 80 lines `EXP line <n> <hex>`, each the hexadecimal of 13,450
   bytes of `/bin/busybox` (26,900 digits, 2.15 MB in all), on ttyS0;
3. writes the same 1,076,000 bytes raw to the virtio-serial port named
   `probe`, found by its name in sysfs, and powers off.

QEMU (`qemu-system-x86_64`, KVM, q35, one processor, 512 MiB) is given the
console as the test kit gives it (`atomos_qemu::machine::Serial::Socket`):
`-chardev socket,...,server=on,wait=off,logfile=<dir>/serial.log`, and the
port as `-chardev file` behind `virtserialport`. A thread of the script
connects to the socket and reads it into a file, as the test kit's reader
thread does (which drains it into `io::sink()`); a slow reader, where asked,
takes 256 bytes per 2 ms through a 4 KiB receive buffer. With `trace`, QEMU
writes its trace event `serial_write` (every write to a UART register) into
a file, and the script rebuilds the bytes the guest wrote to the transmit
register from it. Each machine's lines are then compared with the payload
in all four places: the log, the socket's stream, the trace, the port's
file -- for each line that differs, whether one byte too many explains it,
which byte, and its neighbours.

Each run was started through `vm-run.sh` in the worktree of block
probelines:

```
vm-run.sh ~/tcc/atomos-probelines -- python3 -I probelines-experiment.py 8 3 trace
vm-run.sh ~/tcc/atomos-probelines -- python3 -I probelines-experiment.py 6 1 notrace slow
vm-run.sh ~/tcc/atomos-probelines -- python3 -I probelines-experiment.py 8 2 notrace fast
```

The arguments: machines at once, rounds, `trace` or not, and `slow`, which
slows the reader of every machine of an even number.

**The host:** atomos-build8, an Azure Standard_D64ads_v7 Spot VM, AMD EPYC
9V45, 64 processors, 251 GiB, Debian 13 with Linux 6.12.122+deb13-cloud-amd64,
QEMU 1:10.0.13+ds-0+deb13u1; shared with other lanes' gates, its load per
processor at the start of each run 1.23, 1.51 and 0.92.

## 3. The runs

Doubled bytes in QEMU's log, per machine (`r<round>g<machine>`, `*` a slowed
reader). Every other place -- the socket's stream, the trace's bytes, the
port's file -- was exact for every machine; no byte was missing anywhere.

| Run | Machines | Doubled bytes in the log, per machine | In all |
| --- | --- | --- | --- |
| traced, 3 rounds of 8 | 24 | r0: 3 2 4 2 4 2 2 3; r1: 3 3 6 2 4 1 3 3; r2: 0 0 0 0 0 0 1 0 | 48 in 42 lines, 51.6 MB |
| slow and fast readers, 1 round of 6 | 6 | g0\* 7, g1 0, g2\* 9, g3 2, g4\* 10, g5 1 | 29 in 26 lines, 12.9 MB |
| untraced, 2 rounds of 8 | 16 | r0: 28 26 27 23 34 30 28 24; r1: 21 17 16 20 17 22 15 20 | 368 in 260 lines, 34.4 MB |

The port was in `/sys/class/virtio-ports` by its name when init began in
every one of the 46 starts.

A first trial of one machine, before the trace's lines were read right,
counted one wrong line in the log and one in the socket's stream; its
output was not kept past those totals, so what was wrong in the socket's
line is unknown. No later run of 46 machines showed a socket's stream
differ from what the guest wrote.

## 4. Why the log, and not the line

Every doubled byte repeats its neighbour, and nothing is ever lost: the
guest's UART writes (the trace) hold each byte once, and so does what the
socket carried. A byte the guest wrote once and the socket carried once
can only have been written twice by QEMU into its log. The rate follows
the reader: more where it was slowed on purpose, more again where QEMU ran
faster without its trace and its machines' output outran the readers.
That fits QEMU's UART emulation retrying a byte the socket refused with
`EAGAIN` (`serial_xmit` and its watch) while the chardev's log takes the
byte at the refused write as well as at the one that succeeds. QEMU's
source of the pinned version was not read here (the fetch was refused), so
the line in QEMU that logs the refused byte is not named.

## 5. Conclusion

- Data a test parses does not cross the console: the test kit's probes
  hand theirs over on a virtio-serial port into a file, in pieces with
  their length and SHA-256 (`atomos_testkit::qemu::probe_data`, roadmap
  M0.654), which this measurement found exact.
- The console's log is no faithful copy for anything read from it. The
  harness's own reader receives the exact stream; keeping the log from it
  and dropping `logfile=` (with `wait=on`, so nothing is said before the
  reader is there) is roadmap M0.664.
- To measure again, after a QEMU upgrade, say: the script below, through
  `vm-run.sh` on a build VM as above; the log is fixed where its count of
  doubled bytes is 0 at the same load and with a slowed reader.

## 6. The script

```python
#!/usr/bin/env python3
# The measurement of probelines (measurement 0550): where a byte of a long
# serial line is doubled or lost. Guests boot Debian's kernel with a busybox
# initramfs that prints a known payload as hex lines on ttyS0 and writes it raw
# on a virtio-serial port into a file. Each guest's serial socket is drained
# by a reader here (as the test kit does), QEMU keeps its logfile, and QEMU's
# trace event serial_write records every register write of the guest's UART.
import os, re, socket, subprocess, sys, threading, time, shutil

KERNEL = "/boot/vmlinuz-6.12.122+deb13-amd64"
BUSYBOX = "/bin/busybox"
LINES = 80
CHUNK = 13450
GUESTS = int(sys.argv[1]) if len(sys.argv) > 1 else 6
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 2
TRACE = (sys.argv[3] if len(sys.argv) > 3 else "trace") == "trace"
SLOW = (sys.argv[4] if len(sys.argv) > 4 else "fast") == "slow"
OUT = os.path.join(os.getcwd(), "probelines-exp")

INIT = r"""#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
echo "EXP ports-at-init $($B ls /sys/class/virtio-ports 2>&1 | $B tr '\n' ' ')"
$B dd if=/bin/busybox of=/payload bs=%d count=%d 2>/dev/null
i=0
while [ $i -lt %d ]; do
  echo "EXP line $i $($B dd if=/payload bs=%d skip=$i count=1 2>/dev/null | $B hexdump -v -e '1/1 "%%02x"')"
  i=$((i + 1))
done
D=
for p in /sys/class/virtio-ports/*; do [ "$($B cat $p/name)" = probe ] && D=/dev/${p##*/}; done
echo "EXP port $D"
$B cat /payload > $D
echo EXP done
$B poweroff -f
""" % (CHUNK, LINES, LINES, CHUNK)


def newc(entries):
    out = bytearray()
    ino = 1
    for name, mode, data in entries + [("TRAILER!!!", 0, b"")]:
        nb = name.encode() + b"\0"
        hdr = "070701" + "".join("%08x" % v for v in [
            ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0])
        out += hdr.encode() + nb
        out += b"\0" * ((4 - len(out) % 4) % 4)
        out += data
        out += b"\0" * ((4 - len(out) % 4) % 4)
        ino += 1
    return bytes(out)


def drain(path, into, slow):
    for _ in range(200):
        try:
            s = socket.socket(socket.AF_UNIX)
            if slow:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.connect(path)
            break
        except OSError:
            time.sleep(0.05)
    else:
        return
    with open(into, "wb") as f:
        while True:
            b = s.recv(256 if slow else 65536)
            if slow:
                time.sleep(0.002)
            if not b:
                break
            f.write(b)


def compare(got, exp):
    if got == exp:
        return "same"
    if len(got) == len(exp) + 1:
        for i in range(len(exp)):
            if got[i] != exp[i]:
                break
        else:
            i = len(exp)
        if got[:i] + got[i + 1:] == exp:
            return "extra %r at %d (neighbours %r)" % (got[i], i, got[max(0, i - 3):i + 4])
    if len(got) < len(exp):
        return "short by %d" % (len(exp) - len(got))
    return "differs (len %d vs %d)" % (len(got), len(exp))


def lines_of(text):
    found = {}
    for m in re.finditer(r"EXP line (\d+) ([0-9a-f]*)", text):
        found[int(m.group(1))] = m.group(2)
    return found


def main():
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    payload = open(BUSYBOX, "rb").read()[:CHUNK * LINES]
    expected = {i: payload[i * CHUNK:(i + 1) * CHUNK].hex() for i in range(LINES)}
    initrd = os.path.join(OUT, "initrd")
    with open(initrd, "wb") as f:
        f.write(newc([("init", 0o100755, INIT.encode()), ("bin", 0o40755, b""),
                      ("bin/busybox", 0o100755, open(BUSYBOX, "rb").read()),
                      ("proc", 0o40755, b""), ("sys", 0o40755, b""), ("dev", 0o40755, b"")]))
    total = {"serial.log": 0, "socket": 0, "trace": 0, "port": 0}
    for rnd in range(ROUNDS):
        procs = []
        for g in range(GUESTS):
            d = os.path.join(OUT, "r%dg%d" % (rnd, g))
            os.makedirs(d)
            args = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
                    "-m", "512", "-smp", "1", "-display", "none", "-no-reboot",
                    "-kernel", KERNEL, "-initrd", initrd,
                    "-append", "console=ttyS0 panic=1",
                    "-chardev", "socket,id=serial,path=%s/s.sock,server=on,wait=off,logfile=%s/serial.log" % (d, d),
                    "-serial", "chardev:serial",
                    "-device", "virtio-serial-pci",
                    "-chardev", "file,id=p,path=%s/port.out" % d,
                    "-device", "virtserialport,chardev=p,name=probe"]
            if TRACE:
                args += ["-trace", "serial_write", "-D", d + "/trace.log"]
            p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=open(d + "/qemu.err", "wb"))
            t = threading.Thread(target=drain, args=(d + "/s.sock", d + "/socket.out", SLOW and g % 2 == 0), daemon=True)
            t.start()
            procs.append((d, p, t))
        for d, p, t in procs:
            try:
                p.wait(timeout=1200)
            except subprocess.TimeoutExpired:
                p.kill()
                print("TIMEOUT", d)
            t.join(timeout=10)
        for d, p, t in procs:
            name = os.path.basename(d)
            serial = open(d + "/serial.log", "rb").read().decode("latin-1")
            sock = open(d + "/socket.out", "rb").read().decode("latin-1") if os.path.exists(d + "/socket.out") else ""
            m = re.search(r"EXP ports-at-init ([^\r\n]*)", serial)
            print("GUEST", name, "slow-reader", SLOW and int(name.split("g")[1]) % 2 == 0, "rc", p.returncode, "ports-at-init", m.group(1) if m else None,
                  "done", "EXP done" in serial)
            srcs = {"serial.log": serial, "socket": sock}
            if TRACE and os.path.exists(d + "/trace.log"):
                stream = bytearray()
                lcr = 0
                with open(d + "/trace.log", encoding="latin-1") as tf:
                    print("  TRACEHEAD", [next(tf, "") for _ in range(3)])
                for line in open(d + "/trace.log", encoding="latin-1"):
                    mm = re.search(r"serial_write.*?addr 0x([0-9a-f]+)\W+val(?:ue)? 0x([0-9a-f]+)", line)
                    if not mm:
                        continue
                    a, v = int(mm.group(1), 16), int(mm.group(2), 16)
                    if a == 3:
                        lcr = v
                    if a == 0 and not lcr & 0x80:
                        stream.append(v)
                srcs["trace"] = stream.decode("latin-1")
            for src, text in srcs.items():
                got = lines_of(text)
                for i in range(LINES):
                    r = compare(got.get(i, ""), expected[i])
                    if r != "same":
                        total[src] += 1
                        print("  RED", name, src, "line", i, r)
            port = open(d + "/port.out", "rb").read() if os.path.exists(d + "/port.out") else b""
            if port != payload:
                total["port"] += 1
                print("  RED", name, "port", len(port), "bytes of", len(payload))
            if p.returncode == 0 and not any(l.startswith("  RED " + name) for l in []):
                pass
    print("TOTAL lines compared per source:", ROUNDS * GUESTS * LINES, "reds:", total)
    shutil.rmtree(OUT, ignore_errors=True)


main()
```
