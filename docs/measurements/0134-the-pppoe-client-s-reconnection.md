# 0134 -- The PPPoE client's reconnection: from an ending to IPv4 again

**Date:** 2026-12-20, run 5 on 2026-12-21
**Question:** How long does atomos's own PPPoE client
([decision 0145](../decisions/0145-the-pppoe-client.md)) take from the end of
a session to IPv4 on the next one? That covers both a renewal of its own
(`Event::Renew`) and the concentrator's Terminate-Request. The target is at
most 0.5 s, against the provider simulator, rp-pppoe and accel-ppp. Where
does the time go, and which of it is the client's?
**Answer:** **Within the target everywhere.**

| Concentrator | Renew → IPv4 (median, most) | Terminate-Request → IPv4 (median, most) |
| --- | --- | --- |
| The provider simulator | 0.19 ms, 0.30 ms | 0.22 ms, 0.30 ms |
| rp-pppoe 4.0 with pppd 2.5.2 | 282 ms, 333 ms | 360 ms, 420 ms |
| accel-ppp (master, 2026-12-17) | 28 ms, 209 ms | 223 ms, 243 ms |

These are run 5, on the code as staged after the second review's fixes --
IPv6CP never opened and the concentrator's Protocol-Rejected, randomness
handed to each step, a refusing PADS waited for -- on a build VM loaded to
about 125 on its 64 vCPUs by other lanes' gates. Run 4, on an idle VM,
had rp-pppoe at 224 and 283 ms; the difference is pppd's own start after
its PADS (median 236 ms against 173 ms), not the client's. Runs 1 to 4
below are the way there.

**Where the time goes, against rp-pppoe:** about 200 ms is the
concentrator's own start of `pppd` after its PADS. Discovery takes under
2 ms; LCP, CHAP and IPCP together take about 20 ms.

**Two changes the measurement led to:**

1. **The concentrator that carried IP is preferred.** It is asked at once,
   without the 300 ms window for other offers. Before this, against the
   simulator, each reconnection took about 320 ms.
2. **One early retransmission of LCP's request.** It is sent on the peer's
   first Configure-Request after an expiry. Before this, Renew → IPv4
   against rp-pppoe had a median of 636 ms.

---

## Input

**The client:** the branch `feat/pppoe-client` as staged on 2026-12-20
(runs 1 to 4) and 2026-12-21 (run 5), driven by
`crates/atomos-network-pppoe/tests/common/driver.rs`:

- against the simulator over a Unix datagram pair, by the measurement
  `from_an_ending_to_ipv4_again_takes_at_most_half_a_second_against_the_simulator`
  in `tests/end_to_end.rs`;
- against the two concentrators over two packet sockets (`ETH_P_PPP_DISC`
  and `ETH_P_PPP_SES`, `atomos-syscall`'s `SocketAddrLink`) on a veth, by
  `tests/interoperability.rs`.

The client needs none of the kernel's PPP: the driver hands it the
session's frames as the kernel's channel will.

**The concentrators:**

- **rp-pppoe:** Debian 13's `pppoe` 4.0-1 (`pppoe-server -k`, the kernel's
  PPPoE) with `ppp` 2.5.2-1+1, both unpacked into the guest's overlay.
- **accel-ppp:** built from <https://github.com/accel-ppp/accel-ppp> at
  `338e9f411a7f017016b530cc1c5a6661a00631cc` (2026-12-17), user space alone
  (`-DBUILD_IPOE_DRIVER=FALSE -DBUILD_VLAN_MON_DRIVER=FALSE -DRADIUS=FALSE
  -DSHAPER=FALSE -DLUA=FALSE -DCMAKE_BUILD_TYPE=Release`), installed into a
  directory of the lab and copied into the guest's overlay. accel-ppp is not
  in Debian.

**What each concentrator was given:**

- the account `lab`, CHAP-MD5 required;
- addresses from RFC 5737's documentation ranges;
- the session ended after 3 s: pppd's `maxconnect 3`, accel-ppp's
  `session-timeout=3`.

**The rounds:**

- **Renewal:** 10 on one client.
- **The concentrator's ending:** 10 on a fresh client each time. A provider
  ending a session twice within the minute that makes it stable is
  redialled after a backoff the second time (decision 0145), and a
  provider's nightly ending comes once.

## The hardware

- **Host:** the build VM atomos-build (Azure D64alds v7: AMD EPYC 9V45, 64
  vCPUs, 125 GiB), Debian 13 with its `-cloud` kernel 6.12.122, QEMU
  10.0.13 with KVM.
- **Guest:** Debian's generic kernel `6.12.122+deb13-amd64`, because the
  cloud kernel has no `CONFIG_PPP`. 2 vCPUs, 2 GiB; the host's root read
  only over 9p with a tmpfs overlay, as the research lab of 2026-12-20 did.
- **Simulator:** the measurement ran on the developer machine (Debian 13,
  6.12.121), in the test process.

## The command lines

The simulator:

```console
cargo test -q -p atomos-network-pppoe --test end_to_end end_to_end::from -- --include-ignored --nocapture
```

The lab: the files below, laid in `/srv/work/pppclient-lab` on the build
VM (the path they name), then `build.sh` once and `run.sh`, both as root
there. The test binary is
`cargo test -p atomos-network-pppoe --test interoperability --no-run`,
copied there as `interoperability`. The scratch directory was removed after
the runs.

`build.sh`:

```sh
# The lab guest's initramfs and rp-pppoe, made on the build VM (as root).
set -eu
L=/srv/work/pppclient-lab; K=6.12.122+deb13-amd64
mkdir -p $L/debs $L/out $L/ird/bin $L/ird/m $L/ird/proc $L/ird/sys $L/ird/dev
cd $L/debs && apt-get download ppp pppoe >/dev/null
cp /usr/bin/busybox $L/ird/bin/busybox
for p in fs/netfs/netfs net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p fs/overlayfs/overlay; do xz -dc /lib/modules/$K/kernel/$p.ko.xz > $L/ird/m/$(basename $p).ko; done
cp $L/init $L/ird/init; chmod +x $L/ird/init
cd $L/ird && find . | cpio -o -H newc 2>/dev/null | gzip > $L/lab.cpio.gz
ls -la $L/debs $L/lab.cpio.gz
```

`init`:

```sh
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in netfs 9pnet 9pnet_virtio 9p overlay; do insmod /m/$m.ko || echo "insmod $m failed"; done
mkdir -p /lower /up /new
mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=512000 hostroot /lower || echo "9p root failed"
mount -t tmpfs -o size=512m tmpfs /up; mkdir -p /up/u /up/w
mount -t overlay overlay -o lowerdir=/lower,upperdir=/up/u,workdir=/up/w /new || echo "overlay failed"
mkdir -p /new/lab-out
mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000 labout /new/lab-out || echo "9p out failed"
for d in proc sys dev; do mount --move /$d /new/$d; done
mount -t tmpfs tmpfs /new/tmp; mount -t tmpfs tmpfs /new/run
exec chroot /new /bin/sh -c 'sh /srv/work/pppclient-lab/lab.sh > /lab-out/console.log 2>&1; echo DONE; echo o > /proc/sysrq-trigger'
```

`lab.sh`:

```sh
# Inside the guest: rp-pppoe's pppoe-server and pppd in a namespace "bng",
# accel-ppp in a namespace "acc", the atomos client's measurement on the
# other end of a veth to each in turn.
set -u
O=/lab-out; L=/srv/work/pppclient-lab
echo "kernel $(uname -r)"
dpkg -x $L/debs/ppp_*.deb / && dpkg -x $L/debs/pppoe_*.deb / || echo "dpkg -x failed"
for m in veth pppoe ppp_generic; do modprobe $m || echo "modprobe $m failed"; done
ip link set lo up
mkdir -p /etc/ppp /var/run /run/pppd
printf '"lab" * "lab-password" *\n' > /etc/ppp/chap-secrets; chmod 600 /etc/ppp/chap-secrets
ip netns add bng
ip link add wan0 type veth peer name bng0 netns bng
ip link set wan0 up; ip -n bng link set lo up; ip -n bng link set bng0 up
ip netns add acc
ip link add wan1 type veth peer name acc0 netns acc
ip link set wan1 up; ip -n acc link set lo up; ip -n acc link set acc0 up
cp -a $L/accel-root/usr/. /usr/
mkdir -p /var/log/accel-ppp
ip netns exec acc env LD_LIBRARY_PATH=/usr/lib64/accel-ppp /usr/sbin/accel-pppd -d -c $L/accel-ppp.conf -p /run/accel.pid || echo "accel-pppd failed"
cat > /etc/ppp/pppoe-server-options <<'S'
require-chap
lcp-echo-interval 10
lcp-echo-failure 3
maxconnect 3
noipdefault
nodefaultroute
debug
logfile /lab-out/pppd-server.log
S
ip netns exec bng pppoe-server -I bng0 -L 192.0.2.1 -R 203.0.113.10 -N 64 -k -g /usr/lib/pppd/2.5.2/rp-pppoe.so -O /etc/ppp/pppoe-server-options || echo "pppoe-server failed"
sleep 1
measure() { # $1 the card, $2 the name of the run
  tcpdump -tt -n -l -i $1 'pppoed or pppoes' > $O/$2.tcpdump 2>$O/$2-tcpdump.err &
  TD=$!
  sleep 1
  cd $L && ATOMOS_PPPOE_LINK=$1 ATOMOS_PPPOE_ACCOUNT=lab ATOMOS_PPPOE_PASSWORD=lab-password ATOMOS_PPPOE_ENDING=1 \
    timeout 600 ./interoperability --ignored --nocapture --test-threads 1 > $O/$2.log 2>&1
  echo "measurement exit $?" >> $O/$2.log
  kill $TD; sleep 1
}
measure wan0 rp-pppoe
measure wan1 accel-ppp
echo "lab done"
```

`run.sh`:

```sh
# On the build VM, as root: the guest booted once, its output in out/.
set -eu
L=/srv/work/pppclient-lab; K=6.12.122+deb13-amd64
rm -rf $L/out; mkdir -p $L/out
timeout 900 qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 -nographic -no-reboot \
  -kernel /boot/vmlinuz-$K -initrd $L/lab.cpio.gz -append "console=ttyS0 rdinit=/init panic=-1 quiet" \
  -fsdev local,id=root,path=/,security_model=none,readonly=on -device virtio-9p-pci,fsdev=root,mount_tag=hostroot \
  -fsdev local,id=out,path=$L/out,security_model=none -device virtio-9p-pci,fsdev=out,mount_tag=labout \
  > $L/out/serial.log 2>&1
for f in $L/out/rp-pppoe.log $L/out/accel-ppp.log; do echo "== $f"; cat $f; done
```

`accel-ppp.conf`:

```ini
[modules]
log_file
pppoe
auth_chap_md5
chap-secrets
ippool

[core]
log-error=/lab-out/accel-core.log
thread-count=2

[common]
session-timeout=3

[ppp]
verbose=1
mtu=1492
mru=1492
ipv4=require
ipv6=allow
ipv6-intf-id=0:0:0:1
ipv6-peer-intf-id=0:0:0:2
ipv6-accept-peer-intf-id=1
lcp-echo-interval=10
lcp-echo-failure=3
unit-cache=1

[pppoe]
verbose=1
interface=acc0
ac-name=accel-lab

[chap-secrets]
gw-ip-address=192.0.2.1
chap-secrets=/etc/ppp/chap-secrets

[ip-pool]
gw-ip-address=192.0.2.1
203.0.113.10-200

[log]
log-file=/lab-out/accel.log
level=5
```

`phases.py`:

```python
# Per session: PADI->PADS, PADS->the server's first LCP Configure-Request
# (pppd started), that->the last IPCP Configure-Ack; in milliseconds.
import re, sys, statistics
lines = open(sys.argv[1]).read().splitlines()
sessions = {}
padi = None
for line in lines:
    if not line.strip() or not line[0].isdigit(): continue
    t = float(line.split()[0])
    if " PADI " in line: padi = t
    m = re.search(r"PADS \[ses 0x([0-9a-f]+)\]", line)
    if m:
        sessions[int(m.group(1), 16)] = {"padi": padi, "pads": t}
        continue
    m = re.search(r"\[ses 0x([0-9a-f]+)\] (LCP|IPCP), (Conf-Request|Conf-Ack) \(0x0[12]\), id \d+, length (\d+)", line)
    if m:
        s = sessions.get(int(m.group(1), 16))
        if s is None: continue
        if m.group(2) == "LCP" and m.group(3) == "Conf-Request" and m.group(4) != "16" and "peer" not in s:
            s["peer"] = t
        if m.group(2) == "IPCP" and m.group(3) == "Conf-Ack":
            s["ipcp"] = t
rows = []
for n, s in sorted(sessions.items()):
    if {"padi", "peer", "ipcp"} <= s.keys():
        row = [(s["pads"]-s["padi"])*1e3, (s["peer"]-s["pads"])*1e3, (s["ipcp"]-s["peer"])*1e3]
        rows.append(row)
        print(n, " ".join(f"{x:7.1f}" for x in row))
for i, name in enumerate(["PADI->PADS", "PADS->pppd's first LCP request", "that->IPCP up"]):
    col = [r[i] for r in rows]
    print(f"{name}: median {statistics.median(col):.1f} ms, least {min(col):.1f}, most {max(col):.1f}")
```

## The raw numbers

**The simulator, before the carrying concentrator was preferred** (20
rounds each): Terminate → IPv4 least 315.98 ms, median 320.01 ms, most
324.04 ms; Renew → IPv4 least 315.74 ms, median 320.01 ms, most 324.04 ms.
That is the 300 ms window for offers, every time.

**The simulator, after** (20 rounds each): Terminate → IPv4 least 196.8 µs,
median 242.7 µs, most 307.6 µs; Renew → IPv4 least 182.7 µs, median
202.6 µs, most 237.2 µs. On the final code: Terminate → IPv4 least
181.6 µs, median 209.8 µs, most 280.3 µs; Renew → IPv4 least 146.0 µs,
median 165.0 µs, most 203.3 µs.

**Run 1, rp-pppoe, before the early retransmission** (10 rounds each):

- Renew → IPv4: least 241.4 ms, median 636.5 ms, most 644.4 ms.
- Terminate-Request → IPv4: least 283.0 ms, median 327.4 ms, most
  731.9 ms, at 283.0, 286.2, 292.6, 296.7, 303.0, 327.4, 329.7, 329.8,
  694.5 and 731.9 ms. Over the target, and the test failed.

The capture of session 2 shows the cause:

| Time | Event |
| --- | --- |
| +0 ms | PADS |
| +0 ms | Our Configure-Request 1 |
| +200 ms | Our request 2 (TO+), lost |
| +254 ms | pppd's own first request, Acked |
| +601 ms | Our request 3, after the doubled timer of 400 ms |
| +602 ms | Its Ack |

pppd listened only after our first two requests.

**Run 2, rp-pppoe, after:** Renew → IPv4 least 224.7 ms, median 232.1 ms,
most 235.9 ms; Terminate-Request → IPv4 least 281.7 ms, median 344.7 ms,
most 459.8 ms.

**Run 3, both concentrators, after** (the table above):

- **rp-pppoe:** Renew → IPv4 least 264.5, median 293.8, most 320.2 ms;
  Terminate-Request → IPv4 least 279.8, median 318.3, most 396.1 ms.
- **accel-ppp:** Renew → IPv4 least 16.5, median 43.8, most 204.6 ms;
  Terminate-Request → IPv4 least 30.6, median 216.8, most 237.7 ms.

**Run 3's sessions, phase by phase** (`phases.py`, in milliseconds). The
columns are: PADI to PADS; PADS to the concentrator's first LCP
Configure-Request (its PPP side listening); that to the last IPCP
Configure-Ack.

A row whose first column is about 300 ms is a fresh client's first session:
nothing is preferred yet, so the 300 ms window for offers runs. The other
rows are the redials that were measured. accel-ppp numbers its sessions in
steps of 64.

rp-pppoe:

```text
1   302.0   307.0    50.5
2     2.5   227.5    42.2
3     0.9   225.1    13.7
4     1.6   259.5    13.9
5     1.2   210.9    36.4
6     2.2   245.4    16.3
7     1.6   256.8    24.5
8     0.8   229.9    29.1
9     0.6   225.6    33.0
10     1.0   222.5    18.9
11     3.2   209.2    25.5
12   301.0   196.2    15.8
13     0.3   237.7    12.6
14   301.4   225.7    48.9
15     0.8   301.4    15.3
16   301.7   224.6    39.4
17     0.8   212.9    24.3
18   301.0   189.1    39.3
19     0.3   222.7    11.2
20   300.9   176.4    33.5
21     0.3   218.8    12.8
22   301.0   252.9    11.1
23     0.2   174.6    33.6
24   300.7   172.9    36.1
25     0.2   199.3    10.2
26   300.8   180.6    27.7
27     0.2   158.8    51.0
28   300.7   164.7    44.3
29     0.2   166.7    41.0
30   300.8   144.6    63.9
31     2.3   251.2    12.9
PADI->PADS: median 1.6 ms, least 0.2, most 302.0
PADS->pppd's first LCP request: median 222.5 ms, least 144.6, most 307.0
that->IPCP up: median 27.7 ms, least 10.2, most 63.9
```

accel-ppp:

```text
1   304.6    20.8     1.2
64     0.7    24.8   176.4
128     1.8    21.5     0.7
192     1.3    17.7   184.1
256     8.1    15.2     1.0
320     2.9    16.0    24.5
384     1.3    13.4     1.2
448     2.7    19.6     0.7
512     2.8    20.3     2.1
576     2.5    27.0   174.8
640     1.3    27.4   173.9
704   305.4    14.7   191.1
768     6.9    12.6   201.5
832   303.9    28.2     1.5
896     6.2    17.6     7.4
960   302.3    17.8     5.7
1024     4.9    14.4   201.7
1088   301.6    18.6   185.3
1152     1.2    14.6     0.7
1216   301.2    14.9     1.1
1280     3.9    15.9   185.4
1344   301.5    18.7     1.0
1408     1.3    14.7     0.9
1472   301.5    14.6     1.0
1536     8.0    16.0   185.2
1600   301.5    10.6     0.8
1664     4.3    23.6     0.7
1728   304.0    28.1     0.8
1792     4.3    19.7     0.6
1856   304.0    20.1     0.8
1920     0.9    15.0   186.2
PADI->PADS: median 4.9 ms, least 0.7, most 305.4
PADS->pppd's first LCP request: median 17.7 ms, least 10.6, most 28.2
that->IPCP up: median 1.5 ms, least 0.6, most 201.7
```

In the accel-ppp sessions whose last column is about 180 ms, our first
request reached accel-ppp before it listened (about 20 ms after its PADS),
and accel-ppp's own request came before our first expiry. The 200 ms timer
decided, as the early retransmission applies only after an expiry. Session
0x40 of run 3:

| Time | Event |
| --- | --- |
| +0 ms | PADS |
| +0.05 ms | Our Configure-Request 1, lost |
| +24.8 ms | accel-ppp's request, Acked |
| +200.4 ms | Our request 2 |
| +200.6 ms | Its Ack |
| +201.2 ms | IPCP up |

**Run 4, both concentrators, the final code** (after the review: the early
retransmission only after an expiry in Req-Sent and ended by any packet of
the peer's, a stray answer in Opened discarded):

- **rp-pppoe:** Renew → IPv4 least 221.6, median 223.6, most 228.5 ms;
  Terminate-Request → IPv4 least 277.6, median 282.9, most 365.8 ms.
  Phases: PADI to PADS median 0.5 ms; PADS to pppd's first request median
  172.6 ms (142.8 to 282.6); that to IPCP up median 35.5 ms (9.0 to
  65.9).
- **accel-ppp:** Renew → IPv4 least 16.1, median 19.9, most 208.7 ms;
  Terminate-Request → IPv4 least 37.3, median 214.6, most 224.3 ms.
  Phases: PADI to PADS median 4.4 ms; PADS to accel-ppp's first request
  median 18.7 ms (10.6 to 27.7); that to IPCP up median 174.4 ms (0.4 to
  188.8).

The first column's most of about 300 ms is each fresh client's first
session, as in run 3.

**Run 5, both concentrators, after the second review** (2026-12-21; the
client never opens IPv6CP and Protocol-Rejects the concentrator's,
`Client::step` draws its randomness where it chooses, a refusing PADS ends
the attempt as a refusal). The lab was built again from this document's
scripts; accel-ppp at the same commit, built as root with

```sh
cd /srv/work/pppclient-lab/src
git clone https://github.com/accel-ppp/accel-ppp accel-ppp
cd accel-ppp && git checkout 338e9f411a7f017016b530cc1c5a6661a00631cc
mkdir build && cd build
cmake -DBUILD_IPOE_DRIVER=FALSE -DBUILD_VLAN_MON_DRIVER=FALSE -DRADIUS=FALSE -DSHAPER=FALSE -DLUA=FALSE -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr ..
nice -n 10 make -j8
make install DESTDIR=/srv/work/pppclient-lab/accel-root
```

(`/usr/bin/busybox` on the VM is now `busybox-static`'s, a static binary,
which `build.sh` copies as it is). The VM's load average was about 125 on
64 vCPUs throughout, from other lanes' gates.

- **rp-pppoe:** Renew → IPv4 least 260.0, median 281.6, most 333.3 ms;
  Terminate-Request → IPv4 least 310.0, median 359.8, most 420.2 ms.
  Phases: PADI to PADS median 0.9 ms; PADS to pppd's first request median
  236.3 ms (193.6 to 310.6); that to IPCP up median 14.9 ms (10.0 to
  35.0). pppd offered IPv6CP in each session (`IP6CP, Conf-Request`); the
  client answered with an LCP Protocol-Reject within 0.1 ms, pppd logged
  "Protocol-Reject for 'IPv6 Control Protocol' (0x8057) received", and the
  session carried IPv4 alone.
- **accel-ppp:** Renew → IPv4 least 3.0, median 28.1, most 209.3 ms;
  Terminate-Request → IPv4 least 32.3, median 223.2, most 243.3 ms.
  Phases: PADI to PADS median 6.5 ms; PADS to accel-ppp's first request
  median 20.1 ms (0.8 to 46.5); that to IPCP up median 173.4 ms (0.7 to
  193.3). accel-ppp, with `ipv6=allow`, offered no IPv6CP of its own.
- **The simulator** (on the developer machine): Renew → IPv4 least 182,
  median 193, most 299 µs; Terminate → IPv4 least 202, median 223, most
  299 µs.

## What the client sent and was given

Against both concentrators:

- **Method:** CHAP with MD5. pppd's success message is "Access granted";
  accel-ppp's is "Authentication succeeded".
- **Link:** MRU and MTU 1492.
- **IPv4:** 203.0.113.10 from the concentrator at 192.0.2.1, with no name
  servers, as neither was given any.
- **IPv6CP:** in runs 1 to 4 the interface identifier `0200:0:0:1`; pppd
  gave a random peer identifier, accel-ppp `::1`. From run 5 on, none:
  pppd's IPv6CP is Protocol-Rejected, and accel-ppp offers none.
- **IPCP:** both concentrators rejected the client's request for name
  servers (RFC 1877's options). The client asked again without them (Q-8)
  and took the address the concentrator Naked toward.

## Conclusion

- **The target is met.** From a renewal of the client's own, or the
  concentrator's Terminate-Request, to IPv4 again takes at most 0.5 s
  against both independent implementations and the simulator.
- **The client's own share is small:**
  - discovery under 2 ms;
  - its LCP, CHAP and IPCP the round trips the concentrator allows
    (rp-pppoe about 20 ms, accel-ppp about 1.5 ms);
  - nothing lost to a window or a timer after the peer has shown that it
    listens.
- **The rest is the concentrator's:**
  - pppd's start after its PADS (about 200 ms);
  - accel-ppp's 20 ms;
  - in the accel-ppp case, the client's first 200 ms Restart period, since
    the peer spoke before the client's first expiry. Decision 0145 names
    the follow-up that would remove it.
- **Re-examine it:**
  - when the negotiator's timers change;
  - when the preference of a concentrator changes;
  - against a provider's real BNG, whose PPP side listens at once.
