# 0397 -- BBR against CUBIC on a way out

**Date:** 2026-12-25
**Question:** Roadmap M5.26's addendum (D-20261224-0545-5,
oldtechnology §4) names BBR as the TCP congestion control of the ways out
to the internet alone, per route (`congctl bbr`), "measured for fairness
against cubic". What does a connection the machine opens over a long path
carry under each, on a clean path and on one that loses packets; how do
the two share one bottleneck -- a single queue, shallow and deep, and
fq_codel, the queue M5.28's shaper puts on a way out; and does a writer of
the route that holds `CAP_NET_ADMIN` in the machine's first user namespace,
as the Network Manager's service will, get `tcp_bbr` loaded by naming it?
**Answer:** **BBR on the ways out, fair where the bottleneck queues by
flow.** On a path of 100 Mbit/s and 50 ms, a connection under BBR carried
92.4 Mbit/s clean, 91.4 at 0.1 % loss and 88.6 at 1 %; under CUBIC 94.7,
10.1 and 2.6 -- CUBIC cuts its window by 30 % at each loss event (RFC
9438), and random loss keeps it small. Sharing one FIFO, they do not
share evenly, and which one wins depends on the queue's depth: in one
bandwidth-delay product BBR took 80.3 Mbit/s and CUBIC 13.0 (the median
of five runs; Jain's index 0.66); in four CUBIC took 85.2 and BBR 10.0
(0.62). Under fq_codel they took 48.8 and 45.1 (0.999). Two BBR
connections share evenly under every queue, two CUBIC ones on average
over the rounds. A router's own connections share fairly with what it
forwards where its way out is shaped with fq_codel (M5.28). Naming BBR
on a route loads `tcp_bbr` for such a writer -- a user namespace's root
is refused instead -- but the manager reads the kernel's list once at its
start, so the image that runs it is to load the module before it.

The runs' consoles and the build machines' output of every run, the two
earlier runs' included, are not in the repository: their lines name the
measuring account's home folder. The scripts and the hardware reading lie
beside the record.

---

## Input and hardware

- **Hardware:** two of the Azure build VMs, as the runs were given them
  (no machine named): `atomos-build15` (the path set) and `atomos-build3`
  (the queue set), each a 64-vCPU Azure Spot VM with an AMD EPYC 9V45 and
  252 GiB of memory (`MemTotal` 263,914,188 and 263,914,172 kB; read by
  `grep -m1 -H -E '^model name|^MemTotal' /proc/cpuinfo /proc/meminfo` on
  each,
  [vm-hardware.txt](0397-bbr-against-cubic-on-a-way-out/vm-hardware.txt)),
  on Debian 13's cloud kernel `6.12.122+deb13-cloud-amd64` (`@@lab host`
  line of each run). Storage does not bear on the question: nothing
  measured touches a disk. Each ran one QEMU/KVM guest of 4 vCPUs and 2
  GiB (`-cpu host`) on Debian's generic kernel `6.12.122+deb13-amd64` --
  the build VM's own `/boot/vmlinuz-6.12.122+deb13-amd64`, as atomos ships
  Debian's kernel -- whose root is the VM's own, read-only over virtiofs,
  so that the guest may load `tcp_bbr`, `sch_netem`, `sch_tbf` and
  `sch_fq_codel`, which no user namespace of the build VM may. The guest
  reported `reno cubic bbr` available after loading, `cubic` the default.
  Steal, read from the guest's `/proc/stat` over each run: 2.1 % on
  average over the path set's 75 runs and 2.4 % over the queue set's 45,
  at most 12.7 % and 15.2 % in one run.
- **Input:** bulk TCP by iperf3 3.18 (the VM's own) between network
  namespaces in the guest: C, the sender (10.1.0.2), R, the path, and S,
  the receiver (10.2.0.2 and 10.2.0.3, one iperf3 server each), on two
  veth pairs with TSO, GSO and GRO off, so that the bottleneck sees every
  segment. C names the congestion control on its route to each address of
  S (`ip route replace 10.2.0.2/32 via 10.1.0.1 congctl <name>`), as the
  Network Manager names BBR on a way out's route; iperf3 names none of its
  own, and reports the one its connection got (`sender_tcp_congestion`) --
  in every run the one the route named.
  - **The path set** (round trip 50 ms, 100 Mbit/s): on R, netem towards
    S with 25 ms, the loss, the rate and a limit, and netem towards C with
    25 ms. netem's limit counts the packets its delay holds as well as
    those queued for the rate; at 100 Mbit/s its 25 ms hold half a
    bandwidth-delay product (208 packets of 1500 bytes), so the limit is
    that plus the buffer. Singles: one connection of 30 s, CUBIC and BBR,
    at 0, 0.1 and 1 % loss, a buffer of one bandwidth-delay product (416
    packets). Pairs: two connections of 60 s at once, no loss, buffers of
    0.25, 1 and 4 bandwidth-delay products.
  - **The queue set**: the round trip's 50 ms on S's answers alone (netem
    on S's card); on R towards S a token bucket of 100 Mbit/s (`tbf`,
    burst 64 KB) with, under it, a FIFO of one or four bandwidth-delay
    products (`pfifo limit 416` or `1664`) or fq_codel with the kernel's
    defaults. Pairs of 60 s: BBR and CUBIC, BBR and BBR, CUBIC and CUBIC.
  - Five rounds of each set, every cell once per round, in the order the
    guest script gives.
- **What the answer depends on:** BBR is the kernel's first version
  (`tcp_bbr` of Linux 6.12); a second or third version shares otherwise.
  The paths are emulated: one bottleneck, fixed delay, random loss, no
  cross traffic but the pair. The guest's rates are the emulated
  bottleneck's, not the VMs': the runs of the most steal carried what the
  others of their cell did (the raw table's last column).

## Command lines

On the build VM, from the root of the block's tree, its `lab/bbr/`
holding the two scripts (no package was installed; the build VMs stay as
host-setup leaves them):

```
python3 -I lab/bbr/lab.py 5 30 60 4 path
python3 -I lab/bbr/lab.py 5 30 60 4 queues
```

`lab.py` enters a user and mount namespace of its own
(`unshare --user --map-root-user --mount`), starts virtiofsd on `/`
read-only and boots the guest with `init=python3 -I guest.py`; the guest
wires the namespaces, runs the cells, prints one `@@bbr <kind> <json>`
line per run on its console and powers off. Both scripts follow in full;
they were run from `lab/bbr/` of the block's tree, and
[guest.py](0397-bbr-against-cubic-on-a-way-out/guest.py) lies beside this
record as it ran, with a licence line added. The lab's host program,
`lab.py`, which booted the QEMU guest, is not in the repository: to run
the commands, lay `lab/bbr/` at the tree's root with the `lab.py` quoted
in full under [The harness](#the-harness) and that `guest.py`.

## Raw readings

Means over the five rounds, ± the sample standard deviation; Jain's
fairness index of a pair, (a + b)² / 2(a² + b²), 1 for an even share and
0.5 for one taking all, averaged over the rounds. Rates are iperf3's
receiver's, in Mbit/s; the round trip is the sender's mean (`mean_rtt`).

**One connection, the path set** (buffer one bandwidth-delay product):

| Loss | CUBIC | BBR | CUBIC's retransmits | BBR's retransmits | Round trip, CUBIC / BBR |
| --- | --- | --- | --- | --- | --- |
| 0 % | 94.7 ± 0.0 | 92.4 ± 0.8 | 128 | 1,174 | 85.7 / 57.0 ms |
| 0.1 % | 10.1 ± 1.0 | 91.4 ± 2.1 | 30 | 1,447 | 51.0 / 54.9 ms |
| 1 % | 2.6 ± 0.2 | 88.6 ± 3.5 | 72 | 3,181 | 53.1 / 54.5 ms |

**Two at once, the path set** (no loss; first / second as named):

| Buffer | Pair | First | Second | Jain | Round trip |
| --- | --- | --- | --- | --- | --- |
| 0.25 | BBR, CUBIC | 84.9 ± 2.0 | 5.7 ± 0.8 | 0.567 | 54 ms |
| 0.25 | BBR, BBR | 45.5 ± 2.2 | 47.2 ± 2.5 | 0.998 | 60 ms |
| 0.25 | CUBIC, CUBIC | 49.2 ± 12.7 | 42.8 ± 13.2 | 0.943 | 56 ms |
| 1 | BBR, CUBIC | 79.2 ± 3.2 | 14.2 ± 3.3 | 0.674 | 82 ms |
| 1 | BBR, BBR | 44.9 ± 1.3 | 48.3 ± 1.4 | 0.998 | 94 ms |
| 1 | CUBIC, CUBIC | 46.9 ± 10.2 | 48.3 ± 10.2 | 0.965 | 89 ms |
| 4 | BBR, CUBIC | 12.7 ± 5.7 | 82.6 ± 5.7 | 0.651 | 215 ms |
| 4 | BBR, BBR | 46.6 ± 2.2 | 46.7 ± 2.3 | 0.998 | 101 ms |
| 4 | CUBIC, CUBIC | 52.1 ± 14.6 | 42.8 ± 14.4 | 0.926 | 214 ms |

**Two at once, the queue set** (the bottleneck a token bucket of 100
Mbit/s, the queue under it as named):

| Queue | Pair | First | Second | Jain | Round trip, first / second |
| --- | --- | --- | --- | --- | --- |
| FIFO, 1 BDP | BBR, CUBIC | 76.2 ± 11.4 | 17.4 ± 11.9 | 0.710 | 82 / 82 ms |
| FIFO, 1 BDP | BBR, BBR | 45.8 ± 1.7 | 47.5 ± 1.6 | 0.999 | 92 / 92 ms |
| FIFO, 1 BDP | CUBIC, CUBIC | 46.1 ± 2.5 | 49.1 ± 2.6 | 0.997 | 88 / 88 ms |
| FIFO, 4 BDP | BBR, CUBIC | 10.2 ± 3.2 | 84.9 ± 3.3 | 0.619 | 213 / 213 ms |
| FIFO, 4 BDP | BBR, BBR | 45.5 ± 1.7 | 47.8 ± 1.6 | 0.998 | 103 / 103 ms |
| FIFO, 4 BDP | CUBIC, CUBIC | 47.8 ± 13.1 | 47.5 ± 13.1 | 0.944 | 216 / 216 ms |
| fq_codel | BBR, CUBIC | 48.7 ± 0.3 | 45.1 ± 0.1 | 0.999 | 77 / 53 ms |
| fq_codel | BBR, BBR | 46.0 ± 1.3 | 46.4 ± 1.1 | 1.000 | 62 / 68 ms |
| fq_codel | CUBIC, CUBIC | 46.7 ± 0.5 | 46.6 ± 0.4 | 1.000 | 53 / 53 ms |

**The autoload** (once per boot, before any module was loaded by hand;
both boots alike): `tcp_bbr` not loaded; `ip route add 192.0.2.0/24 dev lo
congctl bbr` by the guest's PID 1 exited 0; `tcp_bbr` loaded after, the
route shown as `192.0.2.0/24 dev lo scope link congctl bbr`.

**Refused in a user namespace** (`atomos-build16`, the build VM's own
kernel, where `tcp_bbr` is not loaded; the lane's user, no root of the
VM), by a batch file `probe-bbr.batch` of the four lines `link set lo up`,
`route add 192.0.2.0/24 dev lo congctl bbr`, `route add 198.51.100.0/24
dev lo congctl cubic` and `route show`:

```
unshare --map-root-user --net \
    ip -force -batch probe-bbr.batch
```

The second line was refused, `Error: Unknown tcp congestion algorithm.`;
the third held, shown as `198.51.100.0/24 dev lo scope link congctl
cubic`; exit 1 for the refused line. The kernel loads a congestion
control's module only for `CAP_NET_ADMIN` in the first user namespace
(`tcp_ca_find_autoload`), so the namespace tests of the manager use
CUBIC, which the kernel has built in.

**Every run** (round from 0; for a pair the first's and the second's rate,
retransmits and mean round trip; steal the guest's share of jiffies over
the run):

| Set | Round | Loss or queue | Single's buffer (BDP) | Congestion | Rate | Second's rate | Retransmits | Round trip (ms) | Steal (%) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| single | 0 | 0 % | 1 | cubic | 94.8 | | 52 | 86.0 | 0.00 |
| single | 0 | 0 % | 1 | bbr | 92.7 | | 870 | 56.0 | 0.08 |
| single | 0 | 0.1 % | 1 | cubic | 10.2 | | 30 | 50.6 | 0.00 |
| single | 0 | 0.1 % | 1 | bbr | 92.5 | | 1228 | 54.1 | 0.00 |
| single | 0 | 1 % | 1 | cubic | 2.4 | | 79 | 52.4 | 0.00 |
| single | 0 | 1 % | 1 | bbr | 91.4 | | 2865 | 53.2 | 0.01 |
| pair | 0 | 0.25 | | bbr+cubic | 85.4 | 6.9 | 4333+656 | 53.7/53.7 | 0.00 |
| pair | 0 | 0.25 | | bbr+bbr | 45.4 | 47.7 | 16111+17458 | 61.7/61.6 | 0.00 |
| pair | 0 | 0.25 | | cubic+cubic | 68.3 | 26.5 | 147+92 | 57.9/58.1 | 0.00 |
| pair | 0 | 1 | | bbr+cubic | 82.4 | 10.9 | 1632+198 | 84.5/84.3 | 0.00 |
| pair | 0 | 1 | | bbr+bbr | 45.1 | 48.0 | 7391+7592 | 95.3/95.2 | 0.00 |
| pair | 0 | 1 | | cubic+cubic | 56.5 | 38.7 | 43+28 | 90.5/90.5 | 0.00 |
| pair | 0 | 4 | | bbr+cubic | 7.2 | 88.0 | 15+78 | 222.2/222.4 | 1.81 |
| pair | 0 | 4 | | bbr+bbr | 47.9 | 45.3 | 0+0 | 105.5/105.6 | 3.91 |
| pair | 0 | 4 | | cubic+cubic | 30.9 | 64.3 | 90+146 | 215.2/214.6 | 1.62 |
| single | 1 | 0 % | 1 | cubic | 94.8 | | 57 | 86.0 | 0.06 |
| single | 1 | 0 % | 1 | bbr | 93.5 | | 2203 | 60.2 | 1.15 |
| single | 1 | 0.1 % | 1 | cubic | 9.6 | | 26 | 51.1 | 0.12 |
| single | 1 | 0.1 % | 1 | bbr | 92.4 | | 1748 | 55.2 | 0.13 |
| single | 1 | 1 % | 1 | cubic | 2.8 | | 68 | 52.4 | 0.17 |
| single | 1 | 1 % | 1 | bbr | 83.0 | | 3472 | 55.0 | 1.82 |
| pair | 1 | 0.25 | | bbr+cubic | 83.8 | 5.0 | 4634+514 | 54.6/55.5 | 5.17 |
| pair | 1 | 0.25 | | bbr+bbr | 43.8 | 49.4 | 16793+19915 | 60.3/60.2 | 1.45 |
| pair | 1 | 0.25 | | cubic+cubic | 37.7 | 55.7 | 148+271 | 56.4/56.3 | 1.55 |
| pair | 1 | 1 | | bbr+cubic | 80.0 | 13.4 | 996+179 | 84.5/84.0 | 2.18 |
| pair | 1 | 1 | | bbr+bbr | 46.1 | 46.8 | 7356+8281 | 95.1/95.2 | 0.03 |
| pair | 1 | 1 | | cubic+cubic | 48.7 | 46.6 | 366+248 | 90.1/90.2 | 2.17 |
| pair | 1 | 4 | | bbr+cubic | 12.2 | 83.0 | 37+228 | 215.4/215.2 | 0.53 |
| pair | 1 | 4 | | bbr+bbr | 45.0 | 48.2 | 4+3 | 104.1/104.0 | 3.50 |
| pair | 1 | 4 | | cubic+cubic | 67.1 | 28.2 | 129+42 | 215.6/216.2 | 0.15 |
| single | 2 | 0 % | 1 | cubic | 94.8 | | 52 | 86.0 | 0.00 |
| single | 2 | 0 % | 1 | bbr | 92.6 | | 907 | 53.5 | 0.36 |
| single | 2 | 0.1 % | 1 | cubic | 9.5 | | 26 | 50.7 | 0.02 |
| single | 2 | 0.1 % | 1 | bbr | 92.7 | | 1968 | 54.3 | 0.00 |
| single | 2 | 1 % | 1 | cubic | 2.8 | | 69 | 52.6 | 0.14 |
| single | 2 | 1 % | 1 | bbr | 91.3 | | 3006 | 52.2 | 0.47 |
| pair | 2 | 0.25 | | bbr+cubic | 86.8 | 5.9 | 3902+514 | 53.2/54.0 | 0.01 |
| pair | 2 | 0.25 | | bbr+bbr | 46.5 | 46.4 | 11990+11926 | 59.5/59.5 | 0.02 |
| pair | 2 | 0.25 | | cubic+cubic | 37.6 | 57.0 | 88+144 | 57.0/56.9 | 0.00 |
| pair | 2 | 1 | | bbr+cubic | 80.9 | 12.5 | 1026+168 | 83.8/83.8 | 0.02 |
| pair | 2 | 1 | | bbr+bbr | 46.1 | 47.1 | 7432+8552 | 95.2/95.1 | 0.00 |
| pair | 2 | 1 | | cubic+cubic | 35.0 | 60.3 | 35+44 | 89.9/89.9 | 0.07 |
| pair | 2 | 4 | | bbr+cubic | 10.5 | 84.7 | 8+116 | 215.7/215.6 | 1.89 |
| pair | 2 | 4 | | bbr+bbr | 43.7 | 49.4 | 0+0 | 101.9/101.6 | 3.96 |
| pair | 2 | 4 | | cubic+cubic | 64.4 | 30.9 | 135+66 | 214.0/214.4 | 0.02 |
| single | 3 | 0 % | 1 | cubic | 94.8 | | 60 | 85.7 | 0.33 |
| single | 3 | 0 % | 1 | bbr | 91.4 | | 955 | 57.2 | 3.56 |
| single | 3 | 0.1 % | 1 | cubic | 9.5 | | 29 | 51.3 | 1.60 |
| single | 3 | 0.1 % | 1 | bbr | 92.0 | | 1123 | 55.0 | 2.58 |
| single | 3 | 1 % | 1 | cubic | 2.3 | | 77 | 53.9 | 0.81 |
| single | 3 | 1 % | 1 | bbr | 89.8 | | 3328 | 54.9 | 1.70 |
| pair | 3 | 0.25 | | bbr+cubic | 86.6 | 5.0 | 6025+793 | 54.2/55.1 | 4.18 |
| pair | 3 | 0.25 | | bbr+bbr | 43.1 | 49.2 | 17073+19478 | 60.6/60.5 | 4.33 |
| pair | 3 | 0.25 | | cubic+cubic | 53.0 | 38.8 | 246+188 | 55.3/55.5 | 3.14 |
| pair | 3 | 1 | | bbr+cubic | 78.7 | 14.7 | 970+197 | 80.7/80.6 | 3.02 |
| pair | 3 | 1 | | bbr+bbr | 43.8 | 49.6 | 11371+12658 | 97.4/97.3 | 3.09 |
| pair | 3 | 1 | | cubic+cubic | 37.9 | 57.4 | 56+81 | 88.9/88.8 | 2.24 |
| pair | 3 | 4 | | bbr+cubic | 11.0 | 84.3 | 10+174 | 214.0/214.3 | 2.60 |
| pair | 3 | 4 | | bbr+bbr | 46.9 | 46.8 | 6+3 | 101.5/102.0 | 5.66 |
| pair | 3 | 4 | | cubic+cubic | 51.5 | 43.7 | 57+61 | 215.1/215.1 | 6.77 |
| single | 4 | 0 % | 1 | cubic | 94.7 | | 418 | 85.1 | 4.24 |
| single | 4 | 0 % | 1 | bbr | 91.8 | | 933 | 58.0 | 4.60 |
| single | 4 | 0.1 % | 1 | cubic | 11.9 | | 38 | 51.4 | 1.17 |
| single | 4 | 0.1 % | 1 | bbr | 87.6 | | 1166 | 55.7 | 5.39 |
| single | 4 | 1 % | 1 | cubic | 2.5 | | 66 | 54.0 | 0.50 |
| single | 4 | 1 % | 1 | bbr | 87.5 | | 3235 | 57.2 | 1.83 |
| pair | 4 | 0.25 | | bbr+cubic | 81.9 | 5.9 | 4150+732 | 55.8/56.0 | 4.57 |
| pair | 4 | 0.25 | | bbr+bbr | 48.6 | 43.2 | 8844+7848 | 57.8/57.9 | 5.98 |
| pair | 4 | 0.25 | | cubic+cubic | 49.5 | 36.1 | 513+284 | 55.0/55.3 | 7.09 |
| pair | 4 | 1 | | bbr+cubic | 74.0 | 19.6 | 732+897 | 78.9/78.6 | 3.84 |
| pair | 4 | 1 | | bbr+bbr | 43.2 | 50.0 | 5773+8369 | 88.7/88.7 | 3.21 |
| pair | 4 | 1 | | cubic+cubic | 56.6 | 38.6 | 74+59 | 86.8/86.8 | 4.97 |
| pair | 4 | 4 | | bbr+cubic | 22.4 | 72.9 | 69+200 | 209.8/209.5 | 9.63 |
| pair | 4 | 4 | | bbr+bbr | 49.3 | 43.6 | 10+19 | 90.4/89.9 | 12.67 |
| pair | 4 | 4 | | cubic+cubic | 46.6 | 46.7 | 101+110 | 211.0/211.4 | 8.15 |
| queued | 0 | fifo 1 | | bbr+cubic | 82.2 | 11.1 | 1945+251 | 83.7/83.4 | 0.68 |
| queued | 0 | fifo 1 | | bbr+bbr | 46.2 | 46.9 | 10372+10988 | 95.9/95.8 | 0.01 |
| queued | 0 | fifo 1 | | cubic+cubic | 47.2 | 48.1 | 314+306 | 89.5/89.5 | 0.00 |
| queued | 0 | fifo 4 | | bbr+cubic | 10.0 | 85.2 | 16+115 | 213.9/213.9 | 0.96 |
| queued | 0 | fifo 4 | | bbr+bbr | 46.9 | 46.2 | 0+0 | 106.5/106.6 | 0.00 |
| queued | 0 | fifo 4 | | cubic+cubic | 47.4 | 47.9 | 98+106 | 216.2/216.2 | 0.00 |
| queued | 0 | fq_codel | | bbr+cubic | 48.9 | 45.1 | 5172+17 | 77.6/51.5 | 0.03 |
| queued | 0 | fq_codel | | bbr+bbr | 46.5 | 46.7 | 660+1560 | 58.5/67.2 | 0.73 |
| queued | 0 | fq_codel | | cubic+cubic | 46.5 | 47.2 | 16+16 | 51.9/52.2 | 3.64 |
| queued | 1 | fifo 1 | | bbr+cubic | 80.3 | 13.0 | 1036+188 | 81.7/81.7 | 1.63 |
| queued | 1 | fifo 1 | | bbr+bbr | 46.2 | 46.7 | 10035+10468 | 94.6/94.6 | 1.38 |
| queued | 1 | fifo 1 | | cubic+cubic | 43.9 | 51.4 | 345+298 | 90.6/90.6 | 0.14 |
| queued | 1 | fifo 4 | | bbr+cubic | 9.8 | 85.5 | 23+126 | 215.3/215.3 | 0.01 |
| queued | 1 | fifo 4 | | bbr+bbr | 45.7 | 47.6 | 0+0 | 104.7/104.2 | 0.01 |
| queued | 1 | fifo 4 | | cubic+cubic | 60.9 | 34.3 | 109+61 | 216.8/216.8 | 0.00 |
| queued | 1 | fq_codel | | bbr+cubic | 48.9 | 45.0 | 5592+18 | 81.3/51.9 | 0.18 |
| queued | 1 | fq_codel | | bbr+bbr | 46.8 | 46.8 | 1665+1265 | 65.0/67.5 | 4.58 |
| queued | 1 | fq_codel | | cubic+cubic | 46.5 | 46.5 | 24+28 | 54.6/54.1 | 8.26 |
| queued | 2 | fifo 1 | | bbr+cubic | 82.3 | 11.2 | 1286+273 | 82.6/83.0 | 0.23 |
| queued | 2 | fifo 1 | | bbr+bbr | 42.9 | 50.3 | 9776+12459 | 95.6/96.2 | 0.02 |
| queued | 2 | fifo 1 | | cubic+cubic | 45.7 | 49.6 | 94+307 | 86.1/86.1 | 0.01 |
| queued | 2 | fifo 4 | | bbr+cubic | 5.3 | 89.7 | 9+114 | 220.8/220.5 | 2.16 |
| queued | 2 | fifo 4 | | bbr+bbr | 43.7 | 49.3 | 3+2 | 103.4/103.4 | 0.17 |
| queued | 2 | fifo 4 | | cubic+cubic | 33.1 | 62.2 | 58+118 | 214.4/215.7 | 0.31 |
| queued | 2 | fq_codel | | bbr+cubic | 48.2 | 45.2 | 2111+24 | 66.0/54.1 | 8.44 |
| queued | 2 | fq_codel | | bbr+bbr | 43.7 | 44.4 | 670+810 | 63.5/65.4 | 15.17 |
| queued | 2 | fq_codel | | cubic+cubic | 46.1 | 46.6 | 21+22 | 53.9/53.7 | 6.02 |
| queued | 3 | fifo 1 | | bbr+cubic | 55.8 | 38.6 | 540+912 | 80.4/80.0 | 7.12 |
| queued | 3 | fifo 1 | | bbr+bbr | 47.0 | 46.8 | 4226+4038 | 79.8/79.7 | 8.21 |
| queued | 3 | fifo 1 | | cubic+cubic | 44.1 | 51.1 | 34+151 | 90.8/90.7 | 0.32 |
| queued | 3 | fifo 4 | | bbr+cubic | 11.8 | 83.5 | 7+113 | 215.2/215.3 | 1.10 |
| queued | 3 | fifo 4 | | bbr+bbr | 47.3 | 46.1 | 0+0 | 102.7/102.7 | 0.30 |
| queued | 3 | fifo 4 | | cubic+cubic | 36.5 | 58.8 | 95+115 | 214.2/214.1 | 0.01 |
| queued | 3 | fq_codel | | bbr+cubic | 48.8 | 45.3 | 6254+17 | 79.0/51.8 | 0.33 |
| queued | 3 | fq_codel | | bbr+bbr | 46.7 | 46.7 | 1671+1196 | 66.8/66.5 | 2.13 |
| queued | 3 | fq_codel | | cubic+cubic | 47.6 | 46.4 | 13+15 | 52.2/51.9 | 4.09 |
| queued | 4 | fifo 1 | | bbr+cubic | 80.3 | 13.2 | 1168+198 | 83.3/82.8 | 0.55 |
| queued | 4 | fifo 1 | | bbr+bbr | 46.8 | 46.8 | 8556+8849 | 92.0/92.3 | 4.66 |
| queued | 4 | fifo 1 | | cubic+cubic | 49.8 | 45.1 | 261+470 | 85.2/85.1 | 6.55 |
| queued | 4 | fifo 4 | | bbr+cubic | 14.0 | 80.8 | 25+151 | 201.5/201.3 | 7.73 |
| queued | 4 | fifo 4 | | bbr+bbr | 43.7 | 49.5 | 0+0 | 97.3/97.3 | 3.21 |
| queued | 4 | fifo 4 | | cubic+cubic | 61.0 | 34.3 | 103+48 | 218.0/218.4 | 0.15 |
| queued | 4 | fq_codel | | bbr+cubic | 48.6 | 45.1 | 4705+21 | 81.4/53.2 | 3.42 |
| queued | 4 | fq_codel | | bbr+bbr | 46.4 | 47.3 | 653+1952 | 58.2/71.9 | 2.01 |
| queued | 4 | fq_codel | | cubic+cubic | 46.7 | 46.3 | 18+12 | 51.8/51.8 | 2.14 |

An earlier run of the path set (3 rounds, pairs of 40 s, on
`atomos-build14`) gave the same singles; its pairs are not used, as netem's
limit there held the delay line as well, so its buffers were not the ones
named. An earlier queue set (5 rounds, FIFO of one product and fq_codel,
on `atomos-build15`) gave BBR 80.4 and CUBIC 13.1 in the FIFO and 48.9 and
45.1 under fq_codel. Both scripts as run are beside this record; the
consoles and every run's output, these two earlier runs' included, are
not (above).

## Reading

- **On a path that loses packets, CUBIC collapses and BBR does not.** One
  loss in a thousand costs CUBIC nine tenths of its rate, one in a hundred
  97 %; BBR keeps 99 % and 96 % of its clean rate. On a clean path BBR
  carried about 2 % less than CUBIC and kept the round trip 29 ms lower,
  since it does not fill the queue; it retransmits more (about half a per
  cent of its segments), the price of probing for bandwidth.
- **Two BBR connections share evenly under every queue; two CUBIC ones on
  average.** BBR with BBR averaged an index of 0.998 or more in every
  cell; CUBIC with CUBIC averaged 0.93 to 1.0, a single run splitting as
  far as 31 to 64 Mbit/s.
- **BBR and CUBIC in one FIFO do not share, and the depth decides who
  wins.** In a queue of a quarter or one bandwidth-delay product BBR took
  74 to 87 Mbit/s and CUBIC 5 to 20 in every run but one; that one, of 7 %
  steal, split 55.8 to 38.6 and alone pulls the queue set's mean to 76.2
  and 17.4. In four products CUBIC filled the queue, the connections'
  round trip rose to 215 ms, and BBR fell to 5 to 14 Mbit/s (22 in the run
  of 9.6 % steal). Both are consistent with BBR's first version's known
  behaviour -- its standing queue costing CUBIC losses in a shallow
  buffer, its model taking CUBIC's full queue for the path in a deep one
  -- which its later versions were made for; Linux 6.12 carries the
  first.
- **fq_codel makes them share.** With a queue per flow, BBR beside CUBIC
  took 48.2 to 48.9 Mbit/s and CUBIC 45.0 to 45.3 in every run (index
  0.999), and CUBIC's round trip was 52.5 ms against the path's 50. BBR's
  own was 77 ms -- a standing queue of about 27 ms in its own flow -- and
  it retransmitted some 4,800 segments a run against CUBIC's 20: CoDel
  drops BBR's packets, and BBR's first version does not slow down for
  loss.
- **The steal.** Four of the nine runs of 7 % steal or more are their
  cells' outliers -- the two FIFO runs above, and two whose round trip was
  10 ms below their cells' -- so the headline figures of the BBR-and-CUBIC
  cells are the medians of five runs; the means are in the tables.

## Conclusion

1. **BBR is named on the ways out's default routes** (REQ-NET-811): what
   the machine itself sends or serves over the internet keeps its rate on
   a lossy path -- nine times CUBIC's at 0.1 % loss, 34 times at 1 %.
   Routes to the machine's own networks keep the kernel's default: the
   addendum names the ways out to the internet alone, and this record
   measured no local network.
2. **Fairness on a router comes from the way out's queue, not from the
   congestion control.** A router's own BBR connections share fairly with
   the CUBIC it forwards only where the bottleneck queues by flow; behind a
   single deep queue (a cable or DSL modem's, typically) they starve, and
   behind a shallow one they crowd out. M5.28's shaper -- the way out shaped
   just below its rate, with fq_codel or CAKE, so that the queue is the
   machine's -- is what makes the ways out fair; until it is built, the
   ways out's BBR carries this risk on a router with a deep queue upstream.
3. **The image is to load `tcp_bbr` before the manager starts.** The kernel
   would load it for the service, which holds `CAP_NET_ADMIN` in the first
   user namespace, but the manager reads the list once at its start and names
   BBR only where it is listed, so that no way out loses its default route
   to a refused write. A `modules-load.d` entry and the manager's unit
   after `systemd-modules-load.service` are the image's (roadmap M5.26,
   M21.27).

Check later: with BBR v3 in the kernel, rerun the pairs; with M5.28's
shaper built, rerun the queue set through it.

## The harness

Both as they were run. Two of their docstrings say less than the code
does: `lab.py` writes `out/results-<set>.jsonl` and `out/console-<set>.log`,
not `out/results.jsonl`; `guest.py` loads `sch_tbf` and `sch_fq_codel` as
well as the three modules its first lines name.

`lab/bbr/lab.py`, run on the build VM:

```python
"""The congestion control lab: one QEMU machine on the build VM whose root is
the VM's own over virtiofs (read-only) and whose kernel is Debian's generic
6.12, as atomos ships it; everything measured runs inside it (guest.py).

Outside: python3 -I lab/bbr/lab.py <rounds> <single seconds> <pair seconds> [<vcpus> [<set>]]
It enters a user and mount namespace of its own, boots the machine once,
follows its console to its end, and writes lab/bbr/out/results.jsonl and
the console beside it.
"""

import json
import os
import pathlib
import subprocess
import sys
import time

KERNEL = "/boot/vmlinuz-6.12.122+deb13-amd64"
LAB = pathlib.Path(__file__).resolve().parent
OUT = LAB / "out"


def inside(rounds, seconds, pair, vcpus, chosen):
    sock = OUT / "vfs.sock"
    virtiofsd = subprocess.Popen(
        ["/usr/libexec/virtiofsd", "--socket-path", str(sock), "--shared-dir", "/",
         "--sandbox", "none", "--readonly", "--cache", "auto", "--announce-submounts",
         "--log-level", "error"],
        stdout=subprocess.DEVNULL, stderr=open(OUT / "virtiofsd.log", "w"))
    deadline = time.monotonic() + 20
    while not sock.exists():
        if time.monotonic() > deadline:
            raise SystemExit("FAILED virtiofsd socket")
        time.sleep(0.1)
    console = OUT / f"console-{chosen}.log"
    append = (f"console=ttyS0 root=root rootfstype=virtiofs ro panic=-1 quiet "
              f"init={sys.executable} lab_rounds={rounds} lab_seconds={seconds} "
              f"lab_pair={pair} lab_set={chosen} -- -I {LAB / 'guest.py'}")
    memory = "2G"
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
         "-smp", str(vcpus), "-m", memory,
         "-object", f"memory-backend-memfd,id=mem,size={memory},share=on",
         "-numa", "node,memdev=mem",
         "-kernel", KERNEL, "-append", append,
         "-chardev", f"socket,id=vfs,path={sock}",
         "-device", "vhost-user-fs-pci,chardev=vfs,tag=root",
         "-display", "none", "-serial", f"file:{console}", "-no-reboot", "-nodefaults"],
        stdout=open(OUT / "qemu.log", "w"), stderr=subprocess.STDOUT)
    started = time.monotonic()
    single_runs = 3 * 2
    pair_runs = 3 * 3
    bound = 300 + rounds * (single_runs * (seconds + 5) + pair_runs * (pair + 5)) * 2
    status = "TIMEOUT"
    while time.monotonic() - started < bound:
        if qemu.poll() is not None:
            status = f"ENDED {qemu.returncode}"
            break
        time.sleep(2)
    else:
        qemu.kill()
    qemu.wait()
    virtiofsd.terminate()
    virtiofsd.wait()
    lines = console.read_text(errors="replace").splitlines()
    with open(OUT / f"results-{chosen}.jsonl", "w") as results:
        for line in lines:
            if line.startswith("@@bbr "):
                kind, _, value = line[6:].partition(" ")
                results.write(json.dumps({"kind": kind, "value": json.loads(value)}) + "\n")
    print(f"@@lab {status} after {time.monotonic() - started:.0f} s; "
          f"{sum(1 for line in lines if line.startswith('@@bbr '))} records", flush=True)
    sys.stdout.write((OUT / f"results-{chosen}.jsonl").read_text())
    if not any(line.startswith("@@bbr DONE") for line in lines):
        sys.stdout.write("\n".join(lines[-80:]) + "\n")
        raise SystemExit(1)


def main():
    rounds, seconds, pair = (int(value) for value in sys.argv[1:4])
    vcpus = int(sys.argv[4]) if len(sys.argv) > 4 else 4
    chosen = sys.argv[5] if len(sys.argv) > 5 else "path"
    if os.environ.get("LAB_INSIDE") == "1":
        inside(rounds, seconds, pair, vcpus, chosen)
        return
    OUT.mkdir(exist_ok=True)
    print(f"@@lab host {os.uname().nodename} {os.uname().release} cpus {os.cpu_count()}",
          flush=True)
    os.environ["LAB_INSIDE"] = "1"
    os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--mount", "--fork",
                          "--kill-child", sys.executable, "-I", __file__, *sys.argv[1:]])


if __name__ == "__main__":
    main()
```

`lab/bbr/guest.py`, the guest's PID 1:

```python
"""The congestion control lab's guest: PID 1 of a QEMU machine whose root is
the build VM's own, read-only over virtiofs, on Debian's generic kernel, so
that it may load tcp_bbr, sch_netem and veth, which no user namespace of the
build VM may.

Three network namespaces on two pairs of virtual wire, offloads off so that
the bottleneck sees every segment: C (the sender, 10.1.0.2), R (the path),
S (the receiver, 10.2.0.2 and 10.2.0.3). R holds the path: towards S a
bottleneck of 100 Mbit/s with 25 ms of delay, a buffer of a share of the
path's bandwidth-delay product and random loss (netem); towards C 25 ms of
delay, so that the round trip is 50 ms. C names its congestion control on
the route to each address of S (`congctl`), as the Network Manager names
BBR on a way out's routes; iperf3 sets none of its own, and says the one
its connection got.

Kernel command line: lab_rounds=<n> lab_seconds=<single run> lab_pair=<pair run>
lab_set=<path|queues>. `path`: single connections and pairs on the netem
path above. `queues`: pairs only, the path's whole round trip on S's
answers (netem on s0), the bottleneck a token bucket of 100 Mbit/s on R
towards S, and under it a FIFO of one or four bandwidth-delay products, or
fq_codel -- the queueing discipline alone told apart, as a router whose
way out is shaped (M5.28) holds the bottleneck itself.
"""

import ctypes
import json
import os
import subprocess
import sys
import time

RATE_MBIT = 100
DELAY_MS = 25  # each way: a round trip of 50 ms
BDP_PACKETS = RATE_MBIT * 1_000_000 * 2 * DELAY_MS // 1000 // 8 // 1500  # 416
LOSSES = ["0", "0.1", "1"]
SINGLES = ["cubic", "bbr"]
PAIRS = [("bbr", "cubic"), ("bbr", "bbr"), ("cubic", "cubic")]
BUFFERS = [0.25, 1, 4]  # shares of the bandwidth-delay product
# netem's limit counts the packets its delay holds as well as those queued
# for the rate: at 100 Mbit/s its 25 ms hold half a bandwidth-delay product.
DELAY_LINE = BDP_PACKETS // 2
QUEUES = [("fifo", 1), ("fifo", 4), ("fq_codel", None)]


def say(kind, value):
    print(f"@@bbr {kind} {json.dumps(value)}", flush=True)


def run(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if done.returncode != 0 and check:
        say("FAILED", {"argv": argv, "code": done.returncode, "stderr": done.stderr.strip()})
        sys.exit(1)
    return done.stdout


def ns(name, *argv, check=True):
    return run("ip", "netns", "exec", name, *argv, check=check)


def mounted():
    # By the call itself: the root comes from a user namespace on the host,
    # where root's files are nobody's, so mount(8)'s set-user-ID bit makes
    # it nobody here (measurement 0372's method).
    libc = ctypes.CDLL(None, use_errno=True)
    for path in ("/proc", "/sys", "/dev", "/run", "/tmp"):
        kind = {"/proc": "proc", "/sys": "sysfs", "/dev": "devtmpfs"}.get(path, "tmpfs")
        if libc.mount(kind.encode(), path.encode(), kind.encode(), 0, None) != 0:
            raise OSError(ctypes.get_errno(), f"mount {path}")
    fd = os.open("/dev/console", os.O_RDWR)
    for n in (0, 1, 2):
        os.dup2(fd, n)


def parameters():
    with open("/proc/cmdline") as f:
        words = f.read().split()
    found = dict(word.split("=", 1) for word in words if word.startswith("lab_"))
    return (int(found["lab_rounds"]), int(found["lab_seconds"]), int(found["lab_pair"]),
            found.get("lab_set", "path"))


def steal():
    with open("/proc/stat") as f:
        fields = [int(value) for value in f.readline().split()[1:]]
    return fields


def offloads_off(name, device):
    ns(name, "/usr/sbin/ethtool", "-K", device, "tso", "off", "gso", "off", "gro", "off")


def loaded(module):
    with open("/proc/modules") as f:
        return any(line.split()[0] == module for line in f)


def autoloaded():
    """Whether a writer holding CAP_NET_ADMIN -- this PID 1, root of the
    machine's first user namespace, as the Network Manager's service is --
    gets tcp_bbr loaded by naming it on a route, as the kernel's
    tcp_ca_find_autoload loads it (`request_module("tcp_%s")`)."""
    before = loaded("tcp_bbr")
    run("ip", "link", "set", "lo", "up")
    done = subprocess.run(["ip", "route", "add", "192.0.2.0/24", "dev", "lo", "congctl", "bbr"],
                          capture_output=True, text=True)
    say("autoload", {"loaded_before": before, "route_add": done.returncode,
                     "stderr": done.stderr.strip(), "loaded_after": loaded("tcp_bbr"),
                     "route": run("ip", "route", "show", "192.0.2.0/24").strip()})
    run("ip", "route", "del", "192.0.2.0/24", "dev", "lo")


def wired():
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    autoloaded()
    for module in ("veth", "sch_netem", "sch_tbf", "sch_fq_codel", "tcp_bbr"):
        run("modprobe", module)
    run("ip", "link", "set", "lo", "up")
    for name in ("C", "R", "S"):
        run("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "c0", "netns", "C", "type", "veth", "peer", "r0", "netns", "R")
    run("ip", "link", "add", "r1", "netns", "R", "type", "veth", "peer", "s0", "netns", "S")
    for name, device, address in (("C", "c0", "10.1.0.2/24"), ("R", "r0", "10.1.0.1/24"),
                                  ("R", "r1", "10.2.0.1/24"), ("S", "s0", "10.2.0.2/24")):
        ns(name, "ip", "addr", "add", address, "dev", device)
        ns(name, "ip", "link", "set", device, "up")
        offloads_off(name, device)
    ns("S", "ip", "addr", "add", "10.2.0.3/24", "dev", "s0")
    ns("S", "ip", "route", "add", "default", "via", "10.2.0.1")
    ns("R", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    ns("R", "tc", "qdisc", "add", "dev", "r0", "root", "netem", "delay", f"{DELAY_MS}ms",
       "limit", "100000")
    say("kernel", {"release": os.uname().release,
                   "available": run("cat", "/proc/sys/net/ipv4/tcp_available_congestion_control")
                   .strip(),
                   "default": run("cat", "/proc/sys/net/ipv4/tcp_congestion_control").strip(),
                   "bdp_packets": BDP_PACKETS, "cpus": os.cpu_count()})


def path(loss, buffer_packets):
    ns("R", "tc", "qdisc", "replace", "dev", "r1", "root", "netem", "delay", f"{DELAY_MS}ms",
       "loss", f"{loss}%", "rate", f"{RATE_MBIT}mbit", "limit",
       str(DELAY_LINE + buffer_packets))


def queued(discipline, buffer_bdp):
    """The bottleneck under a token bucket, the delay on S's answers."""
    ns("S", "tc", "qdisc", "replace", "dev", "s0", "root", "netem", "delay",
       f"{2 * DELAY_MS}ms", "limit", "100000")
    ns("R", "tc", "qdisc", "replace", "dev", "r0", "root", "pfifo_fast")
    ns("R", "tc", "qdisc", "del", "dev", "r1", "root", check=False)
    ns("R", "tc", "qdisc", "add", "dev", "r1", "root", "handle", "1:", "tbf", "rate",
       f"{RATE_MBIT}mbit", "burst", "64kb", "latency", "1s")
    if discipline == "fifo":
        ns("R", "tc", "qdisc", "add", "dev", "r1", "parent", "1:1", "pfifo", "limit",
           str(BDP_PACKETS * buffer_bdp))
    else:
        ns("R", "tc", "qdisc", "add", "dev", "r1", "parent", "1:1", "fq_codel")
    say("qdiscs", ns("R", "tc", "qdisc", "show").strip().splitlines()
        + ns("S", "tc", "qdisc", "show", "dev", "s0").strip().splitlines())


def routed(first, second):
    """C's routes to S's two addresses, each naming its congestion control."""
    for address, congestion in (("10.2.0.2/32", first), ("10.2.0.3/32", second)):
        ns("C", "ip", "route", "replace", address, "via", "10.1.0.1", "congctl", congestion)
    shown = ns("C", "ip", "route", "show")
    say("routes", shown.strip().splitlines())


def client(address, port, seconds):
    return subprocess.Popen(
        ["ip", "netns", "exec", "C", "iperf3", "-J", "-c", address, "-p", str(port),
         "-t", str(seconds), "-i", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finished(process):
    out, err = process.communicate()
    try:
        result = json.loads(out)
    except json.JSONDecodeError:
        return {"error": (out + err)[-2000:]}
    end = result.get("end", {})
    sent = end.get("streams", [{}])[0].get("sender", {})
    return {
        "received_bps": end.get("sum_received", {}).get("bits_per_second"),
        "sent_bps": end.get("sum_sent", {}).get("bits_per_second"),
        "retransmits": end.get("sum_sent", {}).get("retransmits"),
        "congestion": end.get("sender_tcp_congestion"),
        "mean_rtt_us": sent.get("mean_rtt"),
        "max_rtt_us": sent.get("max_rtt"),
        "min_rtt_us": sent.get("min_rtt"),
        "intervals": [interval.get("sum", {}).get("bits_per_second")
                      for interval in result.get("intervals", [])],
        "error": result.get("error"),
    }


def measured(kind, setting, processes):
    before = steal()
    results = [finished(process) for process in processes]
    after = steal()
    delta = [b - a for a, b in zip(before, after)]
    total = sum(delta[:8])
    say(kind, {**setting, "results": results,
               "steal": delta[7] / total if total else None, "jiffies": total})


def main():
    mounted()
    try:
        rounds, seconds, pair, chosen = parameters()
        wired()
        servers = [subprocess.Popen(["ip", "netns", "exec", "S", "iperf3", "-s", "-B", address,
                                     "-p", str(port)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                   for address, port in (("10.2.0.2", 5201), ("10.2.0.3", 5202))]
        time.sleep(1)
        for round_ in range(rounds if chosen == "path" else 0):
            for loss in LOSSES:
                path(loss, BDP_PACKETS)
                for congestion in SINGLES:
                    routed(congestion, congestion)
                    measured("single", {"round": round_, "loss": loss, "buffer_bdp": 1,
                                        "congestion": congestion},
                             [client("10.2.0.2", 5201, seconds)])
            for buffer in BUFFERS:
                path("0", max(2, int(BDP_PACKETS * buffer)))
                for first, second in PAIRS:
                    routed(first, second)
                    measured("pair", {"round": round_, "buffer_bdp": buffer,
                                      "first": first, "second": second},
                             [client("10.2.0.2", 5201, pair), client("10.2.0.3", 5202, pair)])
        for round_ in range(rounds if chosen == "queues" else 0):
            for discipline, buffer_bdp in QUEUES:
                queued(discipline, buffer_bdp)
                for first, second in PAIRS:
                    routed(first, second)
                    measured("queued", {"round": round_, "discipline": discipline,
                                        "buffer_bdp": buffer_bdp,
                                        "first": first, "second": second},
                             [client("10.2.0.2", 5201, pair), client("10.2.0.3", 5202, pair)])
        for server in servers:
            server.terminate()
        say("DONE", {})
    except Exception as error:  # the lab says why it stopped, whatever it was
        say("FAILED", {"error": repr(error)})
    finally:
        os.sync()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.reboot(0x4321FEDC)  # LINUX_REBOOT_CMD_POWER_OFF


if __name__ == "__main__":
    main()
```
