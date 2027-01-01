# 0599 -- What a virtual router's XDP attach costs on its uplink, and the offloads virtio keeps

**Date:** 2027-01-01
**Question:** speed-r5 measured on Debian's router that an XDP program attached natively
to a virtio-net card costs TCP forwarding most of its rate, and read it as
`virtnet_xdp_set` turning the guest offloads off (finding speed-r5-1). atomos attaches its
ingress program to every Ethernet network, the uplink too. On atomos's own image: what
does the program on the uplink cost -- TCP up and down through the NAT, 1,400-byte UDP at
saturation, the guest's processors -- against the same image with the program off the
uplink alone? Does an XDP program of any kind, one declaring fragments support included,
keep virtio's guest offloads in the kernel atomos ships, and on what does the code make
that depend? And what processor time does the router spend under `udp_sat` since
dhcpvlan (b2aa9f89841) made an untagged served network that shares its port with a VLAN
a link of its own above the port -- beside measurement 0549's figure from before it
(archreview-r152-8)? Figures and the kernel's facts only: which networks carry the
program is roadmap M5.49's, as amended 2027-01-01.
**Answer:**

Every ratio below is paired: a session over the mean of the two sessions of the
unchanged image (`base`) either side of it; "processor" is the guest's busy time of its
two processors a forwarded datagram. On this host three pairs in one direction happen by
chance about one time in four (measurement 0549, block udpgap's, not on
develop when this was written): a change whose pairs disagree is called unresolved.

- **The program on the uplink costs downloads about five sixths of their rate.** With
  the program off the uplink alone (`uplinkoff`), TCP from the server to the client
  (received on the uplink, one stream) ran at 28.3 Gbit/s (25.2-42.1, n=4) against
  4.58 (3.68-5.59, n=13): 6.46 times (5.42-8.28, 4 of 4 pairs higher), with 0.72 of
  the guest's busy time (0.55-1.08, 3 of 4 lower) -- about a ninth of the processor a
  bit -- and 2 retransmissions against 645 a session.
- **Uploads, received on `private`, which keeps its program, do not change:** 4.66
  Gbit/s (3.99-5.16) against 4.29 (3.49-5.42): 1.04 (0.96-1.26, 2 of 4 higher).
  The program on a card costs what that card receives; it is the served network's
  card that bounds an upload.
- **UDP at saturation is unresolved, at most a tenth:** 1,400-byte datagrams delivered
  0.86 (0.80-1.05, 3 of 4 lower), processor a datagram 1.08 (0.99-1.10, 3 of 4
  higher) with the uplink's program off -- the load is received on `private` and the
  uplink only sends; the direction of the lean is not what the mechanism predicts.
- **Why, by the kernel's source (Debian's linux 6.12.123-1, the router's kernel
  `6.12.123+deb13-amd64`, read in a throwaway guest; facts below):** attaching any
  XDP program to a virtio-net card whose guest offloads are on sends the device a
  control command that sets them all to none -- TSO4/6, ECN, UFO, CSUM and USO4/6 -- on
  the first attach, whatever the program declares: the clearing is conditioned only on
  no program being attached before and on the device having offloads at all
  (`drivers/net/virtio_net.c:5861-5866`, `:5579-5587`). A program declaring fragments
  support (`xdp.frags`, `BPF_F_XDP_HAS_FRAGS`) only passes the MTU check a
  single-buffer program fails (`:5814`); it keeps no offload. Nothing in the function
  depends on mergeable receive buffers or big packets for the clearing. While a program
  is attached, turning `rx-gro-hw` back on is refused with `EBUSY` (`:5942-5943`); on
  detach the offloads are restored (`:5846-5853`). No kind of program keeps them on this
  kernel: a program declaring fragments support would win nothing.
- **The router's processor time under `udp_sat` since dhcpvlan: no change resolved.**
  The unchanged image (no VLAN on `private`'s port, so no link) spent 8.89
  microseconds a forwarded datagram (6.80-11.47, n=13; 1.123 M delivered, 0.87-1.55 M),
  busy 0.406 of both processors (one at 0.81, the other under 0.01); 0549's unchanged
  image of develop 791a8dd49cb, before dhcpvlan, spent 8.32 (6.75-10.41, n=9; 1.163 M
  delivered) -- other sessions, another VM (atomos-build21 then, its load 35-351 over 0549's runs
  against 20-104 here), another kernel (6.12.122 then, 6.12.123 now): 7 % apart, within
  either run's spread. With dhcpvlan's link -- `private` a passthru macvlan above the
  port, `guests` VLAN 20 beside it, the port an active-backup bond (`bondvlan`, see
  below why a bond) -- 9.13 microseconds (7.68-10.72, n=4): 0.96 of the unchanged image
  (0.91-1.19, 3 of 4 lower); the same bond without the VLAN and so without the link
  (`bondplain`) 8.85 (7.84-9.85): 0.98 (0.87-1.11, 3 of 4 lower). The link costs
  nothing this lab can resolve at 1,400 bytes; every forwarded datagram is handled on
  one guest processor at 0.80-0.81 busy in every image.
- **The dhcpvlan shape of 0549's lab does not boot on develop 2e09ef8e6bc.** With
  `private` untagged and `guests` tagged on one card and no bond -- 0549's router,
  and the common shape of a home router -- the network's device never appears to
  systemd: `sys-subsystem-net-devices-private.device` times out at 104 s although
  NetworkManager reports the link `private` activated at 27.8 s, `atomos-kea@private`
  and `atomos-ingress@private` fail by dependency, the assessment says
  `[network-unprotected] ... private` and `[ingress-assessment-failed]`, and no client
  on `private` is given an address (run 1: both images; run 4: the journal). The same
  networks on a bond boot (`bondvlan`). Why is not proven here (see "Left open").
- **Downloads through a bond and the link are slower, not their processor:** TCP down
  0.55 (0.46-0.66, 4 of 4 lower) with the link above a bond, 0.70 (0.65-0.83, 4 of 4
  lower) for the bond alone; uploads 1.09 and 1.05. The bond's cost is not this
  record's question; it is stated because both bond images are compared with an image
  without one.

---

## Input

- **atomos:** develop 2e09ef8e6bc's `wired` router, as udpgap's lab built it
  (`routed::lab_udpgap_variants`, 0549): `uplink` a consumer by DHCP, `private` a
  provider, routes `private` to `uplink`, an SSH account `lab` (no administrator) for
  reading `/proc`, its vault opened by the hypervisor; 16 GiB and 2 processors; OVMF with
  Secure Boot, swtpm; the test daemon deferred, no claims ran. The router's kernel, read
  in each running guest: `6.12.123+deb13-amd64`, `Debian 6.12.123-1 (2026-12-29)`.
- **Images,** each built once by the lab with `ATOMOS_LAB_VARIANT` tags (read by the
  build; never committed) and its settings written by the lab test:

  | Image | Tags | Shape | What differs |
  | --- | --- | --- | --- |
  | `base` | `novlan` | `uplink` on 52:54:00:00:35:01, `private` untagged on 52:54:00:00:35:02; no `guests` | the unchanged image |
  | `uplinkoff` | `novlan,uplinkoff` | the same | `attached()` leaves out the consumer network: no program on `uplink` (the protection matrix told "absent by design" for it, or the build refuses) |
  | `bondvlan` | `bond2` | `private` untagged and `guests` VLAN 20 on an active-backup bond of 52:54:00:00:35:02 and a third card 52:54:00:00:35:03 on QEMU's user network | dhcpvlan's link: `private` a passthru macvlan above the bond `private_port` |
  | `bondplain` | `bond2,novlan` | `private` untagged on that bond; no `guests` | the bond without a VLAN, so without the link |
  | `vlan` (run 4) | none | 0549's shape: `private` untagged and `guests` VLAN 20 on one card | does not boot whole (above) |

  `novlan` also takes `guests` out of the project's `atomos.project.yaml` and
  `client.atomos.yaml`, or the build refuses a network nobody provides. A settings bond is
  two sockets or more (crates/atomos-settings/src/check.rs:131-135): hence the third card. The bond's active
  member (`active_slave enp0s5` where read) carried the lab's traffic in every session:
  each gave a lease and forwarded.
- **Verified on each running guest** by the lab account: `ip -d link show` --
  `base`: `uplink` and `private` each `prog/xdp id 61`; `uplinkoff`: `uplink` without
  `xdp`, `private` `prog/xdp id 59`; `bondvlan`: `prog/xdp` on `uplink` and both bond
  members, `private@private_port: macvlan mode passthru`; `bondplain`: the bond is
  `private`, no macvlan. Each image's boot says the same
  (`[ingress-attached] ... on the port 2 ... native` for `uplink` in every image but
  `uplinkoff`). The virtio cards have one queue pair ("XDP request 3 queues but max is
  1"), so the program runs without its own transmit queues.
- **Loads** (iperf3 3.18 in the client's namespace to the server's, 10 s each, a ping
  every 20 ms beside it): `tcp1` `-c 10.2.0.2 -p 5201 -t 10` (client to server, through
  the NAT); `tcp1_down` the same with `-R`; `udp_sat` `-u -l 1400 -b 0 -P 4 -t 10`. A
  session: the router wired in, a lease, DNS and a forwarded ping answered, 15 s
  settled, a 5-s idle ping, then `tcp1, tcp1_down, udp_sat` twice; a session's figure is
  the mean of its two repetitions.

## Hardware

atomos-build5: Azure, AMD EPYC 9V45, 64 processors (1 socket, 32 cores, 2 threads a
core), 251 GiB (122 GiB used by others at the start), Debian 13 with Linux
6.12.122+deb13-amd64, QEMU 10.0.13, KVM, vhost-net. Not quiet: its 1-minute load at
the loads was 20-104 (medians 34-44 by image); every comparison is paired within
minutes for that reason.

## Method

- **The lab** is 0549's (speed-r5's, measurement 0372's shape): the harness
  (`xdpwhere.py`, udpgap's `udpgap.py` with speed-r5's `tcp1` and `tcp1_down` loads
  added and the kernel and the links' XDP read at every session) enters a user, network
  and mount namespace of its own on the build VM, makes the client's namespace C and the
  server's S, a pair of tap devices on vhost-net for every router; all routers run at
  once and the measured one's pair is moved into C and S.
- **Paired by flanks:** each round measures `base`, then every other image each followed
  by `base` again, the order turned from one round to the next; 4 rounds, 25 sessions
  (run 3, one test, 2,594 s), all given a lease.
- **Processor:** the guest's busy share of its two processors (`/proc/stat`, the lab
  account's reading), overall and per processor; a forwarded datagram's processor is
  that share times two times the load's seconds over `Ip.ForwDatagrams`. No root in the
  guest: no BPF counters, no `ethtool -k` read.
- **The kernel's source:** Debian's source package `linux`, fetched by `apt-get
  source` inside a throwaway guest of Debian 13's pinned cloud image
  (`ci/cloud-machine.sh`, QEMU user-mode network) on atomos-build8, unpacked by
  `dpkg-source -x` with Debian's patches; no Debian patch touches
  `drivers/net/virtio_net.c`. Read for facts only (CONTRIBUTING §11), both the router's
  6.12.123-1 and 0549's 6.12.122-1, whose functions below are the same text one line
  earlier.

## Command lines

Each lab run, by `run-lab.sh <name> <rounds> <ATOMOS_LAB_ATOMOS>` in a user unit of its
own (`systemd-run --user --collect`), the tree the scratch worktree at develop
2e09ef8e6bc with the lab's diff staged (`git write-tree` 934bbc2be1ff):

```
ATOMOS_LAB_HARNESS=/srv/work/blocks/atomos-xdpwhere-lab/lab-xdpwhere/xdpwhere.py \
ATOMOS_LAB_OUT=/srv/work/blocks/atomos-xdpwhere-lab/target/xdpwhere-out/<name> \
ATOMOS_LAB_ATOMOS='base=novlan;uplinkoff=novlan,uplinkoff;bondvlan=bond2;bondplain=bond2,novlan' \
ATOMOS_LAB_ROUNDS=4 ATOMOS_LAB_LEASE_PATIENCE=240 ATOMOS_LAB_SETTLE=15 \
ATOMOS_LAB_ONLY=idle_ping,tcp1,tcp1_down,udp_sat \
ATOMOS_LAB_LOADS=tcp1,tcp1_down,udp_sat,tcp1,tcp1_down,udp_sat \
timeout 14000 nice -n 19 vm-qemu.sh ~/tcc/atomos-xdpwhere-lab -- \
  -p atomos-cli --features qemu --test qemu -- \
  routed::lab_udpgap_variants --exact --ignored --nocapture
```

Run 3 is the measurement (exit 0). Run 1 (`base=;uplinkoff=uplinkoff`, 0549's shape,
stopped after its first session gave no lease), run 2 (refused at the build: the
project still declared `guests`) and run 4 (`base=novlan;vlan=`, 1 round, lease patience
150 s, for the journal of 0549's shape) measured nothing. The release programs the
images are built with are vm-qemu.sh's release profile; the test harness (libtest, the
`qemu` feature of atomos-cli's `qemu` test target) only orchestrates. The kernel's
source (`kernel-source.sh`, in a unit of its own, `ATOMOS_KS_JOBS=debian:6.12.123-1`,
then `debian:6.12.122-1`):

```
VM_HOST=atomos-build8 VM_RUN_TIMEOUT=5000 timeout 5400 nice -n 19 \
  vm-run.sh ~/tcc/atomos-xdpwhere-lab -- bash -c "$(cat kernel-source.sh)"
```

## Raw numbers

**Run 3, per session** (TCP Gbit/s, the mean of two; UDP datagrams delivered in 10 s and
the guest's microseconds a forwarded datagram; the host's 1-minute load at `udp_sat`):

| # | Image | Up | Down | `udp_sat` | Load |
| --- | --- | --- | --- | --- | --- |
| 0 | base | 5.34 | 4.05 | 1.098 M, 9.55 | 54 |
| 1 | uplinkoff | 4.36 | 25.21 | 0.914 M, 10.17 | 36 |
| 2 | base | 3.74 | 3.90 | 1.175 M, 8.89 | 63 |
| 3 | bondvlan | 5.13 | 2.18 | 1.095 M, 8.79 | 45 |
| 4 | base | 4.16 | 3.68 | 0.960 M, 10.36 | 46 |
| 5 | bondplain | 4.69 | 2.99 | 1.042 M, 9.47 | 36 |
| 6 | base | 4.82 | 5.04 | 1.092 M, 9.21 | 40 |
| 7 | uplinkoff | 4.96 | 26.11 | 1.087 M, 9.03 | 31 |
| 8 | base | 4.29 | 4.60 | 1.347 M, 7.45 | 44 |
| 9 | bondplain | 4.65 | 3.29 | 1.283 M, 7.84 | 43 |
| 10 | base | 4.50 | 4.51 | 1.204 M, 8.25 | 37 |
| 11 | bondvlan | 5.10 | 2.94 | 1.309 M, 7.68 | 32 |
| 12 | base | 4.26 | 4.42 | 1.123 M, 8.47 | 37 |
| 13 | bondplain | 4.59 | 3.72 | 1.094 M, 8.22 | 33 |
| 14 | base | 3.49 | 4.58 | 0.907 M, 10.46 | 58 |
| 15 | uplinkoff | 5.16 | 42.09 | 1.100 M, 9.32 | 30 |
| 16 | base | 4.74 | 5.59 | 1.193 M, 8.28 | 27 |
| 17 | bondvlan | 5.19 | 2.85 | 1.045 M, 9.46 | 21 |
| 18 | base | 5.42 | 5.33 | 1.261 M, 7.59 | 25 |
| 19 | bondplain | 4.37 | 3.22 | 1.013 M, 9.85 | 50 |
| 20 | base | 4.63 | 4.61 | 1.051 M, 10.14 | 37 |
| 21 | bondvlan | 4.41 | 2.22 | 0.858 M, 10.72 | 50 |
| 22 | base | 4.06 | 4.94 | 0.874 M, 11.47 | 42 |
| 23 | uplinkoff | 3.99 | 30.55 | 1.002 M, 9.76 | 89 |
| 24 | base | 3.96 | 4.35 | 1.553 M, 6.80 | 61 |

**Medians (range), n sessions:**

| Image | n | TCP up | TCP down | `udp_sat` delivered | a datagram | Guest busy, `udp_sat` |
| --- | --- | --- | --- | --- | --- | --- |
| base | 13 | 4.29 (3.49-5.42) | 4.58 (3.68-5.59) | 1.123 M (0.874-1.553) | 8.89 us (6.80-11.47) | 0.406 (0.394-0.415) |
| uplinkoff | 4 | 4.66 (3.99-5.16) | 28.33 (25.21-42.09) | 1.045 M (0.914-1.100) | 9.54 us (9.03-10.17) | 0.404 (0.384-0.412) |
| bondvlan | 4 | 5.11 (4.41-5.19) | 2.54 (2.18-2.94) | 1.070 M (0.858-1.309) | 9.13 us (7.68-10.72) | 0.401 (0.389-0.415) |
| bondplain | 4 | 4.62 (4.37-4.69) | 3.25 (2.99-3.72) | 1.068 M (1.013-1.283) | 8.85 us (7.84-9.85) | 0.408 (0.375-0.416) |

**Paired ratios** (each pair, in session order):

| Image against `base` | TCP up | TCP down | `udp_sat` delivered | a datagram |
| --- | --- | --- | --- | --- |
| uplinkoff | 0.959, 1.088, 1.256, 0.996 | 6.346, 5.421, 8.282, 6.571 | 0.804, 0.891, 1.047, 0.826 | 1.102, 1.084, 0.995, 1.068 |
| bondvlan | 1.298, 1.162, 1.022, 1.015 | 0.575, 0.657, 0.523, 0.464 | 1.026, 1.125, 0.851, 0.892 | 0.913, 0.918, 1.193, 0.992 |
| bondplain | 1.044, 1.058, 1.185, 0.870 | 0.687, 0.722, 0.826, 0.648 | 1.015, 1.006, 1.078, 0.876 | 0.968, 0.998, 0.868, 1.111 |

**The guest's processors** (medians over sessions; the busier processor of each
repetition, then the other; busy and, in it, softirq, as shares of one processor):

| Load | Image | Busier: busy, softirq | Other: busy, softirq |
| --- | --- | --- | --- |
| `tcp1` | base | 0.835, 0.829 | 0.152, 0.148 |
| `tcp1` | uplinkoff | 0.884, 0.879 | 0.176, 0.172 |
| `tcp1` | bondvlan | 0.923, 0.921 | 0.286, 0.282 |
| `tcp1` | bondplain | 0.865, 0.861 | 0.191, 0.181 |
| `tcp1_down` | base | 0.890, 0.887 | 0.148, 0.144 |
| `tcp1_down` | uplinkoff | 0.476, 0.473 | 0.321, 0.318 |
| `tcp1_down` | bondvlan | 0.810, 0.807 | 0.218, 0.215 |
| `tcp1_down` | bondplain | 0.910, 0.905 | 0.298, 0.290 |
| `udp_sat` | base | 0.810, 0.808 | 0.004, 0.001 |
| `udp_sat` | uplinkoff | 0.807, 0.805 | 0.004, 0.001 |
| `udp_sat` | bondvlan | 0.804, 0.803 | 0.005, 0.002 |
| `udp_sat` | bondplain | 0.808, 0.807 | 0.011, 0.003 |

Both processors together, overall shares: `tcp1` base 0.527 (0.404-0.650), uplinkoff
0.574; `tcp1_down` base 0.561 (0.466-0.651), uplinkoff 0.399 (0.323-0.637); TCP
retransmissions a session down: base 645 (282-991), uplinkoff 2 (0-7.5). Idle, the
bond without a VLAN alone was busy 0.017 on its busier processor, 0.010 of it softirq
(the others 0.003-0.005): not looked into.

**0549, for comparison** (develop 791a8dd49cb, atomos-build21, 2026-12-30, the unchanged
image with `guests` on `private`'s card, before dhcpvlan): `udp_sat` 1.163 M delivered
(0.935-1.456), 8.32 microseconds a datagram (6.75-10.41), busy 0.399 (0.386-0.409), n=9.

## The kernel's facts

Debian's source package `linux` 6.12.123-1 (changelog `linux (6.12.123-1)
trixie-security`; `drivers/net/virtio_net.c` SHA-256 d498e6a6...2d1, 7,039 lines);
6.12.122-1's file (66e16179...df9) holds the same functions one line earlier. Cited as
`Linux 6.12.123 (Debian 6.12.123-1) drivers/net/virtio_net.c:<line>`:

- `:60-67`: the driver's list of guest offloads: GUEST_TSO4 (:61), ECN (:63), UFO
  (:64), CSUM (:65), USO4 (:66), USO6 (:67) (:62 not printed by the search, which
  matched only these names); at probe, each of them the device negotiated is set in
  `guest_offloads`, and `guest_offloads_capable` is set equal (`:6842-6845`).
- `virtnet_xdp_set` is `:5786-5904`, called for `XDP_SETUP_PROG` (`:5906-5916`).
  - `:5797-5807`: without VIRTIO_NET_F_CTRL_GUEST_OFFLOADS and with any of GUEST_TSO4,
    TSO6, ECN, UFO, CSUM, USO4, USO6 negotiated, an attach is refused, `EOPNOTSUPP`.
  - `:5814-5818`: a program without `xdp_has_frags` is refused `EINVAL` where the MTU
    is above one page less the XDP headroom, `skb_shared_info` and the Ethernet header
    (`max_sz`, `:5789-5791`). This is the one place
    `xdp_has_frags` appears in the function.
  - `:5825-5829`: fewer queue pairs than `curr + nr_cpu_ids` set the XDP transmit
    queues to none (the locked transmit mode; this lab's cards, one pair).
  - `:5861-5866`: with a program given, `xdp_enabled` is set and, on queue 0, where no
    program was attached before (`i == 0 && !old_prog`), `virtnet_clear_guest_offloads`
    is called. No other condition: not the program's flags, not mergeable buffers or
    big packets, not the MTU.
  - `:5846-5853`: with no program given, `virtnet_restore_guest_offloads` on queue 0.
  - `:5888-5892`: on a failed detach the offloads are cleared again.
- `virtnet_clear_guest_offloads` (`:5579-5587`): returns at once where
  `guest_offloads` is empty; else sets the offloads to 0 -- all of them, CSUM too --
  through `virtnet_set_guest_offloads` (`:5557-5577`), the control command
  VIRTIO_NET_CTRL_GUEST_OFFLOADS / `_SET` (`:5570-5571`). `virtnet_restore_guest_offloads`
  (`:5589-5597`) sets `guest_offloads` back.
- `virtnet_set_features` (`:5934-5968`): a change of NETIF_F_GRO_HW while
  `xdp_enabled` returns `EBUSY` (`:5942-5943`).
- NETIF_F_GRO_HW is a feature of a device with GUEST_TSO4 (and the others of `:6582`)
  and switchable where CTRL_GUEST_OFFLOADS is negotiated (`:6582-6586`).

atomos's program is `SEC("xdp")` (crates/atomos-ingress-definition/data/xdp/ingress.c:474),
no fragments support: it would be refused on a card whose MTU is above `max_sz`; it
clears the offloads as any program does.

## Conclusion

- The program's place decides a virtual router's download rate: on the uplink it costs
  about five sixths of it (6.5 times less), on the served network's card it bounds
  uploads at the same 4-5 Gbit/s. M5.49 as amended 2027-01-01 (the program only where a
  protection needs it, D-20261230-2010-6) gets the download rate back on a router whose
  uplink hears no DHCP client and no LLDP receiver it must guard; on a DHCP uplink the
  ruling keeps the program, and its cost, until that client's socket refuses tagged
  frames itself (46-dhcpengine). The documentation states the cost with these figures.
- No program kind keeps virtio's receive offloads on Linux 6.12.123: fragments support
  changes only the MTU bound. Nothing to build in atomos's loader or object reader for
  this kernel; Linux 7.3, the base line's, is not read here.
- dhcpvlan's single-card shape failing to boot is a defect of develop, for the
  coordinator to place (not xdpwhere's to mend): it takes every served untagged network
  that shares its only card with a VLAN off DHCP.
- **Repeat** on the router's hardware for the rates (speed in a virtual machine is
  no verdict on hardware, and a physical card's XDP support is the driver's own), on
  Linux 7.3 once the router boots it, and here whenever the program's places change.

## Left open

- **Why dhcpvlan's single-card shape loses its device** is not proven. What was seen:
  NetworkManager activated the link `private` (a passthru macvlan above the card, which
  the card's `.link` file names `private_port` by `PermanentMACAddress=`,
  crates/atomos-settings/src/profiles.rs:893-912, the file's `Name=` at :911), and systemd never saw a device
  `private`. One reading to test, not read in the kernel here: a passthru macvlan takes
  its lower card's address and, with it, how that address was assigned, so it reports
  the card's permanent address; udev then applies the card's `.link` file to it, whose
  `Name=private_port` is taken. Above a bond the lower device's address is the bond's
  own, not a permanent one, which would explain why `bondvlan` boots. Run 4's journal
  (`atomos-vlan-journal.export`) is the evidence to read for udev's words.
- The offloads' state was not read in the guest (`ethtool -k` needs a tool the lab
  account may lack; not tried). The rates and the source agree; the live flag is not
  shown.
- QEMU's threads by name: the harness's sum of the virtual processors' threads read 0
  (their names no longer match `CPU n/KVM`); QEMU's own processor is not reported.

## The harness

Never committed (a lab of a measurement): 0549's `routed::lab_udpgap_variants` with its
tap card, `nsenter` and recipe-store and concordance relaxations (udpgap's diff, mended
to develop 2e09ef8e6bc: the vault by `kept::machine_own`, three conflicts), the tags
`uplinkoff` (in `atomos_config::ingress::attached` and the protection matrix's
`without_hardware_address`), and `novlan` and `bond2` (in the lab test, the router's
and the project's files and the third card). Kept with the block xdpwhere's evidence,
outside the repository: `lab-xdpwhere.diff`, `xdpwhere.py`,
`run-lab.sh`, `analyze-xdpwhere.py`, `kernel-source.sh`, every run's log, the tables,
and run 3's and run 4's journals and consoles.
