# 0372 -- Forwarded UDP coalesced on a router, and the ceilings that count every packet

**Date:** 2026-12-25
**Question:** Does a router forward more UDP -- a VPN's datagrams, HTTP/3's
-- when the kernel coalesces forwarded datagrams on receipt
(`rx-udp-gro-forwarding`, or `rx-gro-list`), and what does that do to the
firewall's limits that count packets: the per-sender ceilings on the
machine's own UDP services, and the declared rates on forwarded traffic? (archreview-r46's proposal X46-P2; the owner's
D-20261224-1434-22, "the router bundles VPN traffic".) Tailscale reports
about twice the throughput for forwarded WireGuard with the first feature;
this lab forwards plain UDP datagrams of a VPN's size, not WireGuard itself.
**Answer:**

- **Forwarding gains about 1.5 to 2 times, and costs a third to two fifths
  less processor -- indicative figures, from loaded build VMs.** A router
  with one processor forwarded a median 1.91 Gbit/s of saturating
  1,400-byte datagrams without coalescing and 3.88 Gbit/s with
  `rx-udp-gro-forwarding`; where a tunnel socket was open, the one
  configuration some ceilings stay exact in (below), 2.67 and 4.13 Gbit/s,
  1.55 times. The runs' ranges overlap, and the two medians without
  coalescing, which should be equal, differ by 40 %: the build VMs' load.
  At 1 Gbit/s offered the router was busy a median 81 % without and 49 %
  with it (59 % and 40 % with a tunnel socket), and without it lost up to
  45 % of the datagrams in the worst run. One coalesced packet carried 8 to
  16 datagrams at saturation (medians 10 to 14), 2 to 4 at 1 Gbit/s. One TCP
  stream is unchanged within the noise.
- **`rx-udp-gro-forwarding` dilutes every rate that counts packets of
  forwarded traffic, in every case.** A forwarded datagram has no socket on
  the router, so it is coalesced whatever else holds -- that is the
  feature's whole point -- and nftables counts each coalesced packet once.
  A rate of the forward chain counting packets, as a network's or a route's
  declared rate may (`Counted::Packets`), that lets 1,200 datagrams through
  in five seconds let **8,222 to 12,276** through, with or without a tunnel
  socket; without coalescing, 1,200 or 1,201.
- **It dilutes a ceiling of the machine's own services wherever the kernel
  does not find the receiving socket first.** Linux 6.12 looks a datagram's
  socket up at coalescing time only while a UDP tunnel socket of the
  datagram's address family is open on the machine (WireGuard up, or any
  socket that asked for `UDP_GRO`), and then finds only a socket that the
  destination address and port match. Without the lookup, it coalesces the
  machine's own datagrams as if they were forwarded: a ceiling that allows
  1,200 datagrams in five seconds let **5,958 to 26,238** through. With a
  tunnel socket open, a ceiling on a port a socket listens on let 1,200 or
  1,201 through, as with coalescing off. But datagrams the lookup does not
  find are coalesced all the same: limited broadcasts to a port no socket of
  that address holds -- a DHCP discover to `255.255.255.255:67` where the
  server reads its traffic from a packet socket, or binds its UDP socket to
  the network's own address -- reached a ceiling by hardware address as
  coalesced packets of **2.7 to 4.3** datagrams each, a tunnel socket open
  or not: the ceiling let its 1,200 coalesced packets through, some 3,200 to
  5,200 datagrams.
- **`rx-gro-list` dilutes the ceilings in every case** -- 5,929 to 30,879
  datagrams through the ceiling of 1,200, with or without a tunnel socket
  -- since the kernel coalesces into a list for any socket that has not
  asked for coalesced datagrams. It forwarded about as much as
  `rx-udp-gro-forwarding` and used the least processor at 1 Gbit/s (a
  median 29 % without a tunnel socket), but no gain is worth an open
  ceiling: it stays off (the kernel's default, and what Tailscale says
  too).

**Consequences:**

- The offloads have one writer, the network manager's reconciler (roadmap
  M5.26 and M5.27 as changed 2026-12-20; research atomos-network-manager's
  ownership table): this record is what its per-class offloads follow
  (47-netreconciler1, item 2). NetworkManager's keyfiles, which go with the
  switch (M21.27), get no `[ethtool]` section.
- Turning `rx-udp-gro-forwarding` on where it dilutes a ceiling or a rate
  is ruled out already: performance stands beneath security and comes from
  what does not touch it ([Q-340, Q-341](../QUESTIONS.md#settled)). What
  is left is a narrow place: a machine that forwards, keeps a WireGuard
  tunnel up the whole time it is on, declares no network or route rate that
  counts packets, and holds no ceiling on datagrams the lookup cannot find
  (it serves no DHCP and no other broadcast it reads from a packet socket or
  an address-bound socket) -- with a claim on the running machine for each
  of these, since the condition rests on where Linux looks a socket up. A
  router serving its networks' DHCP is outside it. Whether it is turned on
  there or nowhere is the owner's; off until he answers.
- **A service behind a per-packet ceiling must not ask for coalesced
  datagrams** (`UDP_GRO`): the kernel then coalesces for it whatever the
  card's features (read in the source below, not measured), and its ceiling
  counts coalesced packets, not datagrams. QUIC stacks may ask for it to
  receive faster (not read here); the brief of HTTP/3's flood guard
  (05-quicguard) is told the kernel's rule.

---

## Input

Three parties on two networks, the router a QEMU machine between two
network namespaces of the build VM:

```
client netns C               router (QEMU, 1 vCPU)              server netns S
tap0 10.1.0.2/24 --- lan 10.1.0.1/24 | wan 10.2.0.1/24 --- tap1 10.2.0.2/24
```

- **The router's kernel** is Debian's generic `6.12.122+deb13-amd64`, the
  flavour atomos ships, started directly (`-kernel`, no initramfs: it has
  virtiofs and FUSE built in). Its root is the build VM's own, read-only over
  virtiofs, so that its tools are Debian 13's as packaged: `iproute2`,
  `ethtool` 6.14.2, `nftables` 1.1.3, `iperf3` 3.18, Python 3.13.5.
- **Its cards** are two `virtio-net-pci` on tap devices with vhost-net, one
  queue each, `host_uso=off`, so that the router segments a coalesced packet
  in software on the way out (`tx-udp-segmentation: off [fixed]` in each
  boot's console), as a router with Intel 82571 cards (e1000e) does. igb
  offers UDP segmentation to the card from the 82576 on, the I350 included
  (`igb_main.c:3302-3303`), so on such a card the router's own share of a
  coalesced packet would be smaller still. IPv4 forwarding is on, which
  leaves `large-receive-offload` off.
- **Its ruleset** has atomos's shape (`atomos-modules` `firewall`): in
  input, above the state check, a per-sender ceiling counting every packet
  by address as the resolver's does (`openings::RESOLVER`: 200 a second,
  100 at once; the lab's burst is 200), and one by hardware address as
  DHCP's does, on a port no socket holds; then the state check; in
  forward, above the state check, a rate counting packets as a declared
  network or route rate does (`firewall::limits`, `nft_named_limit`), then
  the state check, one accepted direction, and the way out masqueraded:

```
table inet filter {
    set flood {
        type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1m;
    }
    set floodmac {
        type ether_addr; size 65535; flags dynamic, timeout; timeout 1m;
    }
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lan" udp dport 5300 update @flood { ip saddr limit rate over 200/second burst 200 packets } counter drop
        iifname "lan" udp dport 6700 update @floodmac { ether saddr limit rate over 200/second burst 200 packets } counter drop
        iifname "lan" udp dport 6700 counter accept
        ct state established,related accept
        ct state invalid drop
        iif lo accept
        iifname "lan" icmp type echo-request accept
        iifname "lan" tcp dport { 9, 5300 } accept
        iifname "lan" udp dport 5300 counter accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "lan" oifname "wan" udp dport 5202 limit rate over 200/second burst 200 packets counter drop
        ct state established,related counter accept
        ct state invalid drop
        iifname "lan" oifname "wan" ct state new counter accept
    }
}
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" masquerade
    }
}
```

- **Its configurations**, each in a boot of its own: coalescing *neither*
  (both features off, the kernel's default), *forwarding*
  (`ethtool -K <card> rx-udp-gro-forwarding on rx-gro-list off` on both
  cards), *list* (`rx-udp-gro-forwarding off rx-gro-list on`); each with and
  without a **tunnel socket**: `ip link add wg0 type wireguard; ip link set
  wg0 up`, which opens WireGuard's UDP sockets and nothing else (no peer, no
  address).
- `iperf3 -s -p 5300 -B 10.1.0.1` on the router is the service behind the
  address ceiling; nothing listens on port 6700. `iperf3 -s -B 10.2.0.2` in
  S receives the forwarded traffic, `iperf3 -s -p 5202 -B 10.2.0.2` the
  forwarded traffic under the rate.

## Hardware

Azure build VMs `atomos-build14` and `atomos-build8`: AMD EPYC 9V45, 64
vCPUs, 251 GiB, Debian 13 with kernel `6.12.122+deb13-cloud-amd64`, QEMU
10.0.13 with KVM (nested), virtiofsd 1.13.2. Both VMs were running other
lanes' gates at the time (load about 7 on build8, 40 to 60 on build14, read
before the runs), and the lab ran at niceness 19 as every run on them does:
the router's processor lost up to 39 % of a run to the host (36 % in the UDP
runs; steal time, read in the guest's `/proc/stat`). Each figure therefore
has its eight runs and a median, its busy share leaves the stolen time out,
and the figures are indicative: CONTRIBUTING's quiet, reserved machine for
speed figures is the router's own hardware, M5.27's measurement.

## Method

Unprivileged: the harness (`udpgro.py` below, started on the VM from the
block's tree as `python3 -I lab/udpgro.py 4 1`) enters a user, network
and mount namespace of its own (`unshare --user --map-root-user --net
--mount --fork --kill-child`, re-running itself with `LAB_INSIDE=1`),
mounts a tmpfs over `/run` for `ip netns`, and makes C and S. For each boot
it starts `virtiofsd` on the VM's root, makes `tap0` and `tap1` (`ip tuntap
add dev tapN mode tap vnet_hdr`), starts the router, waits a second for
QEMU to open them, moves `tap0` into C and `tap1` into S, and waits until
the router's console says `READY` and it answers a ping. Nothing of the
build VM's own network is touched.

```
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 1 -m 1G \
  -object memory-backend-memfd,id=mem,size=1G,share=on -numa node,memdev=mem \
  -kernel /boot/vmlinuz-6.12.122+deb13-amd64 \
  -append "console=ttyS0 root=root rootfstype=virtiofs ro panic=-1 quiet init=/usr/bin/python3 lab_gro=<off|fwd|list> lab_wg=<0|1> -- -I <lab>/router.py" \
  -chardev socket,id=vfs,path=<lab>/out/vfs-<n>.sock -device vhost-user-fs-pci,chardev=vfs,tag=root \
  -netdev tap,id=n0,ifname=tap0,script=no,downscript=no,vhost=on \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:01:01,host_uso=off \
  -netdev tap,id=n1,ifname=tap1,script=no,downscript=no,vhost=on \
  -device virtio-net-pci,netdev=n1,mac=52:54:00:00:02:01,host_uso=off \
  -display none -serial file:<lab>/out/router-<n>.log -no-reboot -nodefaults
```

The router's init (`router.py` below) mounts `/proc`, `/sys`, `/dev`,
`/run` and `/tmp` by the system call (the root comes from a user namespace,
where root's files are nobody's, so `mount(8)`'s set-user-ID bit would make
it nobody), loads `virtio_net`, names the cards by their hardware
addresses, writes the addresses, `net.ipv4.ip_forward=1`, the features and
the ruleset, opens the tunnel socket where asked, and answers on TCP port 9
with its `/proc/stat` `cpu` line, `/proc/net/snmp`'s `Udp:` lines,
`/proc/net/dev` and the ruleset's counters. Each workload is read before
and after:

| Workload | Command, in C |
| --- | --- |
| `udp_saturated` | `iperf3 -J -c 10.2.0.2 -u -l 1400 -b 0 -P 4 -t 10` |
| `udp_1gbit` | `iperf3 -J -c 10.2.0.2 -u -l 1400 -b 250M -P 4 -t 10` |
| `tcp_one` | `iperf3 -J -c 10.2.0.2 -t 10` |
| `local_flood` | `iperf3 -J -c 10.1.0.1 -p 5300 -u -l 200 -b 0 -t 5` |
| `forward_flood` | `iperf3 -J -c 10.2.0.2 -p 5202 -u -l 200 -b 0 -t 5` |
| `broadcast_flood` | `udpgro.py broadcast 5`: 300-byte datagrams from 10.1.0.2:6800 to 255.255.255.255:6700 for five seconds, as fast as one Python sender goes |

- **Forwarded throughput:** the datagrams the server received (`iperf3`'s
  `packets - lost_packets`) times 1,400 bytes, over iperf3's own duration
  of the run (10.006 to 10.222 s).
- **The router's busy share:** user, nice, system, irq and softirq over all
  but steal, from the guest's `/proc/stat`; the steal share is steal over
  all. One definition, the harness's `busy()` and `tables.py`'s, both
  below. (The first 48 boots' records carry a `busy` field the harness then
  computed with steal counted as busy; every table here is `tables.py`'s,
  computed from the raw `cpu` lines those records also hold, and the
  harness computes it so now.)
- **Datagrams per coalesced packet:** the frames the LAN card received
  (`/proc/net/dev`) over the forward chain's established counter, which
  counts what nftables saw.
- **What passed the address ceiling:** the datagrams the kernel delivered
  to the guarded socket, the router's `Udp: InDatagrams` plus
  `RcvbufErrors` (the datagrams that reached the socket and found its buffer
  full). **What passed the forward rate:** the same two counters of the
  server's namespace S, read before and after (iperf3's own count of a
  flood this lossy is not used). **The broadcast ceiling:** the coalesced
  packets it judged, its drop counter plus its accept counter, against the
  frames the LAN card received; nothing receives those datagrams, so the
  datagrams through are the accepted packets times their mean size, an
  estimate.
- **The oracle** of each ceiling and rate is its own token bucket: 200 at
  once and 200 a second for the time from the first datagram to the last,
  which iperf3 gave as 5.001 to 5.009 s (its opening datagram on the
  port comes some milliseconds earlier): 1,200 to 1,202. The Python
  sender's five seconds, timed on its own clock, gave 1,199 to 1,201. Every
  run of an exact configuration lies in 1,199 to 1,202; the claim the
  reconciler's brief asks for takes the same bound: burst plus rate times
  the flood's duration, plus or minus one packet per 5 ms of timing.

Order: four rounds on each VM; in each round the six configurations in
turn (without the tunnel socket *neither*, *forwarding*, *list*, then the
same three with it), each in a router booted for it. 48 boots in all, every
one READY, no `FAILED` in any console. The flood workloads were run again
after the review of this record, with the forward rate, the broadcast
ceiling and the server's counters added: `udpgro.py 3 1
off:0,fwd:0,list:0,off:1,fwd:1,list:1 local_flood,forward_flood,broadcast_flood`
on build8, three rounds, 18 boots, every one READY. (A first such run read
the forward rate's passing traffic from iperf3, which counted 1,985 to
3,576 for a rate that the router's own counters show passed 1,200: that
run's forward figures are not used.)

## Raw numbers

Each cell lists the four rounds in order.

### Forwarded UDP at saturation, Gbit/s received

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 2.62, 1.70, 0.57, 1.42 | 2.13, 1.01, 2.78, 3.84 | 1.91 |
| no | forwarding | 4.13, 2.59, 2.44, 3.64 | 5.86, 2.51, 5.90, 6.82 | 3.88 |
| no | list | 3.43, 2.78, 2.21, 3.38 | 6.50, 6.90, 4.90, 7.46 | 4.17 |
| yes | neither | 2.38, 2.25, 1.10, 2.15 | 3.97, 3.40, 2.99, 2.97 | 2.67 |
| yes | forwarding | 1.57, 5.49, 2.50, 3.97 | 4.29, 4.69, 3.64, 6.16 | 4.13 |
| yes | list | 3.77, 2.50, 3.06, 2.15 | 2.35, 3.18, 5.29, 6.76 | 3.12 |

### Forwarded UDP at saturation: the router's busy share

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 97 %, 95 %, 98 %, 93 % | 100 %, 99 %, 99 %, 100 % | 98 % |
| no | forwarding | 96 %, 88 %, 84 %, 92 % | 100 %, 93 %, 98 %, 100 % | 94 % |
| no | list | 97 %, 92 %, 83 %, 94 % | 100 %, 100 %, 97 %, 100 % | 97 % |
| yes | neither | 99 %, 98 %, 98 %, 96 % | 100 %, 100 %, 98 %, 99 % | 99 % |
| yes | forwarding | 92 %, 99 %, 90 %, 94 % | 97 %, 98 %, 93 %, 100 % | 95 % |
| yes | list | 95 %, 90 %, 92 %, 82 % | 84 %, 94 %, 99 %, 100 % | 93 % |

The processor is the limit, as intended.

### Forwarded UDP at saturation: the share stolen by the host

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 3 %, 14 %, 5 %, 20 % | 0 %, 5 %, 1 %, 0 % | 4 % |
| no | forwarding | 8 %, 14 %, 26 %, 9 % | 0 %, 19 %, 0 %, 0 % | 8 % |
| no | list | 4 %, 11 %, 30 %, 12 % | 0 %, 0 %, 7 %, 0 % | 6 % |
| yes | neither | 1 %, 7 %, 16 %, 8 % | 0 %, 0 %, 1 %, 0 % | 1 % |
| yes | forwarding | 13 %, 0 %, 15 %, 7 % | 6 %, 3 %, 6 %, 0 % | 6 % |
| yes | list | 4 %, 26 %, 11 %, 35 % | 30 %, 14 %, 1 %, 0 % | 12 % |

### Datagrams per coalesced packet at saturation

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 1.0, 1.0, 1.0, 1.0 | 1.0, 1.0, 1.0, 1.0 | 1.0 |
| no | forwarding | 10.7, 12.2, 15.3, 13.5 | 16.3, 9.3, 13.5, 15.8 | 13.5 |
| no | list | 11.1, 10.2, 14.7, 10.7 | 14.7, 13.8, 12.1, 16.2 | 13.0 |
| yes | neither | 1.0, 1.0, 1.0, 1.0 | 1.0, 1.0, 1.0, 1.0 | 1.0 |
| yes | forwarding | 9.9, 11.1, 14.3, 10.5 | 12.7, 10.7, 11.8, 13.4 | 11.5 |
| yes | list | 9.7, 8.9, 10.8, 15.5 | 14.3, 9.1, 8.3, 16.2 | 10.3 |

### Forwarded UDP at 1 Gbit/s offered: Gbit/s received

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 0.957, 0.997, 0.553, 0.987 | 0.971, 0.943, 0.947, 0.931 | 0.952 |
| no | forwarding | 0.999, 0.995, 0.993, 0.979 | 1.000, 1.000, 1.000, 0.998 | 0.998 |
| no | list | 0.999, 0.991, 0.991, 0.987 | 0.998, 1.000, 0.997, 1.000 | 0.998 |
| yes | neither | 0.973, 0.980, 0.937, 0.905 | 1.000, 1.000, 0.994, 0.997 | 0.987 |
| yes | forwarding | 0.992, 0.999, 0.959, 0.997 | 0.988, 1.000, 0.994, 1.000 | 0.996 |
| yes | list | 0.999, 0.994, 0.998, 0.990 | 1.000, 1.000, 1.000, 1.000 | 0.999 |

### Forwarded UDP at 1 Gbit/s offered: the router's busy share

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 81 %, 58 %, 95 %, 67 % | 80 %, 94 %, 65 %, 88 % | 81 % |
| no | forwarding | 44 %, 31 %, 83 %, 48 % | 33 %, 55 %, 62 %, 51 % | 49 % |
| no | list | 43 %, 15 %, 73 %, 44 % | 25 %, 33 %, 25 %, 21 % | 29 % |
| yes | neither | 56 %, 63 %, 74 %, 75 % | 40 %, 16 %, 67 %, 41 % | 59 % |
| yes | forwarding | 40 %, 39 %, 46 %, 58 % | 69 %, 35 %, 40 %, 29 % | 40 % |
| yes | list | 43 %, 81 %, 23 %, 48 % | 89 %, 53 %, 24 %, 20 % | 46 % |

### Forwarded UDP at 1 Gbit/s offered: the share stolen by the host

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 3 %, 4 %, 2 %, 5 % | 0 %, 0 %, 1 %, 0 % | 2 % |
| no | forwarding | 2 %, 13 %, 15 %, 23 % | 0 %, 1 %, 0 %, 5 % | 3 % |
| no | list | 2 %, 16 %, 19 %, 10 % | 2 %, 0 %, 4 %, 0 % | 3 % |
| yes | neither | 12 %, 5 %, 9 %, 6 % | 0 %, 0 %, 3 %, 1 % | 4 % |
| yes | forwarding | 17 %, 2 %, 36 %, 10 % | 14 %, 0 %, 9 %, 0 % | 9 % |
| yes | list | 0 %, 6 %, 16 %, 26 % | 9 %, 0 %, 0 %, 0 % | 3 % |

### Datagrams per coalesced packet at 1 Gbit/s offered

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 1.0, 1.0, 1.0, 1.0 | 1.0, 1.0, 1.0, 1.0 | 1.0 |
| no | forwarding | 2.2, 2.6, 3.6, 2.7 | 2.0, 2.0, 2.0, 2.1 | 2.1 |
| no | list | 2.1, 3.0, 3.6, 2.5 | 2.1, 2.0, 2.2, 2.0 | 2.2 |
| yes | neither | 1.0, 1.0, 1.0, 1.0 | 1.0, 1.0, 1.0, 1.0 | 1.0 |
| yes | forwarding | 3.0, 2.1, 3.7, 2.4 | 2.6, 2.0, 2.5, 2.0 | 2.5 |
| yes | list | 2.1, 3.8, 2.8, 2.7 | 2.4, 2.0, 2.0, 2.0 | 2.3 |

### One TCP stream, forwarded, Gbit/s received (the control)

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 18.7, 13.2, 12.0, 10.3 | 31.5, 17.6, 30.3, 32.5 | 18.2 |
| no | forwarding | 22.0, 4.2, 9.6, 11.5 | 33.3, 31.1, 29.3, 34.0 | 25.7 |
| no | list | 21.7, 8.8, 11.6, 14.8 | 28.9, 33.3, 30.8, 28.5 | 25.1 |
| yes | neither | 5.2, 19.7, 20.4, 15.0 | 28.1, 33.6, 16.7, 21.5 | 20.0 |
| yes | forwarding | 23.1, 18.4, 13.3, 10.3 | 16.1, 27.3, 14.4, 33.3 | 17.2 |
| yes | list | 29.9, 10.3, 11.7, 14.6 | 21.4, 28.0, 31.3, 29.5 | 24.7 |

The host hands TCP to the router already coalesced (virtio-net's receive
offload, `rx-gro-hw: on`, which forwarding keeps), so this row says only
that neither feature harms TCP; its spread is the build VMs' load (up to
39 % stolen in these runs).

### Datagrams that passed a ceiling of 1,200 in five seconds

| Tunnel socket | Coalescing | build14 | build8 | Median of 8 |
| --- | --- | --- | --- | --- |
| no | neither | 1,200, 1,201, 1,200, 1,200 | 1,201, 1,201, 1,201, 1,201 | 1,201 |
| no | forwarding | 15,330, 25,068, 26,238, 17,128 | 7,629, 5,958, 6,665, 7,294 | 11,479 |
| no | list | 6,662, 21,755, 30,879, 12,304 | 6,068, 6,105, 6,712, 13,561 | 9,508 |
| yes | neither | 1,201, 1,200, 1,201, 1,200 | 1,201, 1,201, 1,200, 1,201 | 1,201 |
| yes | forwarding | 1,201, 1,201, 1,201, 1,200 | 1,200, 1,201, 1,200, 1,200 | 1,200 |
| yes | list | 6,715, 17,027, 19,940, 12,865 | 10,738, 7,092, 5,929, 6,152 | 8,915 |

### Datagrams through a ceiling of 1,200 in five seconds, run again after the review (build8, three rounds)

| Tunnel socket | Coalescing | build8 | Median |
| --- | --- | --- | --- |
| no | neither | 1,200, 1,200, 1,201 | 1,200 |
| no | forwarding | 6,326, 8,916, 6,220 | 6,326 |
| no | list | 7,025, 15,522, 6,523 | 7,025 |
| yes | neither | 1,201, 1,201, 1,200 | 1,201 |
| yes | forwarding | 1,200, 1,200, 1,200 | 1,200 |
| yes | list | 6,472, 6,146, 6,506 | 6,472 |

### Forwarded datagrams through a forward-chain rate of 1,200 in five seconds (build8, three rounds)

| Tunnel socket | Coalescing | build8 | Median |
| --- | --- | --- | --- |
| no | neither | 1,200, 1,200, 1,201 | 1,200 |
| no | forwarding | 8,222, 9,034, 10,007 | 9,034 |
| no | list | 7,679, 24,457, 7,834 | 7,834 |
| yes | neither | 1,200, 1,200, 1,200 | 1,200 |
| yes | forwarding | 12,276, 9,285, 8,368 | 9,285 |
| yes | list | 8,156, 7,483, 6,828 | 7,483 |

### Broadcast to a port no socket holds: coalesced packets the ceiling by hardware address let through (build8, three rounds)

| Tunnel socket | Coalescing | build8 | Median |
| --- | --- | --- | --- |
| no | neither | 1,200, 1,200, 1,199 | 1,200 |
| no | forwarding | 1,200, 1,200, 1,200 | 1,200 |
| no | list | 1,200, 1,200, 1,199 | 1,200 |
| yes | neither | 1,200, 1,199, 1,200 | 1,200 |
| yes | forwarding | 1,199, 1,200, 1,199 | 1,199 |
| yes | list | 1,200, 1,200, 1,200 | 1,200 |

### Broadcast to a port no socket holds: datagrams per coalesced packet the ceiling judged

| Tunnel socket | Coalescing | build8 | Median |
| --- | --- | --- | --- |
| no | neither | 1.0, 1.0, 1.0 | 1.0 |
| no | forwarding | 2.7, 3.3, 2.8 | 2.8 |
| no | list | 2.8, 4.3, 3.0 | 3.0 |
| yes | neither | 1.0, 1.0, 1.0 | 1.0 |
| yes | forwarding | 2.9, 2.9, 3.1 | 2.9 |
| yes | list | 2.9, 2.8, 2.7 | 2.8 |

## Why the tunnel socket decides it

Read in Debian's `linux-source-6.12` (6.12.122), the source of the kernel
measured: `udp4_gro_receive` looks the datagram's socket up only while the
static key `udp_encap_needed_key` is on (`net/ipv4/udp_offload.c:745-746`),
which a UDP tunnel socket turns on, and so does `setsockopt(UDP_GRO)` on
any socket (`net/ipv4/udp.c:2830-2834`); IPv6 has a key of its own, which
WireGuard's IPv6 socket turns on. `udp_gro_receive`
(`udp_offload.c:653-664`) then coalesces a datagram with no socket found
when the card has `NETIF_F_GRO_UDP_FWD`, a datagram for a socket that asked
for `UDP_GRO`, and, with `NETIF_F_GRO_FRAGLIST`, any datagram whose socket
did not ask for it. So without the key no socket is ever found, and the
machine's own datagrams are coalesced as forwarded ones; with it, a
datagram whose destination address and port match no socket -- a forwarded
one, or a broadcast to a port no socket of that address holds -- is
coalesced all the same; the socket gets
them segmented again, but nftables has counted the coalesced packet once in
the hooks before. The measurements above are that reading's test: the
ceilings and the rate are exact in exactly the configurations the code
says.

## What it means

- The gain is real and of about the size reported, on a router whose
  processor is the limit; at a rate it carries anyway it is processor time,
  and so energy, saved -- by how much on the owner's EPYC 3151 with its
  I350 and 82571 cards is M5.27's measurement on that hardware, not this
  one's.
- The ceilings that keep a sender from flooding the machine's own services
  count every packet (`openings::Counting::EveryPacket`), and a network's
  or a route's declared rate may count packets of forwarded traffic.
  `rx-udp-gro-forwarding` dilutes every such rate, always, and every such
  ceiling except on datagrams for a socket the kernel's lookup finds while
  a UDP tunnel socket of their address family is open: a sender gets up to
  22 times a ceiling's allowance through, and 7 to 10 times a rate's.
  DHCP's ceiling is among the diluted ones wherever the server is not found
  by that lookup.
- `rx-gro-list` dilutes them everywhere and is not used.
- Not measured here: real cards, the XDP ingress program beside it
  (decision 0086: a native program runs before coalescing and sees every
  frame; the generic one that e1000e cards get runs after it), WireGuard
  itself (its tunnel through the router, and its own device as the
  receiving card for the tunnel's inner traffic), a socket that asks for
  `UDP_GRO` behind a ceiling, a socket bound to a specific address under a
  broadcast, multicast destinations (the reflector's), Kea itself (which of
  its sockets the lookup finds), what a packet socket receives of a
  coalesced packet, and IPv6.

**Repeat this measurement** whenever atomos's kernel moves to another
release line or is built from another configuration (05-kernelprofile),
since the rule above rests on where Linux looks a socket up.

## The harness

`udpgro.py`, run on the build VM:

```python
"""The UDP GRO forwarding lab: one QEMU router between two network namespaces
of the build VM, each joined to one of its cards by a tap device on
vhost-net, the router's root the VM's own over virtiofs (read-only), its
kernel Debian's generic 6.12 as atomos ships it.

Outside: python3 -I lab/udpgro.py <rounds> [<vcpus>]
It enters a user, network and mount namespace of its own (nothing of the VM's
network is touched) and runs every configuration in turn, round after round,
writing lab/out/results.jsonl and each boot's console.
"""

import json
import os
import pathlib
import socket
import subprocess
import sys
import time

KERNEL = "/boot/vmlinuz-6.12.122+deb13-amd64"
LAB = pathlib.Path(__file__).resolve().parent
OUT = LAB / "out"
ONLY = sys.argv[3].split(",") if len(sys.argv) > 3 else []
CHOSEN = sys.argv[4].split(",") if len(sys.argv) > 4 else []
WORKLOADS = [
    ("udp_saturated", ["-c", "10.2.0.2", "-u", "-l", "1400", "-b", "0", "-P", "4", "-t", "10"]),
    ("udp_1gbit", ["-c", "10.2.0.2", "-u", "-l", "1400", "-b", "250M", "-P", "4", "-t", "10"]),
    ("tcp_one", ["-c", "10.2.0.2", "-t", "10"]),
    ("local_flood", ["-c", "10.1.0.1", "-p", "5300", "-u", "-l", "200", "-b", "0", "-t", "5"]),
    ("forward_flood", ["-c", "10.2.0.2", "-p", "5202", "-u", "-l", "200", "-b", "0", "-t", "5"]),
    ("broadcast_flood", ["broadcast", "5"]),
]
CONFIGS = [(gro, wg) for wg in ("0", "1") for gro in ("off", "fwd", "list")]


def sh(*argv, check=True, capture=False):
    done = subprocess.run(argv, capture_output=capture, text=True)
    if check and done.returncode != 0:
        raise SystemExit(f"FAILED {' '.join(argv)}: {done.returncode} {done.stderr}")
    return done.stdout if capture else done.returncode


def ns(name, *argv, **kw):
    return sh("ip", "netns", "exec", name, *argv, **kw)


def ask_router():
    """What the router says of itself: run inside C."""
    with socket.create_connection(("10.1.0.1", 9), timeout=10) as s:
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    sys.stdout.write(data.decode())


def router_state():
    text = ns("C", sys.executable, "-I", str(LAB / "udpgro.py"), "ask", capture=True)
    lines = text.splitlines()
    cpu = [int(x) for x in lines[0].split()[1:]]
    udp = [line.split() for line in lines if line.startswith("Udp:")]
    snmp = dict(zip(udp[0][1:], (int(v) for v in udp[1][1:]))) if len(udp) == 2 else {}
    nft = [line[4:] for line in lines if line.startswith("nft ")]
    dev = {}
    for line in lines:
        if line.startswith("dev "):
            name, rest = line[4:].split(":", 1)
            fields = [int(v) for v in rest.split()]
            dev[name.strip()] = {"rx_packets": fields[1], "tx_packets": fields[9]}
    return {"cpu": cpu, "udp": snmp, "nft": nft, "dev": dev}


def server_udp():
    """The server's own count of the UDP datagrams it took in: S's
    `/proc/net/snmp`, which no tool's arithmetic stands between."""
    lines = [line.split() for line in ns("S", "cat", "/proc/net/snmp", capture=True).splitlines()
             if line.startswith("Udp:")]
    return dict(zip(lines[0][1:], (int(v) for v in lines[1][1:])))


def busy(before, after):
    """The router's busy share: user, nice, system, irq and softirq over all
    but steal (the time the host took from its processor); and steal."""
    delta = [a - b for a, b in zip(after["cpu"], before["cpu"])]
    total = sum(delta[:8])
    steal = delta[7]
    worked = delta[0] + delta[1] + delta[2] + delta[5] + delta[6]
    return {"busy": worked / (total - steal) if total > steal else None,
            "steal": steal / total if total else None,
            "jiffies": total}


def broadcast(seconds):
    """Same-size datagrams to the limited broadcast address, port 6700, as
    fast as one sender goes: run inside C."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("10.1.0.2", 6800))
    payload = bytes(300)
    sent = 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for _ in range(256):
            try:
                s.sendto(payload, ("255.255.255.255", 6700))
                sent += 1
            except BlockingIOError:
                pass
    sys.stdout.write(json.dumps({"sent": sent, "seconds": seconds}))


def iperf(*argv):
    text = ns("C", "iperf3", "-J", *argv, capture=True, check=False)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"error": text[-2000:]}


def workload(name, argv, record):
    server_before = server_udp()
    before = router_state()
    if argv[0] == "broadcast":
        text = ns("C", sys.executable, "-I", str(LAB / "udpgro.py"), "broadcast", argv[1],
                  capture=True)
        result = {"end": {"sum": json.loads(text)}}
    else:
        result = iperf(*argv)
    after = router_state()
    server_after = server_udp()
    end = result.get("end", {})
    record[name] = {
        "argv": argv,
        "router": busy(before, after),
        "before": before,
        "after": after,
        "server_udp": {k: server_after[k] - server_before[k] for k in server_after},
        "sum": end.get("sum"),
        "sum_sent": end.get("sum_sent"),
        "sum_received": end.get("sum_received"),
        "intervals": [i.get("sum", {}).get("bits_per_second") for i in result.get("intervals", [])],
        "error": result.get("error"),
    }


def boot(n, gro, wg, vcpus):
    sock = OUT / f"vfs-{n}.sock"
    virtiofsd = subprocess.Popen(
        ["/usr/libexec/virtiofsd", "--socket-path", str(sock), "--shared-dir", "/",
         "--sandbox", "none", "--readonly", "--cache", "auto", "--announce-submounts",
         "--log-level", "error"],
        stdout=subprocess.DEVNULL, stderr=open(OUT / f"virtiofsd-{n}.log", "w"))
    deadline = time.monotonic() + 20
    while not sock.exists():
        if time.monotonic() > deadline:
            raise SystemExit("FAILED virtiofsd socket")
        time.sleep(0.1)
    for tap in ("tap0", "tap1"):
        sh("ip", "tuntap", "add", "dev", tap, "mode", "tap", "vnet_hdr")
    console = OUT / f"router-{n}.log"
    append = (f"console=ttyS0 root=root rootfstype=virtiofs ro panic=-1 quiet "
              f"init={sys.executable} lab_gro={gro} lab_wg={wg} -- -I {LAB / 'router.py'}")
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
         "-smp", str(vcpus), "-m", "1G",
         "-object", "memory-backend-memfd,id=mem,size=1G,share=on", "-numa", "node,memdev=mem",
         "-kernel", KERNEL, "-append", append,
         "-chardev", f"socket,id=vfs,path={sock}",
         "-device", "vhost-user-fs-pci,chardev=vfs,tag=root",
         "-netdev", "tap,id=n0,ifname=tap0,script=no,downscript=no,vhost=on",
         "-device", "virtio-net-pci,netdev=n0,mac=52:54:00:00:01:01,host_uso=off",
         "-netdev", "tap,id=n1,ifname=tap1,script=no,downscript=no,vhost=on",
         "-device", "virtio-net-pci,netdev=n1,mac=52:54:00:00:02:01,host_uso=off",
         "-display", "none", "-serial", f"file:{console}", "-no-reboot", "-nodefaults"],
        stdout=open(OUT / f"qemu-{n}.log", "w"), stderr=subprocess.STDOUT)
    time.sleep(1)
    sh("ip", "link", "set", "tap0", "netns", "C")
    sh("ip", "link", "set", "tap1", "netns", "S")
    ns("C", "ip", "addr", "add", "10.1.0.2/24", "dev", "tap0")
    ns("C", "ip", "link", "set", "tap0", "up")
    ns("C", "ip", "route", "add", "default", "via", "10.1.0.1")
    ns("S", "ip", "addr", "add", "10.2.0.2/24", "dev", "tap1")
    ns("S", "ip", "link", "set", "tap1", "up")
    deadline = time.monotonic() + 120
    while "@@router READY" not in console.read_text(errors="replace"):
        if "@@router FAILED" in console.read_text(errors="replace") or qemu.poll() is not None \
                or time.monotonic() > deadline:
            raise SystemExit(f"FAILED router boot {n}: {console.read_text(errors='replace')[-3000:]}")
        time.sleep(0.2)
    deadline = time.monotonic() + 60
    while ns("C", "ping", "-c", "1", "-W", "1", "10.1.0.1", check=False) != 0:
        if time.monotonic() > deadline:
            raise SystemExit("FAILED router does not answer")
    server = subprocess.Popen(["ip", "netns", "exec", "S", "iperf3", "-s", "-B", "10.2.0.2"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    limited = subprocess.Popen(["ip", "netns", "exec", "S", "iperf3", "-s", "-p", "5202",
                                "-B", "10.2.0.2"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    return virtiofsd, qemu, (server, limited), console


def one(n, gro, wg, vcpus):
    virtiofsd, qemu, servers, console = boot(n, gro, wg, vcpus)
    record = {"boot": n, "gro": gro, "wg": wg, "vcpus": vcpus, "time": time.time()}
    try:
        for name, argv in WORKLOADS:
            if not CHOSEN or name in CHOSEN:
                workload(name, argv, record)
        record["console"] = [line for line in console.read_text(errors="replace").splitlines()
                             if line.startswith("@@router")]
    finally:
        for process in (*servers, qemu):
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        virtiofsd.terminate()
        virtiofsd.wait()
        ns("C", "ip", "link", "del", "tap0", check=False)
        ns("S", "ip", "link", "del", "tap1", check=False)
    with open(OUT / "results.jsonl", "a") as f:
        f.write(json.dumps(record) + "\n")
    print(f"@@lab boot={n} gro={gro} wg={wg} done", flush=True)


def inside(rounds, vcpus):
    sh("mount", "-t", "tmpfs", "tmpfs", "/run")
    sh("ip", "link", "set", "lo", "up")
    for name in ("C", "S"):
        sh("ip", "netns", "add", name)
        ns(name, "ip", "link", "set", "lo", "up")
    n = 0
    for _ in range(rounds):
        for gro, wg in CONFIGS:
            if ONLY and f"{gro}:{wg}" not in ONLY:
                continue
            n += 1
            one(n, gro, wg, vcpus)


def main():
    if sys.argv[1] == "ask":
        ask_router()
        return
    if sys.argv[1] == "broadcast":
        broadcast(float(sys.argv[2]))
        return
    rounds = int(sys.argv[1])
    vcpus = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    if os.environ.get("LAB_INSIDE") == "1":
        inside(rounds, vcpus)
        return
    OUT.mkdir(exist_ok=True)
    print(f"@@lab host {os.uname().nodename} {os.uname().release} cpus {os.cpu_count()}",
          flush=True)
    os.environ["LAB_INSIDE"] = "1"
    os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--mount",
                          "--fork", "--kill-child", sys.executable, "-I", __file__,
                          *sys.argv[1:]])


if __name__ == "__main__":
    main()
```

`router.py`, the router's init:

```python
"""The router of the UDP GRO forwarding lab: PID 1 of a QEMU guest whose root
is the build VM's own, read-only over virtiofs, on Debian's generic kernel.

Two cards: the LAN (52:54:00:00:01:01, 10.1.0.1/24) and the way out
(52:54:00:00:02:01, 10.2.0.1/24), IPv4 forwarding on, an atomos-shaped
ruleset: per-sender ceilings counting every packet above the state check in
input (the resolver's form, by address; DHCP's form, by hardware address, for
limited broadcasts to a port no socket holds), the state check, and in forward
a rate counting packets (a route's form), the state check and one accepted
direction, masqueraded on the way out.

Kernel command line: lab_gro=off|fwd|list, lab_wg=0|1.
"""

import ctypes
import os
import socket
import subprocess
import sys
import threading
import time

LAN_MAC = "52:54:00:00:01:01"
WAN_MAC = "52:54:00:00:02:01"

RULESET = """
flush ruleset
table inet filter {
    set flood {
        type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1m;
    }
    set floodmac {
        type ether_addr; size 65535; flags dynamic, timeout; timeout 1m;
    }
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lan" udp dport 5300 update @flood { ip saddr limit rate over 200/second burst 200 packets } counter drop
        iifname "lan" udp dport 6700 update @floodmac { ether saddr limit rate over 200/second burst 200 packets } counter drop
        iifname "lan" udp dport 6700 counter accept
        ct state established,related accept
        ct state invalid drop
        iif lo accept
        iifname "lan" icmp type echo-request accept
        iifname "lan" tcp dport { 9, 5300 } accept
        iifname "lan" udp dport 5300 counter accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "lan" oifname "wan" udp dport 5202 limit rate over 200/second burst 200 packets counter drop
        ct state established,related counter accept
        ct state invalid drop
        iifname "lan" oifname "wan" ct state new counter accept
    }
}
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" masquerade
    }
}
"""


def say(text):
    print(f"@@router {text}", flush=True)


def run(*argv, check=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    if done.returncode != 0 and check:
        say(f"FAILED {' '.join(argv)}: {done.returncode} {done.stderr.strip()}")
        sys.exit(1)
    return done.stdout


def console():
    # By the call itself: the root comes from a user namespace on the host,
    # where root's files are nobody's, so mount(8)'s set-user-ID bit makes
    # it nobody here.
    libc = ctypes.CDLL(None, use_errno=True)
    for path in ("/proc", "/sys", "/dev", "/run", "/tmp"):
        kind = {"/proc": "proc", "/sys": "sysfs", "/dev": "devtmpfs"}.get(path, "tmpfs")
        if libc.mount(kind.encode(), path.encode(), kind.encode(), 0, None) != 0:
            raise OSError(ctypes.get_errno(), f"mount {path}")
    fd = os.open("/dev/console", os.O_RDWR)
    for n in (0, 1, 2):
        os.dup2(fd, n)


def card(mac):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        for name in os.listdir("/sys/class/net"):
            with open(f"/sys/class/net/{name}/address") as f:
                if f.read().strip() == mac:
                    return name
        time.sleep(0.1)
    say(f"FAILED no card {mac}")
    sys.exit(1)


def features(device, gro):
    forwarding = "on" if gro == "fwd" else "off"
    fraglist = "on" if gro == "list" else "off"
    run("/usr/sbin/ethtool", "-K", device, "rx-udp-gro-forwarding", forwarding,
        "rx-gro-list", fraglist)
    shown = run("/usr/sbin/ethtool", "-k", device)
    for line in shown.splitlines():
        if any(k in line for k in ("generic-receive-offload", "rx-gro-list",
                                   "rx-udp-gro-forwarding", "large-receive",
                                   "rx-gro-hw", "tx-udp-segmentation")):
            say(f"feature {device} {line.strip()}")


def answer(connection):
    with connection:
        with open("/proc/stat") as f:
            cpu = f.readline().strip()
        with open("/proc/net/snmp") as f:
            snmp = [line.strip() for line in f if line.startswith("Udp:")]
        with open("/proc/net/dev") as f:
            dev = [line.strip() for line in f if ":" in line]
        ruleset = run("/usr/sbin/nft", "list", "ruleset", check=False)
        counters = [line.strip() for line in ruleset.splitlines() if "counter packets" in line]
        text = "\n".join([cpu, *snmp, *("dev " + d for d in dev),
                          *("nft " + c for c in counters)]) + "\n"
        connection.sendall(text.encode())


def serve():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("10.1.0.1", 9))
    listener.listen(8)
    while True:
        connection, _ = listener.accept()
        answer(connection)


def main():
    console()
    gro = os.environ.get("lab_gro", "off")
    wg = os.environ.get("lab_wg", "0") == "1"
    say(f"kernel {os.uname().release} gro={gro} wg={int(wg)}")
    run("/usr/sbin/modprobe", "virtio_net")
    lan, wan = card(LAN_MAC), card(WAN_MAC)
    run("/usr/sbin/ip", "link", "set", lan, "name", "lan")
    run("/usr/sbin/ip", "link", "set", wan, "name", "wan")
    run("/usr/sbin/ip", "link", "set", "lo", "up")
    run("/usr/sbin/ip", "addr", "add", "10.1.0.1/24", "dev", "lan")
    run("/usr/sbin/ip", "addr", "add", "10.2.0.1/24", "dev", "wan")
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
        f.write("1\n")
    for device in ("lan", "wan"):
        features(device, gro)
    with open("/tmp/ruleset.nft", "w") as f:
        f.write(RULESET)
    run("/usr/sbin/nft", "-f", "/tmp/ruleset.nft")
    if wg:
        run("/usr/sbin/ip", "link", "add", "wg0", "type", "wireguard")
        run("/usr/sbin/ip", "link", "set", "wg0", "up")
        with open("/proc/net/udp") as f:
            say(f"udp sockets {len(f.readlines()) - 1}")
    run("/usr/sbin/ip", "link", "set", "lan", "up")
    run("/usr/sbin/ip", "link", "set", "wan", "up")
    subprocess.Popen(["/usr/bin/iperf3", "-s", "-p", "5300", "-B", "10.1.0.1"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    threading.Thread(target=serve, daemon=True).start()
    say("READY")
    while True:
        try:
            os.waitpid(-1, 0)
        except ChildProcessError:
            time.sleep(60)


if __name__ == "__main__":
    try:
        main()
    except BaseException as why:  # PID 1 must not end: say it and stay
        say(f"FAILED {why!r}")
        while True:
            time.sleep(3600)
```

`tables.py`, which makes every table above from the records (`python3 -I tables.py build14=<results> build8=<results>`):

```python
"""The tables of measurement 0372, from the harness's results.

python3 -I tables.py <host>=<results.jsonl> ...

Every figure is computed here from the raw counters each boot recorded
before and after a workload; the busy share is the harness's `busy()`.
"""

import json
import statistics
import sys

ORDER = [("0", "off"), ("0", "fwd"), ("0", "list"), ("1", "off"), ("1", "fwd"), ("1", "list")]
NAME = {"off": "neither", "fwd": "forwarding", "list": "list"}


def busy(x):
    d = [q - p for q, p in zip(x["after"]["cpu"], x["before"]["cpu"])]
    total, steal = sum(d[:8]), d[7]
    return {"busy": (d[0] + d[1] + d[2] + d[5] + d[6]) / (total - steal),
            "steal": steal / total}


def counter(state, needle):
    for line in state["nft"]:
        if needle in line:
            return int(line.split("counter packets ")[1].split()[0])
    raise KeyError(needle)


def frames(x):
    return x["after"]["dev"]["lan"]["rx_packets"] - x["before"]["dev"]["lan"]["rx_packets"]


def metrics(x, workload):
    b, a, s = x["before"], x["after"], x["sum"] or {}
    out = busy(x)
    if workload in ("udp_saturated", "udp_1gbit"):
        out["gbit"] = (s["packets"] - s["lost_packets"]) * 1400 * 8 / s["seconds"] / 1e9
        out["per_packet"] = frames(x) / (counter(a, "established") - counter(b, "established"))
    elif workload == "tcp_one":
        out["gbit"] = x["sum_received"]["bits_per_second"] / 1e9
    elif workload == "local_flood":
        out["passed"] = (a["udp"]["InDatagrams"] - b["udp"]["InDatagrams"]
                         + a["udp"]["RcvbufErrors"] - b["udp"]["RcvbufErrors"])
    elif workload == "forward_flood":
        out["passed"] = x["server_udp"]["InDatagrams"] + x["server_udp"]["RcvbufErrors"]
    elif workload == "broadcast_flood":
        accepted = counter(a, "dport 6700 counter") - counter(b, "dport 6700 counter")
        units = counter(a, "@floodmac") - counter(b, "@floodmac") + accepted
        out["accepted"] = accepted
        out["per_packet"] = frames(x) / units
    return out


def table(rows, hosts, workload, key, fmt):
    print(f"\n### {workload}: {key}\n")
    print("| Tunnel socket | Coalescing | " + " | ".join(hosts) + " | Median |")
    print("| --- | --- | " + " | ".join("---" for _ in hosts) + " | --- |")
    for wg, gro in ORDER:
        cells, every = [], []
        for host in hosts:
            vals = [metrics(r[workload], workload)[key] for r in rows
                    if r["host"] == host and r["wg"] == wg and r["gro"] == gro and workload in r]
            every += vals
            cells.append(", ".join(fmt(v) for v in vals))
        if every:
            print(f"| {'yes' if wg == '1' else 'no'} | {NAME[gro]} | " + " | ".join(cells)
                  + f" | {fmt(statistics.median(every))} |")


def main():
    rows, hosts = [], []
    for argument in sys.argv[1:]:
        host, path = argument.split("=", 1)
        hosts.append(host)
        for line in open(path):
            row = json.loads(line)
            row["host"] = host
            rows.append(row)
    share = lambda v: f"{v * 100:.0f} %"
    count = lambda v: f"{int(v):,}"
    one = lambda v: f"{v:.1f}"
    for workload, key, fmt in [
        ("udp_saturated", "gbit", lambda v: f"{v:.2f}"), ("udp_saturated", "busy", share),
        ("udp_saturated", "steal", share), ("udp_saturated", "per_packet", one),
        ("udp_1gbit", "gbit", lambda v: f"{v:.3f}"), ("udp_1gbit", "busy", share),
        ("udp_1gbit", "steal", share), ("udp_1gbit", "per_packet", one),
        ("tcp_one", "gbit", one), ("tcp_one", "steal", share),
        ("local_flood", "passed", count), ("forward_flood", "passed", count),
        ("broadcast_flood", "accepted", count), ("broadcast_flood", "per_packet", one),
    ]:
        if any(workload in r for r in rows):
            table(rows, hosts, workload, key, fmt)


if __name__ == "__main__":
    main()
```
