# 0139 -- VRRP on the wire, and against keepalived

**Date:** 2026-12-21
**Question:** [Decision 0151](../decisions/0151-vrrp-a-state-machine-of-atomos-s-own.md)
makes VRRP 3 a state machine of atomos's own, with Q-378's two ways. Run on
real sockets between two members and a stranger, does it hold the breakers
of roadmap M21.11 -- a stranger's advertisements on the LAN, the pair's own
link lost, a priority of nought --, do its advertisements leave from the
virtual MAC address, how long does each handover take, and does it speak
VRRP 3 with another implementation: keepalived, Debian 13's, the peer
roadmap M21.11 names for stage 3 (A-3's one-off exploration)?
**Answer:** It holds all three, in each of three runs. A member that leaves
is followed in **611.9 to 658.5 ms** (the skew of priority 100 is
609.375 ms), and a member killed without a word in **3.560 to 3.566 s**
after the kill (the down interval of 3.609 s runs from its last
advertisement, which fell up to about 45 ms before the kill). A returning
primary takes its place back by preemption in **10.76 to 10.81 s**: its
preemption delay of ten intervals, then b's next advertisement and its
skew. An active member that hears a higher priority on the shared link
alone, the pair's link without carrier, steps down in **3.91 to 3.98 s**:
at the fourth advertisement of a's run, three intervals after the first
that reached it once the link mended, the challenge's threshold of two and
a half intervals lying between two advertisements. Both members'
advertisements on the shared link leave from the
virtual MAC address `00:00:5e:00:01:0a`, as tshark reads them off the
bridge, and the bridge learns that address on the new active member's port
at the handover. keepalived 2.3.3 and the router read each other's
advertisements both ways, checksums included: keepalived's leaving is
followed in 612.6 to 616.2 ms, and keepalived, started again, discards the
router's lower priority and preempts it: the router, which shares only the
LAN with it, steps down 6.59 to 6.62 s after keepalived's start, three
intervals after keepalived claims the address. keepalived's log holds no
complaint.

---

## Input and hardware

- This host: AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), Linux
  6.12.121+deb13-amd64, Debian 13, other blocks' builds running beside
  the runs.
- `crates/atomos-vrrp/tests/lab.rs` at this block's tree after the fixes of
  its independent review and of its security review (both 2026-12-21),
  debug build: each test runs itself
  again as root of a user, mount and network namespace of its own; members
  `a` (priority 200) and `b` (priority 100) and a stranger `s` are network
  namespaces on a bridge `lan` (192.0.2.0/24: a .2, b .3, s .66, the
  virtual address .1); `a` and `b` share a pair of virtual wire, `pair`
  (198.51.100.0/30). Each member is the test's binary run again in its
  namespace (`ip netns exec`): the `Router` over raw sockets of protocol
  112 -- one per link joined to the group, which it hears on; on the shared
  link one bound to the virtual router's macvlan link `vrrp10` of the
  virtual MAC address, which it sends on, and on the pair's link one bound
  to it --, the time to live 255, the link's carrier read every 50 ms, the
  macvlan link brought up with the virtual address on it while the member
  is active, and down without it otherwise. Interval one second, the
  preemption delay ten intervals (atomos-vrrp's default).
- keepalived 1:2.3.3-1 (amd64), Debian 13's, fetched with `apt-get
  download keepalived` and unpacked with `dpkg -x` into a directory of its
  own; its `/etc/keepalived/keepalived.config-opts`, without which it
  refuses to start ("Unable to read build config options file"), laid over
  the machine's `/etc` by an overlay in the test's mount namespace. Its
  libraries were the machine's; its output read by the lab as it ran.
- tshark 4.4.19 (Debian 13's) capturing on the bridge for three seconds,
  `bridge fdb show br lan` for its forwarding table.

## Method

```console
$ for run in 1 2 3; do
    ATOMOS_VRRP_KEEPALIVED=<unpacked> cargo test -p atomos-vrrp --test lab -- \
      --ignored --test-threads 1 --nocapture
  done
```

The three oracle tests and the keepalived measurement, each run three
times. Each run's log -- every line each member said, keepalived's own with
`--log-detail` -- was read back whole; times are those the lab heard the
lines at.

## Results

| Run | Left (priority 0) | Taken back (preemption) | Killed (down interval) | Shared link alone (challenge) | keepalived left | keepalived back |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 611.9 ms | 10.802 s | 3.560 s | 3.975 s | 613.9 ms | 6.619 s |
| 2 | 658.5 ms | 10.758 s | 3.566 s | 3.905 s | 612.6 ms | 6.606 s |
| 3 | 612.8 ms | 10.811 s | 3.566 s | 3.948 s | 616.2 ms | 6.590 s |

The lab holds a leaving to the skew and 300 ms, a kill to the down
interval less one interval and plus 300 ms, a preemption to its delay and
at most an interval, a's skew and 300 ms more, and a step down for the
shared link alone to no less than the challenge (2.5 s) and no more than
four intervals and 300 ms; every run fell within. A first batch of runs
after the security round failed once, in the stranger test's count of
b's moves (below); the test was mended to what the router now promises.
Then stage 2 on atomos-build ran the lost-way test once with a step down
after 4.96 s, where every run here had taken 3.94 to 3.97 s: one interval
more. The challenge's threshold then lay at three intervals exactly, on
the moment of the advertisement that completes the run, and that
advertisement had come a moment early; the next one decided. The
threshold now lies half an interval before (decision 0151), and these
three runs are all of the batch after that change.

- **The virtual MAC address**, three runs: tshark read at least two of a's
  advertisements in three seconds before the handover, and of b's after
  it, every one from `00:00:5e:00:01:0a`; the bridge had the address on
  `lan-a` before and on `lan-b` after. Sent from the card instead (the
  test's sending socket bound to `lan` for one run), tshark read a's
  card's own address and the test failed -- the check is no formality.
- **The stranger**, three runs: advertisements from its own address with
  priority 254 and 0, one forged from b's address with priority 254 and a
  leaving forged from a's address, each sent at once after a's own
  advertisement, for five seconds: neither member changed its state. Both
  said every stranger's packet ("sent from an address no member has on the
  link"), a said the forged b's ("with the priority 254, which the member
  does not advertise"), and b heard the forged leaving on the LAN alone and
  waited on, still hearing a on the pair's link. A packet forged from a
  member's own address never reached it: the kernel drops a source of its
  own as a martian. With the pair's link cut (no carrier), the same forged
  leaving made b active within the skew -- the second way is what holds
  --, and b stepped back down once it had heard a's higher priority on the
  shared link over three intervals. Before the security round, a's next
  advertisement sent b back at once, two moves at least in five seconds;
  the challenge holds b active for the three intervals, so that a first
  batch's assertion of two moves failed once, and the test now asserts the
  move and the step back down.
- **The pair's link lost**, three runs: no state changed in eight seconds;
  nor with the LAN cut between them (b's port taken off the bridge, its
  carrier kept). Both ways cut: b became active at once, both held the
  address; the LAN mended with the pair's link still down: b became backup
  3.91 to 3.98 s later, once it had heard a's higher priority on the LAN
  over three intervals -- shared evidence alone moves no active member at
  once.
- **keepalived** as a (priority 200, `state BACKUP`, `vrrp_version 3`,
  `advert_int 1`, its default of sending from the card's own address): it
  became master after its start; the router, b, stayed backup through eight
  seconds of its advertisements. Stopped with SIGTERM, keepalived logged
  "sent 0 priority", and b became active 612.6 to 616.2 ms later. Started
  again, keepalived logged "received lower priority (100) advert from
  192.0.2.3 - discarding" three times -- the router's advertisements, sent
  from the virtual MAC address, read and their checksum taken -- then
  became master; b, which shares only the LAN with it, stepped down 6.59
  to 6.62 s after keepalived's start: keepalived's own 3.2 s, and the three
  intervals b hears its higher priority over before it believes a shared
  link alone.
  keepalived's log held no word of a checksum, a version or a length.

## Reading

- A leaving is followed within four milliseconds of RFC 9568's skew in
  all but one run, and 49 ms after it in that one: the wire, the
  scheduler and a debug build on a loaded machine add nothing a client
  notices. A kill is followed after the down
  interval from a's last advertisement, which fell anywhere in the second
  before the kill: 3.6 s is the bound, not the mean. Measurement 0114's
  keepalived pair moved its address 0.6 s after a clean stop and 2.7 to
  2.9 s after a cut.
- A returning primary waits its preemption delay before it takes its place
  back (decision 0151): 10.76 to 10.81 s, where it took 3.23 to 3.27 s
  without the delay (this measurement's first runs, 2026-12-20). keepalived
  as configured here has no delay, and claims the address 3.2 s after its
  start; the router, sharing the LAN alone with it, yields three intervals
  later. The ten seconds
  are what a primary whose carrier or health flaps waits through before
  each move back; the property tests hold a carrier bouncing every five
  seconds to one move each way.
- The checksum over the pseudo-header is what keepalived and Wireshark
  compute: an implementation that sums the message alone (VRRP 2's way,
  Wireshark's option `vrrp.v3_checksum_as_in_v2`) would be refused by
  both, and by this reader.
- The challenge is the price of believing a shared link only as far as it
  goes: where a pair has no link of its own, or it has lost its carrier,
  a real partner that preempts and the member it preempts are both active
  for three intervals, about four seconds on the wire; where the link has
  carrier, nothing changes, as the handover and the preemption above show.
- A preemption costs the clients nothing they see -- the address moves
  between two live members within one interval -- but it moves the PPPoE
  session and the tunnel once more: the preemption delay's reason.
- What the lab does not show: the gratuitous ARP on the wire (a packet
  socket's address is M21.7's; the frame is held to Wireshark's dissector
  instead), a client's ARP answered from the macvlan link alone
  (`arp_ignore`, the reconciler's, M5.5), and a pair on booted images
  (M5.5's QEMU test).
