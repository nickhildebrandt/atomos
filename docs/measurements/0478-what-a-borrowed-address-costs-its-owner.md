# 0478 -- what a borrowed address costs its owner

**Date:** 2026-12-28
**Question:** A sender on a network the ingress program protects
([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)) borrows a
neighbour's hardware address and floods DHCP under it. How long after the
flood ends is the neighbour refused, how does that compare with what the
design says and with a client's retransmissions (RFC 2131, 4.1), and is it
long enough to mend? And did such a borrowing fail
`ingress:dhcp_flood/voice` on train O, as QA's look of it read the
consoles ("not asked: no client was leased before the flood")?
**Answer:** **One of the borrowed budget's intervals for the owner's next
message and two for a whole exchange -- 2 s and 4 s for a newcomer, 1 s
and 2 s for a client with a lease whose hardware address is borrowed too --
measured on the image's program in three boots, every verdict within what
the budget's generic cell rate algorithm gives at the moment it ran. That
is within a client's second retransmission at the latest, so nothing is
mended; the switch's own guard is what refuses the sender.** A client
with a lease whose address alone is borrowed loses nothing. The red on train O was no
borrowing: the flood claim ran on `voice` before the spoofed one, while
`private`'s Kea held `voice`'s port 67 by Kea 2.6.3's socket retry (the
block keavlan, on train D), and once more while `ingress:vlan_remade/voice`
had `voice`'s Kea without a socket for five seconds.

---

## The design, and what it predicts

The program holds a client's DHCP message to a budget per source, by the
generic cell rate algorithm (ITU-T I.371): a theoretical arrival time
advanced one emission interval by each message let through, and a
message refused while that time runs ahead of now by more than the burst
less one interval (`crates/atomos-ingress-definition/src/budgets.rs`).

- A message is a **known client's** where its `chaddr` is the frame's
  source and that source holds a lease: 60 a minute, five at once -- an
  interval of 1 s.
- **Any other** is a newcomer's, under its frame's source: 30 a minute, four
  at once -- an interval of 2 s.

So a sender that borrows a source spends what that source's owner is held
to, as far as it speaks as the owner does:

| The owner | What the sender borrows | The budget it spends |
| --- | --- | --- |
| holds a lease | its address, asking for other hardware addresses | a newcomer's under the address; the owner's own untouched |
| holds no lease | its address, asking for other hardware addresses | the newcomer's under the address: the owner's |
| either | its address and its hardware address in the message | the owner's: the two are one at layer 2 |

Decision 0086 says the first row and the third ("spoofing one client's
address at layer 2 always costs that client its share"); the second it does
not say. A flood leaves the budget's arrival time at most the burst's
intervals ahead of its end, however long it lasts. The owner's next message
is let through once that time is within the burst less one interval of
now -- within one interval after the flood -- and the one after it within
one interval more: a whole exchange, a discovery and a request (RFC 2131,
3.1), within two intervals after the flood.

## How it was measured

`xdp-verdicts` (docs/boot/testd.md) loads the image's own object, an
instance with maps of its own for each run, and runs frames by
`BPF_PROG_TEST_RUN` as arriving on the loopback; the program's clock in a
run is `bpf_ktime_get_ns`, the monotonic clock the daemon reads its own
instants from. For each borrowing
(`crates/atomos-testd/src/ingress/borrowed.rs`):

1. The flood: the budget's burst and one more, at once -- five frames from
   a newcomer's address, each asking for a made-up hardware address; six of
   a client's own discovery, the client entered as holding a lease. That
   leaves the budget as spent as a flood of any length leaves it at its
   end.
2. The owner's own discovery, every 100 ms by the daemon's monotonic
   clock counted from the moment the kernel asked for it -- the flood's
   last frame has run by then -- for two intervals and half a second: 45
   times, and 25.
3. Every frame's verdict judged by the algorithm: the frame ran at a
   moment between the instant it was handed to the kernel and the instant
   the kernel asked for the next. The budget's arrival time is carried as
   the earliest and the latest it can be after each frame let through; a
   frame must be let through where the latest runs ahead of its earliest
   moment by no more than the burst less one interval, must be refused
   where the earliest runs ahead of its latest moment by more, and may be
   either between; and each verdict narrows the time by what it says of
   it. A verdict outside that fails the claim, naming the frame; so does an
   owner let through fewer than twice while it asked.

- **Hardware:** Azure build VMs as the runs' placement chose them, each 64
  virtual processors of an AMD EPYC 9V45; the gateway a QEMU guest under KVM
  there. The hosts were in use by other runs: load per processor at each
  run's start 1.66, 0.58 and 1.11.
- **Software:** the image built from this block's tree, based on develop's
  `2f720c3710d`; kernel and program as the image ships them.
- **Command,** three times, each on a VM of its own choosing, from a
  checkout of the block's tree, run [as a QEMU test is
  run](README.md#running-a-records-commands):

  ```
  cargo test --locked -p atomos-cli --features qemu --test qemu -- \
      --exact a_prober_asks_a_gateway_what_only_its_networks_can_answer --nocapture
  ```

  and the gateway's line of `ingress:verdicts` read from the console the
  test's record keeps (`qemu-records/.../consoles/2-gateway-serial.log.gz`).

## Results

The owner let through again, and a second time, in milliseconds after the
flood, as the gateway's `ingress:verdicts` line said them; every verdict
of every run within what the budget gives, and the test passing:

| Run | Host | Newcomer, interval 2000 ms | Client with a lease, interval 1000 ms | Test |
| --- | --- | --- | --- | --- |
| 1 | atomos-build20 | 2001 and 4000 | 1000 and 2001 | passed, 531 s |
| 2 | atomos-build7 | 2006 and 4001 | 1000 and 2000 | passed, 532 s |
| 3 | atomos-build2 | 2000 and 4000 | 1000 and 2000 | passed, 605 s |

The prediction held to the asking's step: the owner's first frame let
through is the first asked once an interval has passed since the flood,
and the next the first once two have. The odd milliseconds are the
daemon's own lateness in handing a frame on a loaded host -- run 2's
first newcomer frame was handed 6 ms after its time -- not the program's:
the verdicts are judged at the moments the frames ran. An earlier run of
the same program, with the judging of a first draft, said the same, 2000
and 4000, 1000 and 2000.

## Compared with a client's retransmissions

RFC 2131 (4.1) has a client wait about 4 s before its first
retransmission, randomised by a second either way, then 8 s, doubling to
64 s. A client that asks as a flood ends meets the owner's budget like
this:

- Its discovery comes before the first interval is over: refused; its
  retransmission, 3 to 5 s later, comes after the first interval and is
  let through. Where it comes after the second interval too, its request
  is let through at once; where not, its request is refused and its
  retransmission, 3 to 5 s later, is let through -- the third try at the
  latest.
- Its discovery comes after the first interval: let through; its request
  is let through at once after the second, or at its first retransmission.

So the borrowed budget delays the owner's lease past the flood by at most
two retransmissions, and in most cases one. The brief's line -- "longer
than a client's second or third try, mend it" -- is not reached, and the
program keeps its budgets as decision 0086 has them.

## What stays possible, and what ends it

While the flood lasts the owner gets nothing: the program cannot tell its
messages from the sender's, which is the point of borrowing its address.
Holding a newcomer's messages that ask for itself apart from those that
ask for others under its address (a record keyed by both) would spare the
owner only from a sender that borrows the address and not the hardware
address in the message; a sender that borrows both is the owner to every
reader at layer 2. What refuses such a sender is the switch's own guard:
port security, which holds each port to the hardware addresses it learnt,
or IEEE 802.1X ([decision 0085](../decisions/0085-atomos-as-a-switch.md)).
docs/modules/ingress.md and the manual's page say so.

## The red that asked this

QA's look of train O (`refs/lanes/foldtraino-bcff9ccdea`) found
`a_router_refuses_what_its_threat_feed_lists_and_keeps_the_version_before`
red on `ingress:dhcp_flood/voice`: "not asked: no client was leased before
the flood", the client's three discoveries unanswered. Read with both
consoles of that run, the prober's and the gateway's, the two machines'
clocks 22.0 s apart (the prober's `ask020000a758ba` made at 313.03 s, that
client's discovery at the gateway's Kea at 291.09 s and 293.11 s):

- **The order on `voice` was the made-up flood first.** The prober asked
  `dhcp_flood/voice` at 207.5 to 226.0 s, `dhcp_flood_spoofed_source/voice`
  at 226.4 to 232.2 s and the double-tagged one at 232.6 to 238.4 s (its
  clients' namespaces), all three failing in that pass; asked again,
  `dhcp_flood/voice` at 282.1 to 287.9 s, then the spoofed one at 288.3 to
  315.3 s and the double-tagged one at 315.3 to 340.7 s, both holding. The
  failing client never followed a spoofed flood. (Its line was said at
  340.7 s, after the other two: the prober says a claim that fails once
  the settling window is over, 60 s from the end of the first pass at
  278.9 s.)
- **The first pass: `voice` had no DHCP server for 60 s.** `private`'s Kea
  (pid 645) started at 13.4 s with its interface down and retried every
  5 s; from 17.1 s its retries tried `voice` as well, a VLAN made after it
  started, failing on `voice`'s own Kea holding 10.30.0.1:67 -- 35 times,
  the last at 189.9 s. At 194.6 s `ingress:dhcp_held_back/voice` stopped
  `voice`'s Kea; `private`'s next retry took the port; `voice`'s new Kea
  (pid 4603, 198.3 s) failed "Address already in use - is another DHCP
  server running?" every 5 s until 258.5 s, when `ingress:late_port/private`
  stopped both. This is the Kea 2.6.3 defect the block keavlan proved and
  mended (its report; ISC's ChangeLog 2440): it is on train D, neither on
  develop nor on train O.
- **The second pass: a VLAN made again.** `ingress:vlan_remade/voice`
  started `voice`'s Kea (pid 8382) at 259.8 s before NetworkManager gave
  the VLAN its address ("the interface voice has no usable IPv4 addresses
  configured"); it opened its socket at the next retry, five seconds on.
  The client's three discoveries, at 260.2, 262.2 and 264.2 s (`private`'s
  Kea logged them, through the port's packet tap), all fell into that gap.

The spoofed flood's borrowed address is the known client's on purpose:
decision 0086 defines `ingress:dhcp_flood_spoofed_source/<n>` as a flood
"from the known client's borrowed source", and the claim's point is that
the client is still leased during it. The program keeps that client a
known client whatever the flood sends -- `xdp-verdicts`' scenario "a
client's source borrowed" holds it to its five at once right after -- so
the claims cannot spend each other's budget in either order. A search of
the prober's hardware addresses found no other sharing: the flood claims'
known client `02:00:00:00:a7:01`, their new clients `02:00:00:a7:xx:yy`,
their made-up flooders (`a7` in the third byte), the name claims'
`02:00:00:00:4e:01` to `:05`, the reflector's `02:00:00:00:7e:01` and the
PPPoE concentrator's `02:00:00:00:00:0a` are apart byte by byte.

## A second finding of the same consoles: the port's Kea answers a VLAN's clients

`private` is the untagged network of the gateway's port and `voice` the
VLAN 30 on it. `private`'s Kea answers `voice`'s clients through its own
packet socket on the port, with no socket on `voice` at all:

- On train O, at 73.1 s, the prober's `voice` client's discovery
  (transaction `0xa90bb34a`) reached both Keas; `voice`'s offered
  10.30.0.101, and `private`'s -- whose every try to open `voice` failed
  from 17.1 s to 189.9 s -- logged it "received ... on interface private"
  and offered 192.168.10.101. At 186 to 194 s it offered addresses of
  `private`'s pool, 192.168.10.104 to .126, to the made-up clients of a
  flood sent on `voice`.
- On the block keavlan's own tree (the gateway's console of its staged
  boot), where no Kea retries and `private`'s never tried `voice`: at 71.2 s the `voice`
  client's discovery `0x9f87410c` was offered 10.30.0.101 by `voice`'s Kea
  and 192.168.10.102 by `private`'s, "on interface private".

The kernel takes a VLAN's tag off into the socket buffer's metadata before
it hands a frame to the port's packet taps, and Kea's filter reads the
frame as untagged: the port's server hears every VLAN of the port. Its
offers leave untagged on the port, so a client on the VLAN never hears
them; a request naming the port's server, sent on the VLAN, would reach it
the same way -- a VLAN's sender could take addresses of the port's pool at
the VLAN's budgets (not measured here). keavlan's mend keeps each Kea's
sockets on its own interface and does not end this: it ends the first of
roadmap M0.389's two findings, the retry, and leaves the second, the port's
server answering a VLAN's clients, open. The socket filter that refuses a
frame whose tag the kernel took off is `SKF_AD_VLAN_TAG_PRESENT`, which
atomos's own LLDP socket is planned to use (roadmap M21.6).
