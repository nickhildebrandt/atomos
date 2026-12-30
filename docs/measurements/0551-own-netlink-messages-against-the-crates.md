# 0551 -- atomos-netlink's own route messages against netlink-packet-route

**Date:** 2026-12-30; run 2 and the amended answer the same day
**Question:** Before `netlink-packet-core` and `netlink-packet-route` leave
the locks (roadmap M3.332; decision 0121 amended; Q-725's grant spent), do
atomos-netlink's own messages of the route family read what the crates
read and write what they wrote? Both are compared over the kernel's answers
of a namespace and by property: every message type, an attribute no reader
knows, cut-off lengths, a bond's ports. And are the counts of a dump read
and of a plan's requests written no worse?
**Answer:** Over the kernel's answers both read the same objects from
every message: 13 links (a bond and its two ports among them), 2 bridge
VLAN messages, 10 addresses, 29 routes (one with two next hops, one
through `RTA_VIA`), 11 rules and 9 neighbours. Cut off at every length
(24,596 messages) and with an unknown attribute put in at each
attribute's place (820), both read alike. Of 24,596 messages with one byte
turned, 24,081 read alike. In 488 the own reader reads a message the
crate refused: an attribute no reader takes is never an error
(REQ-NETLINK-31), and a congestion control's name is read as the bytes the
kernel wrote. In 13 it refuses one the crate read: an attribute it reads,
in a size its type does not have. In 14 both read, differently:
the own reader takes `rtvia_family` as two bytes, as `struct rtvia` lays
it out, and takes a link's IPv4 settings whatever family byte the header
carries. Of 200,000 rules drawn, both write the same bytes. Of 200,000
routes, 40,066 are the same bytes; the rest differ only in
`NLA_F_NESTED` on `RTA_METRICS`, which the own writer sets as the kernel
asks of a nest, and both readers read both alike. The counts are better:
a dump read 1,078.4 M to 952.9 M instructions (-11.6 %), a plan's
requests written 168.8 M to 127.0 M (-24.7 %). A dump also reads faster,
2.41 s to 1.56 s. A plan's requests take longer, 0.23 s to 0.57 s for
1.6 million requests, about 0.2 µs more each. The time goes to wiping
each request's buffer (decision 0156), which the crate never did.
*Amended by run 2:* the wipe is now kept for a request that carries a
key alone (decision 0156, amendment of 2026-12-30). A plan's requests now
take 0.13 to 0.14 s against the crates' 0.18 to 0.21 s on the same host,
and 132.9 M instructions against their 168.8 M. The old wipe cost was
mostly glibc's AVX-512 `memset` on that host. With that `memset` switched
off, the old build's plan took 0.14 to 0.22 s, not 0.61 to 0.63 s.

---

## Input and hardware

- **Both readers and writers:** atomos-netlink at the landing
  (`refactor(netlink)!: speak to the kernel's network by our own crate`,
  "after"), and the same crate as the line had it before, on
  `netlink-packet-route` 0.34.0 and `netlink-packet-core` 0.9.0 ("before"),
  copied as a crate of its own (`atomos-netlink-before`) into a scratch
  tree. Neither the copy nor the comparison lands. Both are kept at the
  lane's ref `foldtraint3-netcompare` (e7d2a033291), as are the
  comparison's test file `crates/atomos-netlink-compare/tests/compare.rs`
  and its run script.
- **The kernel's answers:** a namespace of the run's own (`unshare -rn`),
  made by `ip` and `bridge`: the loopback; a dummy `d0` with two IPv4
  addresses and one IPv6 address; a virtual wire `v0`/`v0p`, `v0` a port
  of the VLAN-filtering bridge `br0` (VLAN 10 its own and untagged, 20 to
  23, learning off, isolated); a VLAN `d0.7`; a macvlan `mv0` (bridge
  mode, MTU 1400); a bond `bo0` (active-backup) with the dummies `d1` and
  `d2` as its ports; a VXLAN `vx0`, a WireGuard `wg0` and a `tun` link
  `tn0`. Routes: through a router, of table 100 with an MTU and a
  congestion control (`cubic`: the namespace had no `bbr`), a blackhole,
  IPv4 through an IPv6 neighbour (`RTA_VIA`), two next hops, IPv6 routes
  of two tables. Rules: a firewall mark with a mask, a suppressed prefix
  length, an inverted source, an IPv6 mark. Neighbours: permanent,
  reachable and `NOARP` ones. Dumped with after's requests: links,
  links of the bridge family with their VLANs (`route::bridge_vlans`),
  addresses, routes, rules and neighbours (90 messages).
- **Hardware:** the comparisons on `atomos-build17`, the counts and the
  times on `atomos-build8`: AMD EPYC 9V45 96-Core Processor, 64
  processors, Linux 6.12.122+deb13-cloud-amd64, iproute2 6.15.0, through
  `vm-run.sh` as the lane's slot user, no root. Release builds for the
  counts and times, Rust 1.101.0.

## Command lines

```
vm-run.sh <scratch worktree> -- bash -c '
  B=<the test binary of atomos-netlink-compare, debug>
  unshare -rn "$B" --exact a_namespace_s_dump_reads_alike --nocapture
  "$B" --exact mutated_messages_read_alike --nocapture
  "$B" --exact every_request_writes_alike --nocapture
  R=<the same, release>
  for t in nothing dump_before dump_after plan_before plan_after; do
    NETCOMPARE_ROUNDS=2000 valgrind --tool=cachegrind --cache-sim=no \
      --cachegrind-out-file=/dev/null "$R" --exact $t --ignored
    NETCOMPARE_ROUNDS=40000 /usr/bin/time -f "%U user" "$R" --exact $t --ignored
  done'
```

- **Read alike:** each message is read by both readers into the objects
  the Network Manager keeps (`route::link`, `route::port_vlans`,
  `route::address`, `route::route`, `route::rule`, `route::neighbour`),
  compared by their `Debug`. A message both refuse agrees. The three
  addresses of a link that only after reads (its own, its permanent and
  its bond's) are left out of the comparison, and the crate's spelling
  `Noarp` is read as `NoArp`.
- **Mutated:** each message of the dump cut off at every length; an
  attribute of type `0x3ff0` holding four bytes put in at each
  attribute's place; each byte turned over (`^ 0xff`).
- **Written alike:** 200,000 routes and 200,000 rules drawn by a fixed
  random source (any network of either family, a router of the same or
  the other family or none, a link or none, four tables, four metrics,
  five protocols, unicast or blackhole, five congestion controls or none;
  any priority, table, mark and suppressed length), each written by
  both. Every other request both write: `bridge_vlans`, `add_vlan` with
  each membership, own or not, `remove_vlan`, `add_vxlan`,
  `remove_link`, `set_bridge_port` with every flag unset, off and on, and
  `set_inet` with every setting. Every route of the dump is written again
  by both. Where the bytes differ, each reader reads both.
- **Counted and timed:** the dump read into what the kernel has
  (`route::observed`), and every route and rule of it written and framed
  as an acknowledged request, `NETCOMPARE_ROUNDS` times; `nothing` reads
  the kept dump and does no more.

## Results

| The kernel's answers | Messages | Agree |
| --- | --- | --- |
| links | 13 | 13 |
| links of the bridge family | 2 | 2 |
| addresses | 10 | 10 |
| routes | 29 | 29 |
| rules | 11 | 11 |
| neighbours | 9 | 9 |

| Mutated | Read alike | After reads, before refuses | After refuses, before reads | Both read, differently |
| --- | --- | --- | --- | --- |
| cut off at every length | 24,596 | 0 | 0 | 0 |
| an unknown attribute put in | 820 | 0 | 0 | 0 |
| a byte turned: links' attributes | 19,840 | 465 | 11 | 0 |
| a byte turned: links' headers | 225 | 0 | 2 | 13 |
| a byte turned: addresses' attributes | 531 | 9 | 0 | 0 |
| a byte turned: routes' attributes | 1,929 | 14 | 0 | 1 |
| a byte turned: the other headers and attributes | 1,556 | 0 | 0 | 0 |

| Written | Same bytes | Other bytes, read alike | Read otherwise |
| --- | --- | --- | --- |
| routes drawn | 40,066 | 159,934 | 0 |
| rules drawn | 200,000 | 0 | 0 |
| the other requests | 2 | 12 | 1 |
| the dump's routes again | 28 | 1 | 0 |

| 2,000 rounds | Before | After |
| --- | --- | --- |
| nothing | 0.6 M | 0.6 M |
| a dump read | 1,078,422,936 | 952,933,073 |
| a plan's requests written | 168,750,230 | 127,017,067 |

| 40,000 rounds, user time, three runs | Before | After |
| --- | --- | --- |
| a dump read | 2.56, 2.40, 2.26 s | 1.56, 1.57, 1.56 s |
| a plan's requests written | 0.18, 0.30, 0.20 s | 0.57, 0.59, 0.56 s |

## Reading

Every object the Network Manager reads of the kernel is the same through
either reader. The own reader also reads three addresses of a link the
crate's reader did not keep. The differences under mutation are the two
readers' rules, not mistakes:

- An attribute that no reader of atomos takes never refuses a message.
  The crate parsed every attribute it knew, the inet6 settings among them,
  and refused a message with one malformed -- an address's label in no
  UTF-8 among them: 474 of the 488 messages the own reader reads and the
  crate refused. The other 14 are a route's congestion control, whose
  name the own reader keeps as the kernel's bytes and the crate refused
  in no UTF-8.
- An attribute the own reader takes is read whole or refuses the message
  (REQ-NETLINK-4). Bridge VLAN information of a size its type does not
  have, or a link's bridge-family attributes under another family's
  header, refuse it. The crate passed over what it could not read there:
  13 messages.
- `RTA_VIA`'s family is two bytes (`struct rtvia`). With its high byte
  turned, the own reader reads a link layer's router, which is none of
  IP's. The crate read the low byte alone and still saw IPv6.
- A link's IPv4 settings are read from `IFLA_AF_SPEC`'s `AF_INET` nest
  whatever family the header names; the crate read them only under
  `AF_UNSPEC`: 13 links with their family byte turned.

The writers differ in one bit: a nest the own writer writes carries
`NLA_F_NESTED`, as the kernel's strict validation of a nest asks. Each
reader reads both writers' bytes as the same route, link or VLAN request.
The one request read otherwise is `set_inet`, read as if the kernel had
sent it. The kernel writes `IFLA_INET_CONF` as an array of settings and
a request writes it as attributes, and the own reader refuses the
request's form in an answer. No answer carries that form.

The counts are lower on both paths: the own messages keep their
attributes as bytes and parse only what a reader takes. A plan's requests
take longer all the same. The profile of the timed writing
(`perf record -e cpu-clock:u`) puts 38 % of its time in `memset` and
28 % in `Buffer::room`. That is the wipe of each request's buffer as it
grows and when it is dropped (decision 0156: a request may carry a
WireGuard key), which the crate's buffers never did. Wiping only what was
written, not the buffer's whole capacity, cut the count to 116.0 M but
not the time (0.51 to 0.56 s). About 0.2 µs a request is small beside the
system calls that send and answer it. Whether a request that carries no
secret should be written without the wipe is a question for decision
0156, not for this landing.

## Run 2: the wipe for keys alone

*The coordinator's ruling of 2026-12-30 on the reading above.* A request's
buffer is now wiped only once a key is written into it, through the
secret type (decision 0156, amendment of 2026-12-30). The same harness
ran over the same kept dump, built at the commit that makes the change,
and again with `crates/atomos-netlink/src` put back as the first run had
it, in one run of a build VM each:

```sh
# atomos-build17 (counts), atomos-build8 (times, AMD EPYC 9V45, the
# first run's host); the kept dump made first as above
NETCOMPARE_ROUNDS=2000 valgrind --tool=cachegrind --cache-sim=no \
  --cachegrind-out-file=/dev/null "$compare" --exact plan_after --ignored
NETCOMPARE_ROUNDS=40000 /usr/bin/time -f '%U user' \
  "$compare" --exact plan_after --ignored --test-threads 1
# the same with glibc's AVX-512 string functions switched off
GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512F,-AVX512VL,-AVX512BW,-AVX512DQ,-AVX512CD \
  "$compare" --exact plan_after --ignored --test-threads 1
```

| plan's requests written | crates | own, wiped always | own, wiped for keys |
|---|---|---|---|
| instructions (2,000 rounds) | 168,755,886 | 127,021,618 | 132,911,351 |
| user time (40,000 rounds) | 0.18, 0.18, 0.19 s | 0.61, 0.63, 0.62 s | 0.14, 0.13, 0.13 s |
| the same, AVX-512 off | 0.19, 0.19, 0.21 s | 0.22, 0.22, 0.14 s | 0.13, 0.13, 0.14 s |

A dump's read is unchanged by the change (952.9 M instructions, 1.55 to
1.58 s on atomos-build17). The kernel's dumps still read alike.

*Reading.* The wipe of the first run cost little work but much time.
It ran fewer instructions than the run that wipes for keys alone, yet
took nearly five times as long. The `memset` the profile found is
`zeroize`'s: since 1.9 it wipes by `ptr::write_bytes` and an
optimisation barrier, and a `Vec`'s wipe covers its whole capacity. glibc
picks `__memset_avx512_unaligned` for it on this processor. With glibc's
AVX-512 functions switched off, the same build took 0.14 to 0.22 s.
Nothing is zeroed when a buffer is allocated: `Buffer::room` makes its
next buffer by `Vec::with_capacity`. The first run's two trials could not
help. A first buffer of 512 bytes left the wipe of each buffer's whole
capacity at every drop, now 512 bytes. Wiping only the written length
still went through the same `memset`. A request that carries no key now
grows by `reserve_exact` and is never wiped, so the plan meets no
`memset` at all. The program the rule of 0156 is about, WireGuard's
setting, still wipes every buffer a key enters
(`crates/atomos-netlink/tests/wiped.rs`).

