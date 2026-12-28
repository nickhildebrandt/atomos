# 0487 -- what a VLAN gets of the port network's DHCP server

**Date:** 2026-12-28
**Question:** A network served untagged on a port and a VLAN on the same
port each have a Kea of their own (decision 0086). A test of the
gateway's floods saw the port network's Kea answer a VLAN client's
discovery "on interface private" (its measurement, 0478, is not yet on
develop; roadmap M5.270). What can a host on a VLAN get of the port
network's server -- an address of its pool, the whole pool, another
client's lease released or declined -- in which directions, and which of
three ways closes it while Kea is built from its release without a
patch: the ingress program at the port, Kea's packet sockets on an
interface that never sees a tagged frame, or Kea's UDP sockets?
**Answer:** **Everything a client of the port network can do, a host on
any VLAN of the port can do too, and only an interface of the port
network's own above the port ends it.** With the port network's Kea on
the port itself, as every atomos router has it: a discovery sent on VLAN
30 was offered an address of the port network's pool; a request sent on
VLAN 30 naming the port network's server was acknowledged and leased
192.168.10.103 of it; four such requests took the rest of a pool of five,
and a client of the port network itself then got no address; a release
and a decline sent on VLAN 30 with the identity of the port network's
client released its lease and declined its address. A discovery sent on
VLAN 40 reached the port network's Kea too, never VLAN 30's; nothing sent
untagged reached a VLAN's Kea. With Kea's UDP sockets nothing is served
at all: Kea 2.6.3 binds its interface's address, `192.168.10.1:67`, and
hears no broadcast, its own network's clients' neither. With the port
network on a `macvlan` link in `passthru` mode above the port and the
VLANs on the port, its Kea heard none of the VLANs' messages and served
its own clients. No DHCPv6 is served (decision 0086): nothing listens on
port 547. The ingress program cannot end it: it can only pass or drop a
frame whole, and the VLAN's own server needs the frame.

---

## Input and hardware

- **Where.** atomos-build12 (Azure, 64 processors, Linux 6.12), each run
  under `nice` in user, mount, PID and network namespaces of its own
  (`unshare --user --map-root-user --mount --net --pid`), nothing
  installed on the host.
- **Kea.** The pinned `kea-dhcp4` of `ci/oracles/packages` (decision
  0077), 2.6.3 (tarball), laid over `/usr` and `/etc` by `cargo xtask
  oracles lay` as the oracle tests lay it.
- **The router.** A `veth` pair: the router's end the port, the other
  end the wire, moved into a network namespace of the hosts'. On the
  port: `private` untagged, 192.168.10.1/24, and the VLANs `voice` (30),
  10.30.0.1/24, and `guests` (40), 10.40.0.1/24 -- the gateway of
  `crates/atomos-cli/data/machines/gateway` has `private` and `voice` on
  one socket so. A Kea for each network, each on its own interface alone
  (`"interfaces": ["<network>"]`), authoritative, a pool of five
  (`.100` to `.104`), leases in `/var/lib/kea/<network>.csv`.
- **The hosts.** On the wire's end in their namespace: the end itself
  untagged (the port network's client, `02:00:00:00:01:01`), and VLAN
  devices of 30 and 40 on it. busybox `udhcpc` as the port network's
  client; every other message made whole by the probe -- Ethernet, IPv4
  with its checksum, UDP from 68 to 67, a BOOTP message with its magic
  cookie, option 53, option 61 the client's hardware address, the
  broadcast flag set -- and sent on a packet socket bound to the host's
  device, so that one sent on a VLAN device leaves tagged. Answers heard on
  packet sockets bound to the untagged end and to each VLAN device, by
  transaction, with their server identifier (option 54).

## Method

Each Kea started, then, in order, with each lease file read after:

| Step | Sent | From |
| --- | --- | --- |
| P | the port network's client leases (`udhcpc`) | untagged |
| A1 | a discovery, transaction `0xa1` | VLAN 30 |
| A2 | a request naming server 192.168.10.1 and address 192.168.10.103 (options 54, 50) | VLAN 30 |
| A3 | a request each for .100 to .104, five made-up hardware addresses; then a new client untagged | VLAN 30, then untagged |
| A4 | a release of P's lease, with P's hardware address and client identifier, `ciaddr` its address, to 192.168.10.1 | VLAN 30 |
| A5 | P leases again; a decline of its address with its identity | VLAN 30 |
| B1 | a discovery | untagged |
| B2 | a discovery | VLAN 40 |

What each Kea received is read from its own log
(`DHCP4_PACKET_RECEIVED`, debug level 15) by transaction. The same run
three times over: with `"dhcp-socket-type": "raw"` and the port network
on the port, as atomos builds it; with `"udp"`; and with `raw` and the
port network on a `macvlan` link in `passthru` mode on the port
(`ip link add link port0 name private type macvlan mode passthru`), the
VLANs on the port.

## Results

**Raw sockets, the port network on the port (as atomos builds it):**

| Step | Heard | The port network's leases after |
| --- | --- | --- |
| P | -- | 192.168.10.100 to P |
| A1 | untagged on the wire: an offer of 192.168.10.101 from 192.168.10.1, and the VLAN's offer of 10.30.0.100 from 10.30.0.1; on VLAN 30 the VLAN's alone | unchanged |
| A2 | untagged: an acknowledgement of 192.168.10.103 from 192.168.10.1 | 192.168.10.103 to the host on VLAN 30 |
| A3 | -- | .101, .102 and .104 taken as well: the pool's five held, four by the VLAN's hosts; the new client untagged got none (`udhcpc: no lease, failing`) |
| A4 | -- | P's lease of .100 released (its lifetime 0) |
| A5 | -- | P's .100 declined (state 1, held 86,400 s, its client unnamed) |
| B1 | nothing on VLAN 30 or 40 | -- |
| B2 | the offer of VLAN 40's server alone | -- |

The port network's Kea logged every transaction of the run: `0xa1`,
`0xa2`, `0xb1` to `0xb5`, `0xa4`, `0xa5`, `0xc1` and `0xc2` -- B2's,
from VLAN 40. VLAN 30's Kea logged `0xa1` alone, VLAN 40's `0xc2` alone.
The sockets: three packet sockets, three UDP sockets at port 67 (each
Kea's fallback, at its interface's address), none at 547.

**UDP sockets:** each Kea held one UDP socket, at its interface's address
(`010AA8C0:0043`, 192.168.10.1:67, and so on) and no other; no Kea logged
a received message; `udhcpc` got no lease on VLAN 30, on VLAN 40, nor
untagged. Kea's UDP sockets take relayed and unicast messages alone: a
client without an address, which broadcasts, is not heard.

**Raw sockets, the port network on a `passthru` macvlan link:** A1 was
offered the VLAN's 10.30.0.100 alone, on the wire and on VLAN 30; A2 was
not answered and leased nothing; after A3 the port network's lease file
held P's lease alone, and the new client untagged was leased
192.168.10.101; A4 and A5 changed nothing; B2 was offered VLAN 40's
address alone. The port network's Kea logged its own clients'
transactions and B1's `0xc1`, and none of A1 to A5 or B2.

**On an atomos machine** (the gateway's QEMU test,
`a_prober_asks_a_gateway_what_only_its_networks_can_answer`, on a build
VM, 2026-12-28; `private` untagged and `voice`, VLAN 30, on one card, each
with its own Kea): the prober, from its card on that wire, sent as a host
on VLAN 30 sends them a discovery and a request for `192.168.10.200`
naming `private`'s server, and a discovery untagged as `private`'s own
client sends it. `private`'s Kea offered `192.168.10.200` to the tagged
discovery and acknowledged the tagged request, past the ingress program,
which judged both frames as VLAN 30's. What the prober asked it
with -- the claim `ingress:dhcp_alone/<network>/<vlan>` and its
`dhcp-alone` -- is not yet on develop: it fails until the hole is closed,
and lands with what closes it (roadmap M5.270). On the machine only the
offer and the acknowledgement were seen: the whole pool taken, the
release and the decline, DHCPv6, and the directions from the port network
to a VLAN and between two VLANs were measured in the namespaces above
alone, with the same Kea.

**A breaker for that claim**, not yet on develop either (`tc` at the port's ingress: the VLAN's DHCP
messages' tag taken off, a copy mirrored to the port's own ingress, the
tag put back), in the same namespaces with `private` on the `passthru`
link: a discovery sent on VLAN 30 was offered `10.30.0.100` by VLAN 30's
Kea alone; broken, `private`'s Kea offered `192.168.10.100` to the next as
well, and VLAN 30's Kea still answered it; mended, VLAN 30's alone again.

## Why the ingress program cannot end it

`__netif_receive_skb_core` (net/core/dev.c, Linux 6.12) takes a frame's
802.1Q tag into the socket buffer's metadata (`skb_vlan_untag`), hands
the buffer to every packet tap of the device it arrived on -- `ptype_all`,
Kea's packet socket on the port among them -- and only then to the VLAN's
device (`vlan_do_receive`, then the round again for that device's taps).
A packet socket's filter reads the frame as untagged unless it asks the
ancillary data (`SKF_AD_VLAN_TAG_PRESENT`), and Kea 2.6.3's filter does
not. The ingress program runs before all of it and can pass the frame or
drop it, whole: the VLAN's own Kea needs the very frame the port
network's must not have. A filter at `tc` or in nftables runs after the
taps. The `passthru` link works because the kernel hands the VLANs' frames
to their devices (`vlan_do_receive`) before the port's receive handler,
which alone gives the macvlan link a frame: the port network's interface
is then one that a tagged frame of a VLAN of the machine's never reaches.

## Reading it

- **What a host on a VLAN gets.** The port network's addresses, its whole
  pool -- every client of the port network then goes without -- and the
  release or decline of another's lease where it knows the client's
  hardware address and identifier. A host on a VLAN does not hear the
  port network's answers, which leave untagged; it does not need to:
  a request names its server and address blind. The ingress program holds
  it to the VLAN's budgets (the frame is judged as the VLAN's), so a
  starvation would take a pool at the newcomers' rate -- two leases a
  second, worked out from the budget, not measured.
- **Directions.** VLAN to the port network: all of it. The port network
  to a VLAN, and one VLAN to another: nothing, by the kernel's own
  delivery, measured.
- **What ends it.** A server whose packet socket refuses a frame whose tag
  the kernel took off -- atomos's own DHCP server (roadmap M21.41), whose
  filter is atomos's -- or an interface of the port
  network's own above the port. Kea, unpatched, can have only the second.

## Reproduce

On a build VM, through `vm-run.sh`: `cargo xtask oracles lay` for the
pinned Kea, then, in namespaces of the run's own, the lab of "Input and
hardware":

```sh
unshare --user --map-root-user --mount --net --pid --fork --mount-proc
# The laid Kea over /usr and /etc (overlay mounts); tmpfs over /tmp, /run,
# /var/lib and /var/log.
ip link add private type veth peer name trunk  # trunk: into the hosts' namespace
ip link add link private name voice type vlan id 30
ip link add link private name guests type vlan id 40
# The third run: the port is port0, the port network on a link above it.
ip link add link port0 name private type macvlan mode passthru
# In the hosts' namespace: the VLANs on the wire's end.
ip link add link trunk name t30 type vlan id 30
ip link add link trunk name t40 type vlan id 40
# The breaker, on the third run's topology:
tc qdisc add dev port0 handle ffff: ingress
tc filter add dev port0 parent ffff: protocol 802.1Q flower vlan_id 30 \
    vlan_ethtype ipv4 ip_proto udp dst_port 67 \
    action vlan pop pipe action mirred ingress mirror dev port0 pipe \
    action vlan push id 30
```

Each Kea runs as `kea-dhcp4 -c <network>.json`, with
`"interfaces-config": {"interfaces": ["<network>"], "dhcp-socket-type":
"raw"}` (`"udp"` for the second run), a memfile lease database at
`/var/lib/kea/<network>.csv`, `"authoritative": true`, one subnet with a
pool of `.100` to `.104` and its interface named, and the logger
`kea-dhcp4` at `DEBUG`, debug level 15. The port network's client is
`busybox udhcpc -i trunk -n -q`; every other message is made whole as "The
hosts" says, sent on a packet socket bound to `trunk`, `t30` or `t40`, and
its answers heard on packet sockets bound to each by their transaction.
