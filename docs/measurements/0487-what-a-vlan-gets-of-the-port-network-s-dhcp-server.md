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
**Extended 2026-12-29** (block dhcpvlan): seven ways compared on the same
Kea, frames of eight kinds each. **The `passthru` link ends it for every
VLAN the port carries, on a card and on a bond, and the ingress program's
drop of a DHCP message -- to a server or to a client -- tagged for a VLAN
the port does not carry, or behind a service tag of 802.1ad's, ends the
rest;
atomos builds both.** A frame tagged for a VLAN the machine does not have
(99, 4094) reached the port network's Kea through the `passthru` link
too: the kernel gives the port's receive handler -- the link's -- every
frame no VLAN's device took, its tag in the metadata. A VLAN-aware bridge
with the port network a VLAN of its own on it closed the declared VLANs
and dropped VLAN 99, but handed the port network's Kea a priority-tagged
frame around VLAN 30's tag (and not VLAN 30's Kea) and one tagged with
the bridge's own number for the network. A drop at the port's `tc` or
nftables `netdev` ingress changed nothing for the port network's Kea,
which still answered every VLAN, and took the VLANs' frames from their own
Kea. Forwarding through the link cost nothing a loaded VM could tell
apart from its noise ([below](#the-ways-compared-2026-12-29)).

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
`dhcp-alone` -- landed with what closes it (block dhcpvlan, roadmap
M5.270): on the gateway built so, `private` a link above the port, the
claim held (atomos-build8, 2026-12-29): `private`'s server answered its
own network's untagged discovery (offer 192.168.10.172) and nothing sent
on VLAN 30, and `voice`'s own server answered the tagged one (offer
10.30.0.145). On the machine only the
offer and the acknowledgement were seen: the whole pool taken, the
release and the decline, DHCPv6, and the directions from the port network
to a VLAN and between two VLANs were measured in the namespaces above
alone, with the same Kea.

**The claim's breaker** (`tc` at the port's ingress: the VLAN's DHCP
messages' tag taken off, a copy mirrored to the port's own ingress, the
tag put back), in the same namespaces with `private` on the `passthru`
link: a discovery sent on VLAN 30 was offered `10.30.0.100` by VLAN 30's
Kea alone; broken, `private`'s Kea offered `192.168.10.100` to the next as
well, and VLAN 30's Kea still answered it; mended, VLAN 30's alone again.

## The ways compared (2026-12-29)

**Where.** atomos-build17 (the ways), atomos-build21 (the bonds) and atomos-build5 (throughput),
the lab above, the same pinned Kea, `kea-dhcp4` with raw sockets on each
network's interface; one run per way, each in namespaces of its own. The
ways: the port network on the port (as atomos built it); on a `passthru`
link above the port, the port a card; the same on an active-backup bond
of the card; the port in a VLAN-aware bridge (`vlan_filtering 1`), the
port network on the bridge itself (its PVID), the VLANs' devices on the
bridge; the same with the port network a VLAN of its own, 4094, untagged
on the port and its device on the bridge; and the port network on the
port with a drop of tagged DHCP at the port's ingress, by `tc` (flower,
`protocol 802.1Q ... ip_proto udp dst_port 67 action drop`) and by
nftables (`netdev` family, `ingress` hook, priority -500, `vlan type ip
udp dport 67 drop`). The frames, each a discovery but A2: A1 and A2 of the
method from VLAN 30, B2 from VLAN 40, and written by hand on the wire's
untagged end -- tagged 99 and 4094 (VLANs the router does not have),
priority-tagged (VLAN 0), priority-tagged around VLAN 30's tag, and VLAN
30's tag within VLAN 30's.

Which Kea logged each (`DHCP4_PACKET_RECEIVED`); **bold** where the port
network's Kea heard a frame not of its network:

| Way | A1 (VLAN 30) | B2 (VLAN 40) | tagged 99 | tagged 4094 | priority-tagged | priority around 30 | 30 within 30 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| on the port | **port**, VLAN 30 | **port**, VLAN 40 | **port** | **port** | port | VLAN 30 | VLAN 30 |
| `passthru` link | VLAN 30 | VLAN 40 | **port** | **port** | port | VLAN 30 | VLAN 30 |
| `passthru` link on a bond | VLAN 30 | VLAN 40 | **port** | **port** | port | VLAN 30 | VLAN 30 |
| bridge, the network its PVID | **port**, VLAN 30 | **port**, VLAN 40 | none | none | port | **port**, VLAN 30 | VLAN 30 |
| bridge, the network VLAN 4094 | VLAN 30 | VLAN 40 | none | **port** | port | **port** | VLAN 30 |
| `tc` drop at the port | **port** | **port** | **port** | **port** | port | VLAN 30 | VLAN 30 |
| nftables drop at the port | **port** | **port** | **port** | **port** | port | VLAN 30 | VLAN 30 |

A2, the request naming the port network's server, was acknowledged by it
in exactly the ways it heard A1. The drops counted their frames (`tc`: 6
dropped; nftables: 6 packets):
they ran, after the taps. With the bridge, VLAN 30's Kea never heard the
priority-tagged frame around its tag. Every interface above the port --
the link, a VLAN's device, the bridge -- wore the port's hardware address,
and each had an IPv6 link-local address of its own beside the port's
(atomos serves no IPv6, `networks.md`).

**The other readers of a port network's interface** (atomos-build19, the
same lab, no Kea): a multicast DNS datagram (UDP 5353 to 224.0.0.251) sent
untagged, priority-tagged, tagged 30 and tagged 99, heard on the port
network's interface by three sockets -- a UDP socket bound to it and in
the group, as the reflector holds one (`atomos-reflect`); a packet socket
of IPv4 bound to it, as a DHCP client holds one; one of every protocol, as
Kea holds one. On the port: the UDP socket heard the untagged and the
priority-tagged alone; both packet sockets heard all four. On the
`passthru` link: the UDP socket the same two; both packet sockets those two
and the one tagged 99, never VLAN 30's. A socket of the stack's own sees
none of a VLAN's frames either way; a packet socket on the link sees a
frame of a VLAN the port does not carry, which the ingress program drops
where it is a DHCP message or an LLDP announcement. No router
advertisement and no DHCPv6 message has a reader -- IPv6 is off as a
stack on every machine, so no client or server of either runs, and the
packet sockets that do run read IPv4's or LLDP's alone -- and no VRRP runs
(a pair is refused).

**The readers again, both directions and LLDP** (2026-12-29, after the
review; atomos-build8, the same lab, `private` on the port and on a
`passthru` link made `nopromisc`, `voice` on VLAN 30): from the wire, a
datagram from port 67 to 68 -- a server's answer to a client -- untagged,
tagged 99, tagged 30, behind an 802.1ad tag (0x88a8) numbered 30 and one
numbered 99; and an LLDP announcement untagged, tagged 99 and behind an
802.1ad tag numbered 30. Heard on `private` by a packet socket of IPv4's
(a DHCP client's), one of every protocol (Kea's), one of LLDP's (the
reader of neighbours) and a UDP socket at port 68 bound to it (a client
with an address):

| Socket | On the port | On the `passthru` link |
| --- | --- | --- |
| IPv4's | untagged, 99, 30, 802.1ad 30, 802.1ad 99 | untagged, 99, 802.1ad 30, 802.1ad 99 |
| every protocol | all eight | the four datagrams the IPv4 socket heard |
| LLDP's | untagged, 99, 802.1ad 30 | none |
| UDP, port 68 | untagged | untagged |

A client's packet socket hears an answer from a VLAN the port does not
carry, and one behind a service tag whatever its number -- the kernel
looks a VLAN device up by the tag's protocol and number, and no 802.1ad
device is there -- as an answer from its own network: the ingress program
drops a DHCP message to port 68 as to port 67, and treats a first 802.1ad
tag as no VLAN of the machine's. LLDP's reader hears on the port, the
Ethernet link the plan hears neighbours on: an announcement tagged so is
dropped too. On the `passthru` link LLDP's socket heard none, the
untagged announcement among them: the link hands it no group address it
has not joined -- and the reader is on the port.

**Throughput**, forwarded by the router from a host on the port network,
untagged, and from one on VLAN 30, to a third namespace: `iperf3` (TCP, 5 s,
one stream; UDP, 64-byte datagrams, unlimited, 5 s), nine rounds, the ways
in turn within each round, on a VM whose load stood at 98 to 120 for its
64 processors -- the medians of the nine, and the lowest and highest:

| Way | untagged TCP, Gbit/s | untagged UDP, thousand packets/s | VLAN 30 TCP, Gbit/s | VLAN 30 UDP, thousand packets/s |
| --- | --- | --- | --- | --- |
| on the port | 27.1 (21.0 to 37.1) | 120 (76 to 193) | 25.5 (22.0 to 38.9) | 111 (78 to 155) |
| `passthru` link | 28.7 (21.9 to 38.0) | 148 (75 to 179) | 29.3 (21.0 to 37.0) | 130 (75 to 181) |
| bridge, the network VLAN 4094 | 24.0 (20.1 to 38.2) | 99 (76 to 173) | 22.5 (18.7 to 36.0) | 114 (74 to 152) |

The spread of each way covers the others': on a VM this loaded, the link
costs nothing the measurement tells apart from the noise, and the bridge's
lower medians are no more than a hint. Every frame of a `veth` pair is
forwarded on the processor that sent it, so the numbers are the sending
processor's whole path, the router's forwarding in it. What a card's
driver costs on the router's own hardware is stage 3's measurement
(decision 0086).

**What was not measured, and how the rest was seen.** The processor's
cost was seen only as `iperf3`'s own report of its two ends' processor
time, which followed the throughput in every way and is not tabled; the
router's forwarding has no figure of its own. The offloads were read by
`ethtool -k` on the port network's interface alone, once per way: on the
`passthru` link generic receive offload off (asked for, and off since the
`veth` beneath has it off) and the VLAN tag offloads off (fixed), as on
the bridge's VLAN device; on the port itself the VLAN tag offloads on. No
card's offloads were read: a `veth` has none of a card's. The SYN proxy
was run (atomos-build8, after the review), its rules as atomos writes them
by the network's interface's name: a handshake's SYN to port 22 left
untracked at `prerouting` (priority -300), then answered by `synproxy` at
`input`, on the port and on the `passthru` link alike -- two connections
made and served, two SYNs untracked and four segments -- each
connection's SYN and its acknowledgement -- through the proxy, none
dropped as invalid: a frame for the port network enters
the stack on the link of that name, as it entered on the port of that
name before. A `passthru` link puts its
port into promiscuous mode unless made `nopromisc`; made so (atomos-build17,
the readers' lab), it was the same: a host untagged and one on VLAN 30
reached the router's addresses, and the three sockets heard what they heard
on the plain `passthru` link, so atomos makes it `nopromisc` and the card's
filter of hardware addresses stays as it was. Every way ran in user,
network and mount namespaces of an unprivileged user on a build VM, not
on an atomos machine.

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

On a build VM, from a checkout of the block's tree: `cargo xtask oracles
lay` for the pinned Kea, then, in namespaces of the run's own, the lab of
"Input and hardware":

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
# 2026-12-29, the other ways: the bond, the port its one card
ip link add bond0 type bond mode active-backup; ip link set port0 master bond0
ip link add link bond0 name private type macvlan mode passthru
# the bridge, the port network VLAN 4094 untagged on the port
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
ip link set port0 master br0
bridge vlan add vid 4094 dev port0 pvid untagged; bridge vlan add vid 30 dev port0
bridge vlan add vid 4094 dev br0 self; bridge vlan add vid 30 dev br0 self
ip link add link br0 name private type vlan id 4094
ip link add link br0 name voice type vlan id 30
# (the bridge's own PVID instead: vlan_default_pvid 1, the bridge named private)
# the drops at the port, the port network on the port named private
tc filter add dev private parent ffff: protocol 802.1Q flower \
    vlan_ethtype ipv4 ip_proto udp dst_port 67 action drop
nft "add chain netdev lab in { type filter hook ingress device private priority -500; }"
nft add rule netdev lab in vlan type ip udp dport 67 counter drop
# frames tagged by hand on the hosts' untagged end: 802.1Q (0x8100) tags of
# 99, 4094, 0, 0 then 30, 30 then 30 between the source address and 0x0800
# throughput: a third namespace on a veth from the router (172.16.0.0/24),
# forwarding on, `iperf3 -c 172.16.0.2 -t 5 -J` and `-u -l 64 -b 0`
# the readers again: the link made `nopromisc`
ip link add link port0 name private type macvlan mode passthru nopromisc
# sockets on private: AF_PACKET of 0x0800, of ETH_P_ALL and of 0x88cc, and
# UDP at port 68 (SO_BINDTODEVICE); frames from trunk: UDP 67 -> 68 to the
# broadcast, LLDP to 01:80:c2:00:00:0e, behind 0x8100 or 0x88a8 tags
# the SYN proxy, by the interface's name
nft -f - <<'RULES'
table inet t {
  chain raw { type filter hook prerouting priority -300;
    iifname "private" tcp dport 22 tcp flags & (fin|syn|rst|ack) == syn counter notrack; }
  chain in { type filter hook input priority 0; policy accept;
    iifname "private" tcp dport 22 ct state invalid,untracked counter synproxy mss 1460 wscale 7 timestamp sack-perm;
    iifname "private" tcp dport 22 ct state invalid counter drop; }
}
RULES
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
