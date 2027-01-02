# control-plane-at-the-switch

**A served network's link is guarded by the switch.** · Category: security
· Kind: [operational](README.md#four-kinds) -- said at every build, never
acknowledged.

## What it says

This machine serves one or more networks on a wire -- Ethernet or a VLAN,
rather than a WireGuard network of its own -- each through one socket: a
card, a bond of cards, or a VLAN on one. It is said once for the machine,
naming every such network and the cells of its protection matrix it
opens (`atomos protection show`): the admission and the firewall of the
link's control plane (class C11).

## Why it warns

Beyond the socket, a switch or an access point atomos does not run carries
the network to its clients. What decides who a client's router, resolver
and neighbours are -- a DHCP server's answer, a router advertisement, an
ARP reply -- goes from one port of that switch to another without passing
this machine, and only that switch's ports can drop it. atomos bridges no
network on such a machine, so DHCP snooping of its own (roadmap M5.45)
never applies there.

atomos serves IPv4 alone ([Q-570](../QUESTIONS.md#settled)): on every
network it serves, the IPv6 router and the DHCPv6 server are vacant roles.
A device that sends a router advertisement, or answers a DHCPv6 Solicit,
becomes the router and the resolver of every client that keeps IPv6 on --
Windows, macOS, phones, printers -- and takes their names and their
traffic. DHCP snooping alone does nothing against it: it guards DHCPv4.

This machine says what its port hears of such a server, at run time, from
its intrusion detection engine's capture, once the engine runs on the
image (roadmap M5.269): a router advertisement a host takes, whatever its
lifetimes (`rogue-ipv6-router`), or a DHCPv4 server that is not this
machine (`rogue-dhcp-server`) -- by its answer of whatever port, by the
first fragment of an answer it sent in fragments, or by a client's
broadcast request that names it, or that names this machine for an offer
this machine was not seen to send (read off its own capture, its DHCP
server's own record not asked) --, naming the network, this machine's
socket, the sender's address and hardware address -- or the client that
chose it -- and what to switch on; and `rogue-ipv6-router-cleared` and
`rogue-dhcp-server-cleared` once the lifetimes the senders gave ran out
and an hour has passed since each one's last frame, so that a sender
cannot end its finding by the lifetimes it writes (roadmap M5.285). A
sender heard again, or come back after its time while the finding holds,
is counted, never said again. It blocks nothing and answers nothing: the
switch's ports are not its to hold.

What never reaches its port it cannot say, as a switch carries a frame to
one address to that address's port alone:

- a router advertisement sent to one client by unicast, and a DHCPv6
  server's answers, which go to the client that asked;
- a DHCPv4 server's acknowledgement of a Rapid Commit exchange, which
  follows the client's discovery without a request between (RFC 4039
  section 3.1), sent by unicast while the client's broadcast flag is
  clear (RFC 2131 section 4.1). atomos's own client asks for Rapid Commit
  on the project's own networks and clears the flag for its first two
  discoveries, so its devices are among those such a server takes unseen;
- its acknowledgement of a client that rebinds, or reboots into its
  address without the broadcast flag: that client broadcasts its request
  without naming a server (RFC 2131 section 4.3.6), and the answer goes by
  unicast -- to the address a rebinding client holds, whatever its flag,
  and to a rebooting one's card (section 4.1);
- everything of a renewal, whose request goes to the server by unicast
  (RFC 2131 section 4.4.5);
- a refusal of a client without the broadcast flag, where the server
  sends it to the client's card: RFC 2131 sends it to the broadcast
  address (section 4.1) and names no card, and Kea 2.6 sends it to the
  client's.

What it does hear of these is what goes to every card: an offer, an
acknowledgement or a refusal to a client that holds no address yet and
set the broadcast flag, and a refusal a server sends so. Nor does it tell
apart a server that answers by unicast in this machine's name for an offer
this machine made: the client's request repeats that offer. Only the
switch's guards stop the rest.

Its partner, the other router of its pair, is what the configuration
names: its card and its addresses there, its own and the pair's virtual
one. A frame from that card is the partner's only where it says one of
those addresses, and a client's choice of one is no rogue; the card
saying any other address is said as a server of its own, and no frame
teaches the engine an address or ends a finding. So a neighbour that
forges the partner's card address is said wherever it answers in another
name than the partner's; one that forges the card and a partner's
address together is the partner to the engine, as it is to the switch,
and only the switch's DHCP snooping, which trusts the partner's port
alone, stops it.

It is operational, not held: it is about the wiring, which no line of the
configuration states, and there is nothing to acknowledge (D-20261229-2137-4,
the coordinator's ruling of 2026-12-29 on Q-446; decision 0154, Q-617).

## What to do

On the switch or access point each named network runs over, with this
machine's port the one trusted port:

- **DHCP snooping**, with **dynamic ARP inspection** against its bindings:
  a DHCPv4 answer from any other port is dropped, and an ARP reply that
  does not match a binding.
- **RA guard** (RFC 6105): a router advertisement from any port but a
  router's is dropped -- here from every port, as no router of IPv6 is
  meant to be there.
- **DHCPv6-Shield** (RFC 7610): a DHCPv6 server's message from any port but
  a server's is dropped -- here from every port.

Switches name them in their own words (DHCP snooping and ARP inspection,
IPv6 RA guard, DHCPv6 guard or shield); on an access point, client
isolation and its DHCP and RA filters do the same between its clients.
This finding stays, as the configuration cannot know the switch: once
atomos bridges a network itself (roadmap M5.42), its own switch holds
these cells and the network is not named here.

See also [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md),
which the same wiring raises for the clients kept apart.
