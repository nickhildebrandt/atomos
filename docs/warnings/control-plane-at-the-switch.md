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
image (roadmap M5.269): a router advertisement
(`rogue-ipv6-router`) or a DHCPv4 server that is not this machine
(`rogue-dhcp-server`), naming the network, this machine's socket, the
sender's address and hardware address -- or the client that chose it --
and what to switch on, and `rogue-ipv6-router-cleared` and
`rogue-dhcp-server-cleared` once the lifetimes the sender gave ran out
(roadmap M5.285). It blocks nothing and answers
nothing: the switch's ports are not its to hold. What never reaches its
port it cannot say: a router advertisement sent to one client by unicast,
and a DHCPv6 server's answers, which go to the client that asked. Nor does
it say a router advertisement whose every lifetime is nought: it gives no
route, prefix or resolver for a time and has no end to clear a finding by,
yet a host that keeps IPv6 on still takes its hop limit, its link MTU and
its managed and other flags, which send the host to ask a DHCPv6 server
(RFC 4861 section 6.3.4) -- a device can lower every client's hop limit
or push them to a DHCPv6 server of its own so, unsaid. Only the switch's
guards stop those.

Nor does it see a device that sends from the hardware address of this
machine's partner, the other router of its pair: it takes a frame from
that card for the partner's, whatever sends it, learns the IPv4 address
it comes from as the partner's own and lets go of a finding of that
address -- so a neighbour that forges the partner's card address is not
said, and can end a finding that was. The engine trusts that address
alone until the partner is held to what the configuration names
(roadmap M5.285).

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
