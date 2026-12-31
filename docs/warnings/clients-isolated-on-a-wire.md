# clients-isolated-on-a-wire

**Clients kept apart on a wire depend on the switch.** · Category: security
· Kind: [operational](README.md#four-kinds) -- said at every build, never
acknowledged.

## What it says

This machine provides one or more wired networks -- Ethernet or a VLAN,
rather than a WireGuard network of its own -- whose clients it keeps apart,
the standard ([Q-492](../QUESTIONS.md#settled)). It is said once for the
machine, naming every such network.

## Why it warns

The machine keeps a network's clients apart where what one sends another
passes it: it forwards from one client to another only what a machine of
the project there opens, and drops and counts the rest. On a wire, a frame
from one client to another passes it only where the switch keeps its ports
apart -- protected ports, an isolated private VLAN, the router's port the
promiscuous one. On any other switch the two reach each other directly,
past the machine, and nothing the configuration says changes that: the
wiring is a fact the configuration cannot describe, found only at run time.

Until an administrator states, signed, that the switch keeps its ports
apart -- a statement the
[isolation-leak finding](../modules/networks.md#isolation-leaks-found-at-run-time)
watches, and a leak it finds revokes (roadmap M5.74) -- or atomos manages
the switch itself (M5.71), the machine does not answer on those wires for
its clients' addresses (`proxy_arp_pvlan`, RFC 3069): behind a switch that does not keep
its ports apart, such answers would send a Windows or macOS client's
traffic to a peer one way through the machine while the answer came back
past it -- a connection the machine's tracking then drops as invalid, so
that reaching a file server hangs -- and keep nobody apart besides. Behind a
switch that does keep its ports apart, a client meanwhile reaches no peer at
all, what a machine opens there included, as nobody answers it for the
peer's address. Once it is stated so, atomos
enforces isolation there, and lets through what is opened.

It is operational, not held: it is about the wiring, which no line of the
configuration states, and there is nothing to acknowledge.

## What to do

Keep the clients apart on the switch -- protected ports or an isolated
private VLAN, with the router's port the one that reaches every other -- and
the network's clients reach each other only through the machine once atomos
detects it. Until then, a machine they must reach on such a switch -- a file
server, a printer -- is reached from a network of its own, by a route
narrowed to its ports. Or put the clients that must be kept apart on a WireGuard
network, where every packet passes the machine. A network whose clients
truly talk to each other says `isolation: none`
([`clients-not-isolated`](clients-not-isolated.md)), and is not named here.

A machine of the project that is a client of such a network says at run
time when a device reaches it directly, past this machine: `isolation-leak`
in its journal
([isolation leaks found at run time](../modules/networks.md#isolation-leaks-found-at-run-time)).
That proves the switch does not keep its ports apart; its silence proves
nothing, so this warning stays.

The same wiring leaves the link's control plane -- who answers DHCP, who
advertises a router, whose ARP replies stand -- to the switch:
[`control-plane-at-the-switch`](control-plane-at-the-switch.md) names what
to switch on there (DHCP snooping with ARP inspection, RA guard and
DHCPv6-Shield).
