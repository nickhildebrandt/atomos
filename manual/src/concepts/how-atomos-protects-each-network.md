---
type: explanation
area: networking
---

# How atomos protects each network

Every flow through a network atomos runs meets several layers of protection, each stopping something the others cannot. Which layers a flow must meet depends on its class -- a client reaching another client, a network reaching another, the internet reaching in -- and atomos computes, for every machine, every network and every class, which layer acts and which claim proves it on the running machine (Q-494). `atomos protection show` shows a project's matrix, and every build says it in its summary. This page explains the layers, the classes and the table that joins them; it is generated from the matrix's own code.

## The layers

**Admission (ADM).** Who may attach at all. A device on a port is admitted by its certificate, by IEEE 802.1X and EAP-TLS (RFC 5216), and a port's role follows from who authenticates on it (Q-493; roadmap M5.72, not built yet). A peer of a WireGuard tunnel or a link between sites is admitted by its key alone.

**Isolation (ISO).** The clients of a network kept apart, so that what one sends another passes the machine that provides the network and meets its firewall (Q-492). On a wireless network the access point and proxy ARP for a private VLAN (RFC 3069) keep them apart; on a wire, the switch's protected ports or private VLAN, which atomos learns at run time (M5.74) or keeps itself on a switch of its own (M5.71).

**Firewall (NFT).** The nftables decision: what crosses from one network to another along a declared route and nothing else, what one client may reach of another's on what a machine of the project opens, what answers on each network, forged and bogon senders dropped (BCP 38, RFC 6890).

**Threat lists (LST).** The addresses of botnets' controllers and hijacked netblocks the firewall drops both ways, and the names the resolver refuses through response policy zones (decisions 0089 and 0092).

**Ingress program (XDP).** The XDP program on the port, which meets every frame first: forged and bogon frames dropped before the network stack, a newcomer's DHCP and a broadcaster held to their budgets (decision 0086).

**Intrusion detection (IDS).** An engine of atomos's own, one program serving every network with each network's own `HOME_NET`, inspecting each flow once, on the side of the one who answers (roadmap M5.58 and M5.252, not built yet). On the link of a network the router serves it is to say a router advertisement or a DHCPv4 server that is not the router's own, from what the router's port hears (roadmap M5.285, once the engine runs on the image, M5.269).

**Decoys (DEC).** One decoy address on every internal network, which nothing legitimate ever contacts: every contact is a signal (roadmap M5.128, not built yet).

**Rate limits (RL).** A limit per source on every opening, ceilings of connections per client, a route's rate, the SYN proxy's thresholds under a flood (RFC 4987) and the reflector's budget.

**Destination host (HOST).** The destination machine's own input chain, where the destination is a machine of atomos: it answers what it opens and nothing else, whatever let the flow reach it.

Four more layers hold the machine as a whole rather than a flow: encryption, DNS validation, NTS and mandatory access control. The [protection matrix](../reference/protection-matrix.md) shows all of them for every topology the acceptance tests build.

## A frame's path

A frame arriving at the machine that provides its network meets the layers in this order. A layer drawn as planned is one whose roadmap row is not built yet; the matrix shows it as such, never as present.

{{#diagram protection-frame-path}}

## The classes and the layers they require

The table is fixed: it is part of the code, and a class without a required layer does not pass its tests. `required` means the layer must act on the class; `by design` means it is absent on purpose, for the reason below the table.

| Class | ADM | ISO | NFT | LST | XDP | IDS | DEC | RL | HOST |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C1 client to client, same network, not allowed | required | required | required |  | required | required | required | required |  |
| C2 client to server, same network, allowed | required | required | required |  | required | required |  | required | required |
| C3 atomos server to atomos server, same network, direct | required | required | required |  | required | by design |  | required | required |
| C4 one network to another, allowed by a route | required |  | required |  | required | required |  | required | required |
| C5 one network to another, not allowed | required |  | required |  | required | required | required | required |  |
| C6 internal network to the internet | required |  | required | required | required | required |  | required |  |
| C7 the internet to an exposed service |  |  | required | required | required | required |  | required | required |
| C8 the internet to anything else |  |  | required | required | required |  |  | required |  |
| C9 client to the provider's own openings | required |  | required | required | required | required |  | required | required |
| C10 client to the provider, not opened | required |  | required |  | required | required |  | required | required |
| C11 the link's control plane abused: rogue DHCP or RA, ARP forged, storms, MAC flooding | required | required | required |  | required | required |  | required |  |
| C12 discovery, mDNS and SSDP |  | required | required |  |  |  |  | required |  |
| C13 WireGuard peers to the networks they reach | required | required | required | required | required | required |  | required |  |
| C14 a network one site's link names to one the other's names | required |  | required | required | required | required |  | required |  |

- **C3 / Intrusion detection, by design:** a direct path between two atomos servers is one the configuration allows for exactly those ends and services, through the switch's bridge firewall; no tenant of the intrusion detection system sits on it (Q-492).

A machine's cell is absent by design in these places too, where what the class requires has nothing to act on there:

- **the destination host of a flow to this machine itself (C2 on a network it joins, C7, C9, C10):** this machine is the destination: its own input chain is the firewall's cell.
- **the threat lists of a provider's opening other than its resolver (C9):** the lists judge the names asked of the resolver and the addresses on the way through; this opening is the provider's own, answered by it.
- **the threat lists of a resolver that asks nobody upstream (C9):** the resolver asks nobody upstream: it answers this machine's names and the project's alone and refuses every other at once (Q-268), so no name a feed lists is ever answered.
- **the threat lists of a machine that forwards for nobody (C6, C7, C8, C13, C14):** this machine forwards for nobody: the lists of addresses are dropped by where a route crosses (decision 0092), and what answers it here is its firewall's cell.
- **the ingress program on a tunnel or a PPPoE session:** a tunnel or a PPPoE session carries no hardware address; the ingress program judges Ethernet's frames, on the card the tunnel or session rides on (decision 0086).
- **the ingress program on a network this machine does not provide, which its DHCP client does not listen on untagged and which is no VLAN of a port the program runs on -- a server's, a cluster member's, a laptop's or a desktop's at a written address, a router's uplink at one:** the ingress program runs only where it guards what the ruleset cannot -- a network this machine provides, one its DHCP client listens on untagged, a VLAN of a port it runs on -- since attaching it takes a virtual card's receive offloads (D-20261230-2010-6, decision 0086); here the ruleset's early chain drops what it would, for every packet.
- **the rate limits of discovery where nothing is reflected (C12):** nothing is reflected into or out of it, so no reflector's budget applies; discovery among its clients is their isolation's.

Each cell of a machine's matrix is then one of these: **held** -- the layer acts, and one claim with its breaker proves it on the running machine; **absent by design**, with its reason; held by **another machine** -- the network's provider, the machine a flow reaches -- in its own matrix; known only **at run time**, by the roadmap row that judges it there; **not built** yet, by its roadmap row; or a **gap**, opened by a weakening the configuration writes or by the wiring it cannot describe, and said by its finding. A cell a class requires that none of these accounts for is atomos's own fault: `atomos validate`, `atomos protection show` and every build refuse the configuration for it, naming the cell, each once it has bound the machine as it binds it.

## The topologies

Where isolation is enforced differs with what stands between a client and the router.

### T1: the router as the only switch

Every client has a port of the router's own, and every frame passes it: the router keeps the clients apart and its firewall decides each flow. The router's ports as one bridge wait on roadmap M5.42: until then the gateway the acceptance tests boot reaches its clients through one socket and a switch it does not run, whose link's control plane is the wiring's gap below (What the wiring opens).

{{#diagram protection-topology-router}}

### T2: a router and one atomos switch

The switch keeps its client ports apart and lets a client's frame go toward the router alone, the link between the two admitted by the switch's certificate (roadmap M5.71, not built yet).

{{#diagram protection-topology-atomos-switch}}

### T3: a router and two atomos switches

Chained or in a star, each switch's bridge rule lets a client's frame go toward the router alone, so that two clients on different switches are apart as two on one (roadmap M5.71, not built yet).

{{#diagram protection-topology-chained-switches}}

### T4: a router and a managed switch of another maker

Isolation holds where the switch's client ports are protected or in an isolated private VLAN, as the instructions for its role say. atomos depends on the switch here, and finds a leak at run time (roadmap M5.74). The link's control plane is the switch's too: its DHCP snooping with ARP inspection, RA guard and DHCPv6-Shield keep a rogue server off the link.

{{#diagram protection-topology-managed-switch}}

### T5: a router and an unmanaged switch

An unmanaged switch carries a frame from one client to another directly: the router never sees it, and nothing of atomos acts on it. atomos finds such a switch at run time (roadmap M5.74). Nothing drops a rogue server's answer on its way to a client either: the router is to say what its port hears of one (roadmap M5.285).

{{#diagram protection-topology-unmanaged-switch}}

## What each weakening opens

A weakening is written in the configuration, and the finding that says it names every cell it opens on the machine; the build holds it until the configuration acknowledges it with a reason (decision 0154). On a router that serves one network with a server on it and routes it to the internet:

**`isolation: none`** (`clients-not-isolated`) opens:

- C1 (client to client, same network, not allowed) / Isolation
- C1 (client to client, same network, not allowed) / Firewall
- C2 (client to server, same network, allowed) / Isolation
- C2 (client to server, same network, allowed) / Firewall
- C11 (the link's control plane abused: rogue DHCP or RA, ARP forged, storms, MAC flooding) / Isolation
- C12 (discovery, mDNS and SSDP) / Isolation

**`threats: []`** (`threat-feed-left-out`) opens:

- C6 (internal network to the internet) / Threat lists
- C8 (the internet to anything else) / Threat lists
- C9 (client to the provider's own openings) / Threat lists

## What the wiring opens

A network the machine serves through one socket -- a card, a bond, a VLAN on one -- reaches its clients through a switch or an access point atomos does not run, which alone can drop a rogue DHCP server's answer, a router advertisement or a forged ARP reply: atomos serves IPv4 alone, so the IPv6 router and the DHCPv6 server of each such network are roles any device can take. Every build says so once for the machine, naming each such network and what to switch on at the switch -- DHCP snooping with dynamic ARP inspection, RA guard (RFC 6105) and DHCPv6-Shield (RFC 7610) -- an operational finding nobody acknowledges (`control-plane-at-the-switch`). On the same router it opens:

- C11 (the link's control plane abused: rogue DHCP or RA, ARP forged, storms, MAC flooding) / Admission
- C11 (the link's control plane abused: rogue DHCP or RA, ARP forged, storms, MAC flooding) / Firewall

## Related

- [The protection matrix](../reference/protection-matrix.md)
- [Closed by default](closed-by-default.md)
- [XDP before the network stack](xdp-before-the-stack.md)
- [IP reputation and countries](ip-reputation-and-countries.md)
- [DNS threat protection](dns-threat-protection.md)
