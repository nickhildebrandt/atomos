---
type: overview
---

# Networking from the ground up

How computers reach each other, from the cable up, for a reader who has
never set up a network: what travels on a link, how hosts find each other
and are addressed, how one cable carries several networks, how traffic
finds its way between networks and through a firewall, and how a machine
reaches the internet and other sites. Each page explains one technology
from zero, states its weaknesses openly and names the standards that define
it and the places atomos uses it. Read them in order; each names the pages
it builds on.

| Page | What it explains |
| --- | --- |
| [Hosts, interfaces and layers](hosts-interfaces-and-layers.md) | what a network is made of, frames and packets, and the layers every protocol fits into |
| [Ethernet, MAC addresses and ARP](ethernet-and-arp.md) | the frame, hardware addresses, how a switch forwards, and how a host finds its neighbour's hardware address |
| [IPv4 and IPv6 addresses](ip-addresses.md) | the addresses packets travel by, the special ranges, and why atomos speaks IPv4 alone on its networks |
| [Subnets, prefixes and CIDR](subnets-and-cidr.md) | where the network part of an address ends, and the arithmetic of ranges |
| [VLANs, tags and trunks](vlans.md) | several separate networks on one switch and one cable |
| [Bonding and LACP](bonding.md) | several cables acting as one, for failover and capacity |
| [Bridges and the spanning tree](bridges-and-stp.md) | a machine acting as a switch, and how switches keep loops out |
| [Routing and gateways](routing.md) | how a packet finds its way between networks, and several uplinks |
| [NAT and connection tracking](nat-and-connection-tracking.md) | how many private addresses share one public one, and what the kernel remembers of each conversation |
| [Packet filtering and nftables](packet-filtering.md) | how a stateful firewall decides, default deny, and Linux's packet filter |
| [TCP, UDP and ports](tcp-and-udp.md) | conversations between programs, the handshake, and the size of what fits in a packet |
| [How Linux receives a packet](how-linux-receives-a-packet.md) | the way of a frame from the card through XDP, the filters and the stack to a program |
| [Internet uplinks](internet-uplinks.md) | PPPoE, DS-Lite, changing addresses and dynamic DNS |
| [Tunnels and WireGuard](tunnels-and-wireguard.md) | networks carried inside other networks, and WireGuard as the example |
