---
type: reference
area: networking
---

# The protection matrix

Every protection layer, for every topology the reference projects build, and the claims that hold it on the running machine. Each cell is read off the claims the topology's machine derives from its configuration, and the test named for the topology boots that machine and asks each claim. A layer or a topology not built yet names the roadmap row that builds it. This page is generated: change the claims, not the page.

| Topology | Admission | Isolation | Firewall | Threat lists | Ingress program | Intrusion detection | Decoys | Rate limits | Destination host | Encryption | DNS validation | NTS | Mandatory access control |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A machine on a network it joins | planned, M5.72 | does not apply | 4 claims | does not apply | 2 claims | planned, M5.58 | planned, M5.128 | 9 claims | does not apply | 2 claims | does not apply | 1 claim | planned, M4.9 |
| A router with networks, the internet reaching in | planned, M5.72 | 3 claims | 25 claims | 9 claims | 7 claims | planned, M5.58 | planned, M5.128 | 42 claims | 3 claims | 10 claims | 3 claims | 8 claims | planned, M4.9 |
| A router going out by several ways | planned, M5.72 | 1 claim | 19 claims | 9 claims | 5 claims | planned, M5.58 | planned, M5.128 | 25 claims | 2 claims | 9 claims | 3 claims | 4 claims | planned, M4.9 |
| A machine dialling its provider (PPPoE) | planned, M5.72 | does not apply | 4 claims | does not apply | does not apply | planned, M5.58 | planned, M5.128 | 3 claims | does not apply | 2 claims | does not apply | 1 claim | planned, M4.9 |
| Three sites, one router the hub of two WireGuard links | 2 claims | 1 claim | 11 claims | 5 claims | 3 claims | planned, M5.58 | planned, M5.128 | 19 claims | does not apply | 6 claims | 3 claims | 4 claims | planned, M4.9 |
| A router pair | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 | planned, M5.5 |
| A cluster | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 | planned, M5.1 |

## A machine on a network it joins

The machine of `crates/atomos-cli/data/machines/neighbours/desk.atomos.yaml`, booted by the stage-3 test of the matrix, which boots every topology built.

| Layer | Held by |
| --- | --- |
| Admission | planned, roadmap row M5.72 |
| Isolation | does not apply: it serves no network and forwards nothing, so no flow passes it from one network to another |
| Firewall | `firewall:answers`, `firewall:before_the_network`, `firewall:kept_on`, `firewall:kept_through_isolation` |
| Threat lists | does not apply: it forwards for nobody and runs no resolver: the lists act at its router, which forwards its flows and answers its names |
| Ingress program | `ingress:attached`, `ingress:verdicts` |
| Intrusion detection | planned, roadmap row M5.58 |
| Decoys | planned, roadmap row M5.128 |
| Rate limits | `firewall:ceiling` (2), `firewall:connection_table`, `ingress:kept_on` (3), `ingress:kept_through_isolation` (3) |
| Destination host | does not apply: every flow it is the end of meets its own input chain, the firewall's cell, and it runs no service that refuses beyond it by itself: the destination is this machine |
| Encryption | `system:openssl-policy`, `traffic:encrypted` |
| DNS validation | does not apply: it runs no resolver; the one of the network it joins validates, which is its router's cell |
| NTS | `time:steerer_alone` |
| Mandatory access control | planned, roadmap row M4.9 |

## A router with networks, the internet reaching in

The machine of `crates/atomos-cli/data/machines/gateway/gateway.atomos.yaml`, booted by the stage-3 test of the matrix, which boots every topology built.

| Layer | Held by |
| --- | --- |
| Admission | planned, roadmap row M5.72 |
| Isolation | `networks:isolation` (3) |
| Firewall | `firewall:answers` (4), `firewall:before_the_network`, `firewall:closed` (9), `firewall:kept_on`, `firewall:kept_through_isolation`, `firewall:routes` (3), `firewall:unspoofed` (3), `networks:peers_counted` (3) |
| Threat lists | `dns:threats` (5), `firewall:blocked` (4) |
| Ingress program | `ingress:attached` (4), `ingress:dhcp_flood` (2), `ingress:verdicts` |
| Intrusion detection | planned, roadmap row M5.58 |
| Decoys | planned, roadmap row M5.128 |
| Rate limits | `firewall:ceiling` (2), `firewall:connection_table`, `firewall:limit` (23), `ingress:judged` (3), `ingress:kept_on` (6), `ingress:kept_through_isolation` (6), `reflect:rate` |
| Destination host | `ssh:unreachable` (3) |
| Encryption | `dns:nothing_in_the_clear`, `dns:over_tls`, `firewall:resolver_walled`, `ssh:audited`, `ssh:policy`, `system:openssl-policy`, `time:nts_audited` (3), `traffic:encrypted` |
| DNS validation | `dns:refuses_forgeries`, `dns:refuses_rebinding`, `dns:validates` |
| NTS | `time:nts` (3), `time:nts_given`, `time:nts_served` (3), `time:steerer_alone` |
| Mandatory access control | planned, roadmap row M4.9 |

## A router going out by several ways

The machine of `crates/atomos-cli/data/machines/uplinks/router.atomos.yaml`, booted by the stage-3 test of the matrix, which boots every topology built.

| Layer | Held by |
| --- | --- |
| Admission | planned, roadmap row M5.72 |
| Isolation | `networks:isolation` |
| Firewall | `firewall:answers` (3), `firewall:before_the_network`, `firewall:bogons`, `firewall:closed` (2), `firewall:kept_on`, `firewall:kept_through_isolation`, `firewall:routes` (2), `firewall:synproxy` (4), `firewall:unspoofed` (3), `networks:peers_counted` |
| Threat lists | `dns:threats` (5), `firewall:blocked` (4) |
| Ingress program | `ingress:attached` (3), `ingress:dhcp_flood`, `ingress:verdicts` |
| Intrusion detection | planned, roadmap row M5.58 |
| Decoys | planned, roadmap row M5.128 |
| Rate limits | `firewall:ceiling` (2), `firewall:connection_table`, `firewall:handshake_thresholds`, `firewall:limit` (10), `ingress:judged`, `ingress:kept_on` (5), `ingress:kept_through_isolation` (5) |
| Destination host | `services:unreachable`, `ssh:unreachable` |
| Encryption | `dns:nothing_in_the_clear`, `dns:over_tls`, `firewall:resolver_walled`, `ssh:audited` (2), `ssh:policy`, `system:openssl-policy`, `time:nts_audited`, `traffic:encrypted` |
| DNS validation | `dns:refuses_forgeries`, `dns:refuses_rebinding`, `dns:validates` |
| NTS | `time:nts`, `time:nts_given`, `time:nts_served`, `time:steerer_alone` |
| Mandatory access control | planned, roadmap row M4.9 |

## A machine dialling its provider (PPPoE)

The machine of `crates/atomos-cli/data/machines/dialing/dialing.atomos.yaml`, booted by the stage-3 test of the matrix, which boots every topology built.

| Layer | Held by |
| --- | --- |
| Admission | planned, roadmap row M5.72 |
| Isolation | does not apply: it serves no network and forwards nothing, so no flow passes it from one network to another |
| Firewall | `firewall:answers`, `firewall:before_the_network`, `firewall:kept_on`, `firewall:kept_through_isolation` |
| Threat lists | does not apply: it forwards for nobody and asks the resolver its provider names (Q-053): no list of addresses or names is its to keep |
| Ingress program | does not apply: its one network is a PPPoE session, which carries no hardware address: the ingress program judges Ethernet's frames (decision 0086) |
| Intrusion detection | planned, roadmap row M5.58 |
| Decoys | planned, roadmap row M5.128 |
| Rate limits | `firewall:ceiling` (2), `firewall:connection_table` |
| Destination host | does not apply: every flow it is the end of meets its own input chain, the firewall's cell, and it runs no service that refuses beyond it by itself: the destination is this machine |
| Encryption | `system:openssl-policy`, `traffic:encrypted` |
| DNS validation | does not apply: it runs no resolver and asks the one its provider names (Q-053); whether that one validates is the provider's, not atomos's |
| NTS | `time:steerer_alone` |
| Mandatory access control | planned, roadmap row M4.9 |

## Three sites, one router the hub of two WireGuard links

The machine of `crates/atomos-cli/data/machines/linked/gw-berlin.atomos.yaml`, booted by the stage-3 test of the matrix, which boots every topology built.

| Layer | Held by |
| --- | --- |
| Admission | `links:keyed` (2) |
| Isolation | `networks:isolation` |
| Firewall | `firewall:answers` (2), `firewall:before_the_network`, `firewall:closed` (2), `firewall:kept_on`, `firewall:kept_through_isolation`, `firewall:reverse_path` (2), `firewall:unspoofed`, `networks:peers_counted` |
| Threat lists | `dns:threats` (5) |
| Ingress program | `ingress:attached` (2), `ingress:verdicts` |
| Intrusion detection | planned, roadmap row M5.58 |
| Decoys | planned, roadmap row M5.128 |
| Rate limits | `firewall:ceiling` (2), `firewall:connection_table`, `firewall:limit` (7), `ingress:judged`, `ingress:kept_on` (4), `ingress:kept_through_isolation` (4) |
| Destination host | does not apply: every flow it is the end of meets its own input chain, the firewall's cell, and it runs no service that refuses beyond it by itself: the destination is this machine |
| Encryption | `dns:nothing_in_the_clear`, `dns:over_tls`, `firewall:resolver_walled`, `system:openssl-policy`, `time:nts_audited`, `traffic:encrypted` |
| DNS validation | `dns:refuses_forgeries`, `dns:refuses_rebinding`, `dns:validates` |
| NTS | `time:nts`, `time:nts_given`, `time:nts_served`, `time:steerer_alone` |
| Mandatory access control | planned, roadmap row M4.9 |

## A router pair

Not built yet: roadmap row M5.5.

## A cluster

Not built yet: roadmap row M5.1.

## What goes in the clear

The encryption layer's claim, `traffic:encrypted`, classifies every frame and conversation of the machine's own in the capture of its cards: an encrypted or authenticated protocol told by its bytes (TLS, SSH, WireGuard, NTP with NTS), the operator's own service in its own protocol, or one of the rows below, which the run names in the verdicts it keeps beside the capture. Anything else fails the claim -- a question in the clear to a resolver the configuration declares among it. The link's own protocols cannot be encrypted; the exempt ones are §12's decision; a debt stands until the question it names is answered and built, and no later than its day.

| Row | Kind | Protocol | Why it goes in the clear |
| --- | --- | --- | --- |
| `arp` | link | ARP (RFC 826) | how a machine finds the hardware address of an IPv4 neighbour: below IP, before any key could be agreed |
| `dhcp` | link | DHCP (RFC 2131) | how a machine without an address gets one: there is no address yet to agree a key from |
| `pppoe-discovery` | link | PPPoE discovery (RFC 2516) | how a machine finds its provider's access concentrator and opens a session, before PPP exists |
| `ppp-control` | link | PPP link and network control (LCP, IPCP, IPv6CP, CCP; RFC 1661, RFC 1332, RFC 5072, RFC 1962) | the session's own negotiation of its link, its address and what it may compress, in the provider's protocol, carried only to its access concentrator |
| `ppp-authentication` | link | PPP authentication (PAP, CHAP; RFC 1334, RFC 1994) | the provider's own login, in the protocol the provider dictates, carried only to its access concentrator on the line |
| `icmp-error` | link | ICMP error messages (RFC 792: unreachable, time exceeded, parameter problem) | a router's or a host's word about another packet, carrying that packet's header, which path MTU discovery and every error a client sees depend on |
| `echo-reply` | link | ICMP echo reply (RFC 792) | the answer to an echo the firewall lets in (Q-255), carrying back the asker's own bytes |
| `mdns` | link | Multicast DNS (RFC 6762), to 224.0.0.251 or ff02::fb, port 5353: a whole message -- or as much as the capture kept -- of a standard query's operation and no error (section 18), every name it asks of or answers for within the link's zones (local., the link-local reverse zones, the reverse names of the machine's own addresses and of the links it provides; sections 3 and 4); a query from any port (section 5.1), a response from 5353 alone, of the identifier nought and no question (sections 6 and 18.1) | discovery of the link's own devices, link-local and never routed |
| `mdns-unicast` | link | Multicast DNS (RFC 6762) by unicast, from port 5353 to a peer on a link the machine provides, the same message as to the group: a response to a question that asked for one (section 5.4) or came from another port (section 6.7), and a query to a host's port 5353 (section 5.5) | discovery of the link's own devices, answered to the device that asked, or asked of one host alone where a network keeps its clients apart (decision 0284); never routed |
| `ssdp` | link | SSDP (UPnP Device Architecture 2.0), to 239.255.255.250:1900, and to a device on a link the machine provides: an answer to its search, a search of the reflector's asked of it | discovery of the link's own devices, which the reflector passes on one way between the networks a router provides and which has no encrypted form (Q-492, decision 0284) |
| `igmp` | link | IGMP membership reports (RFC 9776, RFC 2236), to a group of 224.0.0.0/24 | how a machine tells the link's switches which link-local groups it listens to -- multicast DNS's among them -- sent with a time to live of one and never routed |
| `layer2-update` | link | the layer 2 update: an IEEE 802.2 XID frame of six bytes, null, to the broadcast address, with a station's address as its source -- the practice of IEEE 802.11F, withdrawn in 2006, as Linux's mac80211 sends it (ieee80211_send_layer2_update) | the access point of a WLAN says it in a station's name the moment it lets the station in, so that the link's switches learn where it is; the machine never sends it, and it carries nothing but the address every frame of the station shows |
| `dns-served` | exempt | DNS (RFC 1035), answered on a port an opening of the resolver names | the resolver a client is handed by DHCP, every answer validated by DNSSEC before it is passed on (§12, Q-183) |
| `dns-joined` | debt, M3.196, until 2027-01-31 | DNS (RFC 1035), asked of a resolver the capture shows DHCP (option 6) or the provider's IPCP (options 129 and 131) naming | a machine running no resolver of its own asks the one the network it joins hands it (Q-053), which usually speaks no TLS; the owner's answer asks it over TLS where it offers that, by DNR, then DDR, and plain only with a finding, once that is built |
| `dns-project` | debt, M5.132, until 2027-01-15 | DNS (RFC 1035), asked of a resolver the configuration names that is the address of a machine of the same project running a network the two share (`networks.named_by`) | the project's router answers its clients, and the project's names to the machines that run a resolver of their own, on port 53 alone until it offers DNS over TLS with the project's authority (Q-634); no warning of the configuration says so yet, which the owner's answer to item 11.8 asks of a resolver asked in the clear |
| `ntp-served` | exempt | NTP (RFC 5905), answered on a port an opening of the clock names | a client that asks the time without NTS is answered the time alone; the machine's own clock is never set by it (§12, Q-263) |
