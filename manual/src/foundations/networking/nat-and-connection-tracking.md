---
type: explanation
---

# NAT and connection tracking

A home or an office has dozens of devices and usually one public IPv4
address. Network address translation, NAT, lets all of them reach the
internet through that one address: the router rewrites the source of every
packet it sends out and remembers each conversation, so that it can send
the answers back to the right device. The memory it uses is the same one a
stateful firewall decides by: the connection table. This page explains what
the connection table holds, how a router translates addresses and ports,
how long it remembers a conversation, and what translation breaks.

This page builds on [Subnets, prefixes and CIDR](subnets-and-cidr.md),
[Routing and gateways](routing.md) and [TCP, UDP and ports](tcp-and-udp.md).

## Why addresses are translated

IPv4 has about 4.3 billion addresses, and the regional registries handed
out the last free blocks between 2011 and 2019. Long before that, RFC 1918
set three ranges apart for private use: `10.0.0.0/8`, `172.16.0.0/12` and
`192.168.0.0/16`. Anyone may use them inside a network, and no router of the
internet carries them. A device with a private address can therefore talk to
its neighbours, but an answer from the internet could never find its way
back to it.

A translating router stands between the two. Every packet that leaves
towards the internet gets the router's public address as its source, and
every answer that comes back gets the device's private address as its
destination again. To the internet, the whole network looks like one
machine that opens a great many connections.

## The connection table

To send answers back, the router has to remember every conversation. Linux
does this in its *connection tracker*, part of netfilter, the kernel's
packet-filtering framework. Every packet that passes is looked up in a
table of *connections*, each identified by its *five-tuple*: the protocol,
the source address and port, and the destination address and port. The
entry holds the tuple both ways, as the packet left and as its answer
comes back, plus a state and a timer.

{{#diagram nat-and-connection-tracking-states}}

A packet is in one of these states, as nftables names them in `ct state`:

- **new**: the first packet of a conversation the table does not know;
- **established**: a packet of a conversation the table has seen answered;
- **related**: a packet that belongs to a known conversation without being
  part of it, such as an ICMP error about it;
- **invalid**: a packet the tracker cannot place, such as a TCP segment
  that fits no connection;
- **untracked**: a packet a rule marked to bypass the tracker.

The tracker follows TCP's handshake and its closing, and keeps an entry
for as long as the protocol suggests: a TCP connection that has been set up
and answered stays for five days of idleness by Linux's default, a
half-opened one for two minutes, and UDP, which has no connections, for 30
seconds after one packet and for two minutes once both sides have spoken.

The table has a fixed size, `nf_conntrack_max`, which Linux derives from the
machine's memory unless it is set. When it is full, the tracker cannot add
an entry and the kernel drops the packet that needed one. That is what
makes the table a target: a flood of new conversations, real or forged,
fills it, and from then on every new connection of everybody fails.

### Why the firewall needs it too

A *stateless* filter judges each packet alone, so it cannot tell an answer
to a request the network sent from an unrequested packet from outside. A
*stateful* filter can: it lets in what is `established` or `related` and
judges only what is `new`. One rule, `ct state established,related
accept`, opens the way back for everything the network starts, and nothing
else. Translation and stateful filtering share the table for that reason,
and every modern firewall on Linux depends on it.

## Translating the source

{{#diagram nat-and-connection-tracking-masquerade}}

*Source NAT* rewrites the source of a packet as it leaves. *Masquerading*
is source NAT to whatever address the outgoing interface has at the moment,
which suits a line whose address changes. With one public address and many
devices, two devices may use the same source port at once, so the router
rewrites the port as well when it has to. RFC 3022 calls this *network
address port translation*, and it is what nearly every home router does.

The steps, for a laptop at `192.168.1.20` that opens a web page:

1. The laptop sends from `192.168.1.20:50000` to `198.51.100.7:443`.
2. The router records the connection and rewrites the source to its public
   address, `203.0.113.17:50000`, or another port if that one is taken.
3. The server answers to `203.0.113.17:50000`.
4. The router finds the entry by the answer's tuple, rewrites the
   destination back to `192.168.1.20:50000` and forwards it.

Translation happens once per connection: the router decides the mapping on
the first packet and applies it to every later one by the table.

## Translating the destination

*Destination NAT* rewrites where a packet goes. Its common form is the
*port forward*: the router accepts packets to its public address on one
port and sends them on to a server inside. Without it nothing from the
internet can open a connection to a device behind a translator, because the
router has no entry that says where such a packet belongs. A translator
therefore shields a network by accident, but it is no firewall: any
forwarded port, any protocol that opens a way from inside, and any IPv6
address the network also has bypass it.

## How a translator behaves

Applications that are not plain clients, such as voice calls, games and
peer-to-peer tunnels, depend on details of how a translator maps and
filters. RFC 4787 for UDP and RFC 5382 for TCP name them:

| Behaviour | What it means |
| --- | --- |
| Endpoint-independent mapping | One internal address and port keep one external port, whatever destination they talk to, so a peer can learn it and use it |
| Address-dependent filtering | Answers are let in only from an address the device sent to before |
| Hairpinning | A device can reach another device of its own network by the router's public address |
| Idle timeout | How long a quiet mapping is kept: at least 2 minutes for UDP (RFC 4787) and at least 2 hours and 4 minutes, 7,440 seconds, for an established TCP connection (RFC 5382) |

A translator that forgets a quiet TCP connection sooner than two hours
breaks every connection that relies on TCP's own keepalive, which by
default only speaks after two hours of silence.

## Caveats

- **The end-to-end principle is broken.** A device behind a translator can
  be reached from outside only through forwards someone configures, or
  through tricks that send a packet out first. Protocols that carry
  addresses inside their messages, such as FTP and SIP, need a *helper*
  in the router that reads and rewrites them; such helpers parse untrusted
  traffic in the kernel and are a known source of flaws.
- **Shared addresses hide who did what.** Everything a network sends comes
  from one address, so a complaint about it names the network, not the
  device, unless the router keeps a log of its translations.
- **The table is finite.** One device that opens connections without
  end, a misbehaving download or a compromised machine, can fill it for
  everyone, unless each client has a ceiling of its own.
- **Translation upon translation.** A provider may translate again
  (*carrier-grade NAT*, in `100.64.0.0/10`, RFC 6598), and so may a modem
  in front of a router. Each layer adds its own timeouts and limits, and
  nothing behind it can be reached from the internet, see
  [Internet uplinks](internet-uplinks.md).
- **Changing lines breaks connections.** A mapping holds the public address
  of the line it was made on. When a router switches to another line, every
  translated connection ends.

## Where atomos uses it

- A route from a network to one the internet is behind masquerades on that
  network's interface, by its name and never by an address, so the line's
  changing address needs no rule changed. Between two networks a machine
  provides itself nothing is translated, so that the operator always sees
  which machine asked.
- The image sizes the connection table itself, 131,072 entries at the
  least and more with the machine's memory, and gives every client a
  ceiling of 8,192 forwarded connections, a sixteenth of the least table,
  as [Rate limits and floods](../../concepts/rate-limits-and-floods.md)
  explains.
- A translated connection is forgotten after 7,440 seconds of idleness,
  RFC 5382's least for a translator, while one the machine only routes keeps
  Linux's five days.
- Under a flood atomos keeps forged handshakes out of the table altogether,
  as [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains.

## Specifications

- [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), *Address Allocation
  for Private Internets*
- [RFC 3022](https://www.rfc-editor.org/rfc/rfc3022), *Traditional IP
  Network Address Translator (Traditional NAT)*
- [RFC 4787](https://www.rfc-editor.org/rfc/rfc4787), *Network Address
  Translation (NAT) Behavioral Requirements for Unicast UDP*
- [RFC 5382](https://www.rfc-editor.org/rfc/rfc5382), *NAT Behavioral
  Requirements for TCP*
- [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598), *IANA-Reserved IPv4
  Prefix for Shared Address Space*
- [The kernel's conntrack settings](https://docs.kernel.org/networking/nf_conntrack-sysctl.html),
  the table's size and every timeout

## Related

- [Packet filtering and nftables](packet-filtering.md), the rules that ask
  the connection table
- [Routing and gateways](routing.md), which decides where a translated
  packet leaves
- [Internet uplinks](internet-uplinks.md), and the translation a provider
  does itself
- [Tunnels and WireGuard](tunnels-and-wireguard.md), how a device behind a
  translator stays reachable
