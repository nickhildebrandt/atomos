---
type: explanation
---

# TCP, UDP and ports

IP delivers packets from one machine to another, but a machine runs many
programs at once, and IP promises nothing: a packet may be lost, arrive
twice or arrive after one sent later. The transport protocols sit on top
of IP and solve both problems in two different ways. UDP adds only a port,
so that a packet reaches the right program; TCP adds ports and a reliable,
ordered stream of bytes. This page explains ports, what each protocol
gives and costs, TCP's handshake and its stream, and how the size of a
packet is agreed along a path.

This page builds on [Hosts, interfaces and layers](hosts-interfaces-and-layers.md)
and [IPv4 and IPv6 addresses](ip-addresses.md).

## Ports

A *port* is a 16-bit number, 0 to 65535, that names one program's endpoint
on a machine. A program *listens* on a port, and a packet to the machine's
address and that port reaches it. The pair of an address and a port is a
*socket address*, written `192.0.2.10:443`, and a conversation is named by
both ends' socket addresses and its protocol, the *five-tuple*.

IANA keeps the register of which service uses which port, as RFC 6335
describes:

| Range | Name | Use |
| --- | --- | --- |
| 0 to 1023 | system ports | well-known services: 22 SSH, 53 DNS, 67 and 68 DHCP, 123 NTP, 443 HTTPS |
| 1024 to 49151 | user ports | registered services, such as 5432 for PostgreSQL and 51820 for WireGuard |
| 49152 to 65535 | dynamic ports | chosen by the machine for its own end of a connection |

A client normally does not pick its port: the kernel gives it a free
*ephemeral* port. Linux uses 32768 to 60999 by default, not IANA's range.
On Linux a program needs a privilege to listen on a port below 1024, an old
rule that once told a client the server was run by the machine's
administrator.

## UDP: a datagram and nothing more

UDP, defined in RFC 768 in 1980, adds an 8-byte header to IP: the source
port, the destination port, a length and a checksum. A UDP *datagram* is
sent and forgotten. There is no connection, no acknowledgement, no
retransmission and no order. A datagram arrives whole or not at all.

That is enough, and better than TCP, wherever a question fits one packet
and the program can ask again, or where late data is worthless anyway,
as in DNS, DHCP, NTP, voice and video calls. It is also the base for protocols
that build their own reliability where they need it, such as QUIC, which
carries HTTP/3, and WireGuard.

The price is that UDP proves nothing about the sender. A server that
answers a UDP question sends its answer to whatever source address the
question carried, which anyone can forge. An attacker who sends a small
question with the victim's address as its source makes the server send a
larger answer to the victim: a *reflection* attack, and with a large
answer, an *amplification* attack.

## TCP: a reliable stream

TCP, now defined in RFC 9293, gives two programs a *connection*: a stream
of bytes in each direction that arrives complete and in order, or the
connection fails and both sides learn it. It builds this on IP's
unreliable packets with a few ideas.

- **Sequence numbers.** Every byte of the stream has a number. Each
  *segment*, a TCP packet, carries the number of its first byte, so the
  receiver can put segments in order and recognise duplicates.
- **Acknowledgements.** The receiver tells the sender the number of the
  next byte it expects. Whatever is not acknowledged in time is sent
  again.
- **The window.** The receiver announces how many bytes it can still take,
  so a fast sender cannot overrun a slow reader. This is *flow control*.
- **Congestion control.** The sender also limits itself to what the path
  seems able to carry, starting slowly and backing off when packets are
  lost, so that many connections share a line instead of collapsing it.
  Linux uses CUBIC by default, RFC 9438.

### The handshake and the close

{{#diagram tcp-and-udp-handshake}}

A connection starts with three segments, the *three-way handshake*:

1. The client sends a **SYN** with its initial sequence number, chosen at
   random, and the options it supports.
2. The server answers with a **SYN-ACK**: its own initial sequence number,
   and an acknowledgement of the client's.
3. The client sends an **ACK** of the server's number. Both sides now know
   that the other can send and receive, and data can flow.

Random initial numbers matter: a sender that cannot see the answers cannot
guess them, so it cannot inject segments into a connection or complete a
handshake from a forged address. A server keeps a little state for every
SYN it answered until the ACK arrives, which is what a *SYN flood* exploits
by sending SYNs that are never completed. Linux's *SYN cookies* answer
without keeping that state, by encoding it in the server's sequence number.

A side that has finished sending says so with a **FIN**, which the other
acknowledges; a connection is closed when both have. A **RST** ends a
connection at once, as the answer to a segment that belongs to no
connection, or when a program aborts. The side that closed first waits in
*TIME_WAIT*, 60 seconds on Linux, so that a delayed segment of the old
connection cannot be mistaken for one of a new connection with the same
five-tuple.

### Options in the handshake

The SYN and SYN-ACK carry the options both sides agree for the whole
connection. Three matter for speed:

- **Window scaling** (RFC 7323): the window field has 16 bits, at most
  64 KiB; scaling multiplies it, so that a fast line with a long delay can
  be filled. Without it, one connection carries at most the window per
  round trip: 64 KiB every 30 ms is about 17 Mbit/s, however fast the line.
- **Selective acknowledgements**, SACK (RFC 2018): the receiver says which
  later blocks it already has, so that only what is missing is sent again.
- **Timestamps** (RFC 7323), which measure the round trip and protect
  against old sequence numbers coming back on fast connections.

## How large a packet may be

{{#diagram tcp-and-udp-sizes}}

Every link has a *maximum transmission unit*, MTU: the largest packet it
carries in one frame. Ethernet's is 1500 bytes. A tunnel or a session
protocol wraps each packet in headers of its own, so the packet inside has
less room:

| Path | MTU | TCP payload per segment (MSS) |
| --- | --- | --- |
| Ethernet | 1500 | 1460 |
| PPPoE session (RFC 2516) | 1492 | 1452 |
| DS-Lite tunnel, IPv4 in IPv6 (RFC 6333) | 1460 | 1420 |
| WireGuard tunnel, its default | 1420 | 1380 |

TCP's *maximum segment size*, MSS, is the largest payload a segment may
carry: the MTU less 20 bytes of IPv4 header and 20 bytes of TCP header.
Each side announces its MSS in the handshake, from its own link's MTU, and
neither knows the narrowest link of the path between them.

A packet larger than the next link's MTU has two fates. If the sender
allowed it, a router cuts it into *fragments*, which only the destination
puts together again; fragments cost the receiver memory while it waits for
all of them, and one lost fragment loses the whole packet. If the sender
set the *don't fragment* bit, as TCP does on Linux, the router drops the
packet and sends back an ICMP message, *fragmentation needed*, with the
MTU it can carry. The sender lowers its size and sends again. This is
*path MTU discovery*, RFC 1191.

## Caveats

- **Path MTU discovery depends on ICMP.** A firewall on the path that drops
  every ICMP message also drops the one that says the packet was too large.
  The handshake then succeeds, small requests work, and the first large
  answer never arrives: a *black hole*. Routers on tunnels and PPPoE lines
  therefore rewrite the MSS in passing SYNs to fit (*MSS clamping*), and
  RFC 8899 describes how a sender can find the size by probing instead.
- **UDP proves no sender.** Any UDP service reachable from the internet
  can be used to reflect traffic at somebody else, and a UDP source address
  is no identity.
- **Half-open connections are a resource.** Every SYN a server answers
  without cookies costs memory, and every connection a firewall tracks
  costs an entry in its table.
- **Long silence ends connections.** A translator or a stateful firewall
  that forgets a quiet connection drops its next segment; TCP's own
  keepalive speaks only after two hours of silence.
- **A port says nothing about what answers.** Any program may listen on
  any port it is allowed; port 443 is HTTPS by convention, not by proof.

## Where atomos uses it

- A configuration names a service by the protocol it speaks and a route
  by the families of traffic it carries, never by a port; where a port has
  to be written -- software atomos's catalogue does not describe -- it is
  `tcp/<n>` or `udp/<n>`, the protocol and the port together.
- Under a flood, atomos answers TCP handshakes to public ports in its
  firewall with SYN cookies and announces an MSS of 1380, which fits the
  narrowest common path in the preceding table, as
  [Floods and forged senders](../../concepts/floods-and-forgeries.md)
  explains, together with what a cookie costs window scaling and SACK.
- A route out over a PPPoE session clamps the MSS on the session's device.
- A machine drops fragments addressed to it on every network where nothing
  it runs needs one, because reassembly holds memory for each.
- Every client has a ceiling of new connections a second, as
  [Rate limits and floods](../../concepts/rate-limits-and-floods.md)
  explains.

## Specifications

- [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293), *Transmission
  Control Protocol (TCP)*
- [RFC 768](https://www.rfc-editor.org/rfc/rfc768), *User Datagram
  Protocol*
- [RFC 6335](https://www.rfc-editor.org/rfc/rfc6335), *Internet Assigned
  Numbers Authority (IANA) Procedures for the Management of the Service
  Name and Transport Protocol Port Number Registry*
- [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323), *TCP Extensions for
  High Performance*, window scaling and timestamps
- [RFC 2018](https://www.rfc-editor.org/rfc/rfc2018), *TCP Selective
  Acknowledgment Options*
- [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191), *Path MTU Discovery*,
  and [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899), *Packetization
  Layer Path MTU Discovery for Datagram Transports*
- [RFC 4987](https://www.rfc-editor.org/rfc/rfc4987), *TCP SYN Flooding
  Attacks and Common Mitigations*
- [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438), *CUBIC for Fast and
  Long-Distance Networks*

## Related

- [NAT and connection tracking](nat-and-connection-tracking.md), how a
  router follows TCP's handshake and UDP's exchanges
- [Packet filtering and nftables](packet-filtering.md), the rules that match
  on protocols and ports
- [Internet uplinks](internet-uplinks.md), where PPPoE and DS-Lite take
  their bytes from the MTU
- [Tunnels and WireGuard](tunnels-and-wireguard.md), a protocol built on
  UDP
