---
type: explanation
---

# Ethernet, MAC addresses and ARP

On a local network, a host has to hand each piece of data to the right
interface among many on the same wire, and it knows its peers only by IP
address. Ethernet solves the first problem with frames and hardware
addresses, and ARP solves the second by asking the network which hardware
address belongs to an IP address. This page explains the Ethernet frame,
the MAC address, how a switch learns where each address is, broadcast and
multicast, and ARP, together with the weaknesses all of them share.

This page builds on [Hosts, interfaces and layers](hosts-interfaces-and-layers.md).

## From a shared cable to switched links

Ethernet was designed at Xerox PARC in 1973 and standardised by DEC, Intel
and Xerox in 1980; the IEEE published it as 802.3 in 1983, and the IEEE
802.3 working group has extended it since, from 10 megabits a second to
800 gigabits. The first Ethernet was one coaxial cable that every host
shared. A host listened before it sent and, when two sent at once, both
noticed the collision, waited a random time and tried again (*carrier
sense, multiple access with collision detection*, CSMA/CD).

Today every host has a cable of its own to a switch, and each cable
carries traffic in both directions at once (*full duplex*), so collisions
no longer happen. What survives from the shared cable is the frame, the
hardware address and the idea that a frame sent to everybody reaches every
host on the local network.

## The frame

Everything Ethernet carries travels in frames of this layout. The sizes
are in bytes:

| Field | Size | What it holds |
| --- | --- | --- |
| Preamble and start delimiter | 8 | a fixed bit pattern the receiver synchronises its clock on; not part of the frame proper |
| Destination address | 6 | the MAC address of the receiving interface, or a group address |
| Source address | 6 | the MAC address of the sending interface |
| VLAN tag | 0 or 4 | present only on tagged frames, as [VLANs, tags and trunks](vlans.md) explains |
| EtherType | 2 | what the payload is: `0x0800` IPv4, `0x0806` ARP, `0x86DD` IPv6 |
| Payload | 46 to 1500 | the packet; padded to 46 bytes where it is shorter |
| Frame check sequence | 4 | a CRC-32 checksum over the frame; a frame that fails it is dropped |

So a frame is at least 64 bytes long and, untagged, at most 1518. The
1500 bytes of payload are the link's MTU, its maximum transmission unit.
Between two frames the sender leaves a gap of at least 12 byte times.
Some networks raise the MTU to about 9000 bytes, as *jumbo frames*, which
every device on the path then has to accept.

The checksum catches frames damaged on the wire, not frames altered on
purpose: anybody who changes a frame can compute a new CRC-32.

## MAC addresses

The hardware address of an Ethernet interface is its **MAC address**,
*media access control*, 48 bits long and written as six bytes in
hexadecimal: `a4:bb:6d:00:1f:01`. The IEEE calls it an EUI-48.

- The first three bytes are the manufacturer's **organisationally unique
  identifier**, bought from the IEEE; the manufacturer numbers its cards
  with the last three.
- The lowest bit of the first byte is the **group bit**. Set, the address
  names a group of interfaces rather than one.
- The second-lowest bit of the first byte is the **local bit**. Set, the
  address was not assigned by a manufacturer but chosen locally, as
  virtual machines, bonds and phones that hide their identity do.

A MAC address is meant to be unique on its local network, and the
manufacturer's numbering makes it unique in the world. It is still only a
number the sending interface writes into its frames; any host can write
another one.

## Unicast, broadcast and multicast

A frame is sent to one of three kinds of destination:

- **Unicast**, one interface: the receiver's MAC address.
- **Broadcast**, every interface on the local network: the address
  `ff:ff:ff:ff:ff:ff`. A host that does not know whom to ask, such as a
  DHCP client without an address or an ARP request, broadcasts.
- **Multicast**, the interfaces that joined a group: an address with the
  group bit set. IPv4 multicast groups map to `01:00:5e:...` addresses.

The part of a network a broadcast reaches is its **broadcast domain**.
Switches extend it, routers end it, and every host in it has to look at
every broadcast. That cost is one reason large networks are split into
smaller ones.

## How a switch forwards

{{#diagram ethernet-and-arp-switch}}

A switch learns where each address is by reading the frames it forwards.
For every frame that arrives it notes the source address and the port it
came in on, in its **forwarding table**. To forward the frame, it looks up
the destination address:

- Found: it sends the frame out of that port alone.
- Not found, or a broadcast: it **floods** the frame out of every port
  but the one it came in on. When the receiver answers, the switch learns
  its port too, and later frames go to it directly.

An entry ages out when its address has not been seen for a while, 300
seconds by IEEE 802.1Q's recommended default, so a host moved to another
port is found again. A multicast frame is flooded like a broadcast unless
the switch listens to the hosts' group memberships, which is called *IGMP
snooping*.

## ARP: from an IP address to a MAC address

A host that sends a packet to an IP address on its own network has to put
the receiver's MAC address into the frame, and at first it knows only the
IP address. The **Address Resolution Protocol**, RFC 826 from 1982, finds
it by asking everybody.

{{#diagram ethernet-and-arp-exchange}}

1. Host A broadcasts an **ARP request**: *who has 192.168.10.5? Tell
   192.168.10.20*, with its own MAC address in it. The switch floods it,
   so every host on the local network receives it.
2. Host B, which has 192.168.10.5, answers with an **ARP reply**, by
   unicast to A: *192.168.10.5 is at* B's MAC address. On the way the
   switch learns B's port.
3. A keeps the answer in its **ARP cache**, which Linux calls the
   *neighbour table*, and sends the packet to B's MAC address. Every
   later packet uses the cache, until the entry expires.

For a destination outside its network, the host asks ARP for its
gateway's MAC address instead and sends the packet to the gateway, which
forwards it. The packet's IP header names the far host all along; only
the frame names the gateway.

Linux holds an entry for a while and checks it again when it goes stale:
an entry that was confirmed is trusted for a random time around 30
seconds, the kernel's `base_reachable_time`, before it has to be confirmed
again.

Two more uses of ARP matter:

- A **gratuitous ARP** announces an address nobody asked about: a host
  broadcasts a reply for its own IP address, so that every cache on the
  network updates. A router that takes over a virtual address from another
  does exactly this, as [Virtual addresses and VRRP](../availability/virtual-addresses-and-vrrp.md)
  explains.
- An **ARP probe** asks for an address from the sender address `0.0.0.0`,
  so that a host can find out whether an address is free before it uses
  it. RFC 5227 defines it, and [DHCP](../services/dhcp.md) clients use it.

IPv6 has no ARP; it finds neighbours by ICMPv6 messages, the *neighbour
discovery protocol*.

## Caveats

- **ARP believes anyone.** A host accepts a reply it never asked for and
  overwrites its cache with it. An attacker on the local network can tell
  a victim that the gateway's IP address is at the attacker's MAC address
  and so read and change everything the victim sends out (*ARP spoofing*).
  Only the network can stop it, by checking replies against known
  bindings of IP and MAC addresses, which switches call *dynamic ARP
  inspection*.
- **A MAC address is not an identity.** Any interface can send with any
  source address. Admitting a device by its MAC address keeps out only
  those who do not try; port authentication with certificates, IEEE
  802.1X, proves who is behind a port.
- **A forwarding table can be filled.** A host that sends frames from
  thousands of invented source addresses fills a switch's table, after
  which the switch floods every frame to every port and everybody can
  read everybody's traffic. A limit of addresses per port prevents it.
- **Floods have no end where links form a loop.** A broadcast that a loop
  carries back to the switch it came from is flooded again, without end,
  until the network stops. [Bridges and the spanning tree](bridges-and-stp.md)
  explains how switches prevent it.
- **Broadcasts cost every host.** A flood of broadcasts, by mistake or by
  intent, reaches every host of the broadcast domain and its processor.
- **Randomised addresses.** Phones and laptops increasingly choose a new
  locally administered MAC address per network, so that networks cannot
  follow them. A network that recognises its devices by MAC address loses
  them.

## Where atomos uses it

- atomos counts broadcast and multicast frames per source, per port and in
  total before the kernel reads them, so that a flood or an ARP sweep
  cannot take a machine, as [XDP before the network stack](../../concepts/xdp-before-the-stack.md)
  explains.
- A machine's configuration names the socket a network is on by the
  card's PCI slot or its MAC address, as
  [Define networks and VLANs](../../guides/networking/define-networks-and-vlans.md)
  describes.
- Where atomos bridges ports into a switch, it is to snoop DHCP and check
  ARP against the bindings it knows, limit the MAC addresses per port and
  admit devices by 802.1X certificates rather than by MAC address; this is
  decided and not built yet, and [Bridges and the spanning tree](bridges-and-stp.md)
  describes it.
- The two members of a router pair announce their shared address with
  gratuitous ARP when one takes over, as [Router pairs](../../concepts/router-pairs.md)
  explains.

## Specifications

- [IEEE 802.3](https://standards.ieee.org/ieee/802.3/10422/), *IEEE
  Standard for Ethernet*
- [RFC 826](https://www.rfc-editor.org/rfc/rfc826), *An Ethernet Address
  Resolution Protocol*
- [RFC 894](https://www.rfc-editor.org/rfc/rfc894), *A Standard for the
  Transmission of IP Datagrams over Ethernet Networks*
- [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227), *IPv4 Address
  Conflict Detection*
- [RFC 9542](https://www.rfc-editor.org/rfc/rfc9542), *IANA
  Considerations and IETF Protocol and Documentation Usage for IEEE 802
  Parameters*, the MAC address's bits and the multicast mapping
- [IEEE 802.1Q](https://standards.ieee.org/ieee/802.1Q/10323/), *Bridges
  and Bridged Networks*, how a switch learns and ages its addresses

## Related

- [Hosts, interfaces and layers](hosts-interfaces-and-layers.md), where the
  link layer sits
- [IPv4 and IPv6 addresses](ip-addresses.md), the addresses ARP resolves
- [VLANs, tags and trunks](vlans.md), several broadcast domains on one
  switch
- [DHCP](../services/dhcp.md), which is made of broadcasts and ARP probes
