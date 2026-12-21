---
type: explanation
---

# Hosts, interfaces and layers

Two computers that want to exchange data need a medium between them, an
agreement on how to put data onto it, and a way to name each other. A
computer network is everything that provides those three things. This page
explains the parts a network is made of -- hosts, interfaces, links,
switches and routers -- and the idea of layers, which every later page of
the networking pages relies on: each layer solves one problem and hands the rest
to the layer below.

## Hosts, interfaces and links

A **host** is any device that sends or receives data on a network: a
server, a laptop, a printer, a router. A host takes part in a network
through a **network interface**: the hardware that turns data into signals
on a cable or a radio channel and back. A wired interface is usually a
*network card*, its socket the place a cable is plugged in. A host can have
several interfaces, and a router always has at least two.

A **link** is what joins interfaces directly: one cable between two
sockets, or one radio channel that several devices share. Everything an
interface sends onto a link reaches the other interfaces on that link
without any device deciding where it goes.

Links alone do not scale. Two kinds of device join them into larger
networks:

- A **switch** joins several links into one *local network*. It reads the
  hardware address a frame is sent to and passes the frame on to the
  socket behind which that address is, and to no other. To the hosts the
  switch is invisible: they behave as if they all shared one link.
- A **router** joins separate networks. It reads the *network address* a
  packet is sent to, looks up which of its networks leads towards it, and
  sends the packet on there. Every host has to know a router, its
  *gateway*, to reach anything outside its own network.

The internet is millions of such networks, joined by routers. No host
knows the whole of it; each knows its own network and the next router,
and each router knows only which neighbour to hand a packet to.

{{#diagram hosts-interfaces-and-layers-network}}

## Frames and packets

Data does not travel as one stream. It is cut into pieces, and each piece
carries in front of it a **header**: a few bytes in a fixed layout that
say where the piece comes from, where it goes and how to read the rest.
The piece behind the header is its **payload**.

Two kinds of piece matter from the start:

- A **frame** travels across one link. Its header names the sending and
  the receiving interface by their hardware addresses. A frame never
  leaves its local network: a router takes the payload out of the frame
  that arrived and puts it into a new frame for the next link.
- A **packet** travels from the first host to the last, across every link
  and router between them. Its header names the two hosts by their network
  addresses, the IP addresses, which stay the same along the whole way.

So a packet rides inside a frame, and on its way through three routers it
rides inside four different frames, one per link, while the packet itself
stays the same. This nesting of one piece inside another is called
**encapsulation**, and it is the idea the layers are built on.

## Layers

A network has to solve many problems at once: signalling on a wire,
finding the next device on a link, finding a path across networks,
delivering data to the right program, and agreeing on what that data
means. No single protocol solves them all. Instead, each problem has a
**layer** of its own, and each layer uses the one below it without knowing
how that one works. An email program does not know whether its data
crosses a fibre or a radio link, and a network card does not know that its
frames carry email.

Two models describe the layers.

The **OSI reference model**, published by ISO in 1984 and now ISO/IEC
7498-1, has seven layers. Its numbers are the ones network engineers still
speak in: *layer 2* for switching, *layer 3* for routing, *layer 4* for
ports and connections.

The **internet's own model**, set down in RFC 1122 in 1989, has four
layers, and it describes what the internet actually runs:

| Internet layer | OSI layer | What it solves | Example protocols | Its address |
| --- | --- | --- | --- | --- |
| Link | 1, physical; 2, data link | signals on the medium, frames to the next interface | Ethernet, Wi-Fi, PPP | hardware (MAC) address |
| Internet | 3, network | packets across networks, from host to host | IPv4, IPv6, ICMP | IP address |
| Transport | 4, transport | data from program to program, reliably or not | TCP, UDP | port |
| Applications | 5 to 7, session, presentation, applications | what the data means | DNS, HTTP, SSH, DHCP | names, paths |

Each layer has an address of its own, and each answers a different
question. The hardware address says *which interface on this link*; the IP
address says *which host on the internet*; the port says *which program on
that host*.

## How encapsulation works

{{#diagram hosts-interfaces-and-layers-encapsulation}}

When a program sends data, each layer on the way down puts its own header
in front of what the layer over it handed it:

1. The program hands its data to the transport layer, by naming a host and
   a port.
2. The transport layer adds its header, with the two ports, and hands
   the result -- a *segment* in TCP, a *datagram* in UDP -- to the internet
   layer.
3. The internet layer adds the IP header, with the two hosts' addresses,
   and so makes a packet. It decides which interface and which next device
   the packet goes to.
4. The link layer adds the frame's header, with the two hardware
   addresses, and a checksum at the end, and the interface sends the frame
   as signals.

The receiving host works the other way up. Each layer reads its own
header, checks it, removes it and hands the payload to the layer the
header names: the frame's *EtherType* says that an IPv4 packet is inside,
the IP header's *protocol* field says TCP, and the TCP header's
*destination port* names the program.

Every header costs room. A frame on Ethernet carries at most 1500 bytes
of payload -- the link's **maximum transmission unit**, its *MTU* -- and
an IPv4 header and a TCP header take 40 of them, which leaves 1460 bytes
of the program's own data in each frame. Where another layer is added, as
a tunnel or a provider's line adds one, the room for data shrinks, which
[TCP, UDP and ports](tcp-and-udp.md) explains.

## Interfaces in Linux

Linux gives each interface a name, and the rest of the system refers to the
interface by it. The name of a physical card is derived from where the
card sits, so that it stays the same across starts: `enp3s0` is an Ethernet
card on PCI bus 3, slot 0. Linux also has interfaces with no hardware
behind them: `lo`, the *loopback* interface, which a host uses to reach
itself at `127.0.0.1`, and the virtual interfaces that the later pages
describe -- a VLAN, a bond, a bridge, a tunnel -- each made of other
interfaces or of software.

An interface name is at most 15 characters long, because the kernel keeps
it in 16 bytes, the last of them a terminating zero.

## Caveats

- **The layers are a model, not a law.** Real protocols sit between them.
  ARP, which finds a hardware address for an IP address, belongs to
  neither the link nor the internet layer. A VLAN tag is often called
  layer 2.5. A tunnel carries a whole link-layer frame inside a transport
  datagram, so the layers repeat inside each other. RFC 3439 describes
  where strict layering helps and where it costs.
- **Devices in the middle break the layering.** A router that translates
  addresses rewrites the ports of the transport layer, and a firewall
  reads them; neither is a host, yet both look beyond layer 3. A protocol
  that assumes nobody in the middle reads its headers can fail there.
- **An address at one layer proves nothing.** A hardware address and an IP
  address are written by the sender, and a sender can write any. Neither
  says who is sending. Proof of identity comes from cryptography, at a
  higher layer, as [What cryptography gives](../cryptography/what-cryptography-gives.md)
  explains.
- **The numbers mislead across models.** OSI's layers 5 and 6 have no
  separate protocols on the internet; when someone says *layer 7*, they mean
  the internet's top layer, the layer of the applications.

## Where atomos uses it

- A network in an atomos project is named after its interface, so its name
  is at most 15 characters, and a machine's network names the socket it is
  on by the card's PCI slot or its hardware address, as
  [Define networks and VLANs](../../guides/networking/define-networks-and-vlans.md)
  describes.
- atomos filters some frames at the link layer, before the kernel builds a
  packet from them, as [XDP before the network stack](../../concepts/xdp-before-the-stack.md)
  explains.
- The atomos Network Manager keeps every interface, address and route of a
  machine as its configuration declares them, as
  [The network manager](../../concepts/the-network-manager.md) describes.

## Specifications

- [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122), *Requirements for
  Internet Hosts -- Communication Layers*
- [ISO/IEC 7498-1](https://www.iso.org/standard/20269.html), *Open Systems
  Interconnection -- Basic Reference Model*
- [RFC 3439](https://www.rfc-editor.org/rfc/rfc3439), *Some Internet
  Architectural Guidelines and Philosophy*
- [systemd.net-naming-scheme](https://www.freedesktop.org/software/systemd/man/latest/systemd.net-naming-scheme.html),
  how Linux names network cards by where they sit

## Related

- [Ethernet, MAC addresses and ARP](ethernet-and-arp.md), the link layer in
  detail
- [IPv4 and IPv6 addresses](ip-addresses.md), the internet layer's
  addresses
- [TCP, UDP and ports](tcp-and-udp.md), the transport layer
- [How Linux receives a packet](how-linux-receives-a-packet.md), the layers
  as the kernel runs them
