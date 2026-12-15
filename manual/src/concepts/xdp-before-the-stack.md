---
type: explanation
area: networking
---

# XDP before the network stack

Every atomos machine on a network runs a small program on each frame its
network interfaces receive, before Linux builds anything of the frame. The
program drops what the firewall would drop anyway, and it holds DHCP to
budgets, so that a flood of made-up clients cannot take a DHCP server's
time from the real ones. This page explains where the program runs, what
it decides, why it never replaces the firewall, and what it cannot do.

## Where it runs

XDP, the eXpress Data Path, is a hook in the Linux network driver. A
program attached there runs on the frame as the driver received it, before
the kernel allocates a socket buffer, and before any packet socket, `tc`
filter or nftables rule sees it. The program can let the frame pass or drop
it; dropping costs the driver almost nothing, because nothing has been
built yet.

A driver that has no XDP of its own still offers *generic* XDP, which the
kernel runs once it has built the socket buffer. Generic XDP costs about
what nftables costs, but it still runs before the packet sockets, and that
is what matters for DHCP (below). atomos attaches natively where the driver
can, and generically where it cannot.

The program is written in C, compiled by Debian's clang when the image is
built, and kept in the image's verified system, where dm-verity holds it to
the signed image like every other file. The kernel's verifier checks it
before it runs: it may read only the frame it was given, must end, and
cannot call anything but the few helpers the kernel offers.

## What it decides

{{#diagram xdp-before-the-stack}}

- **Early drops.** A frame whose source is a loopback address, a multicast
  or reserved address, or `0.0.0.0` sending to anything but a broadcast is
  dropped; so is a TCP segment whose flags no TCP stack sends, such as SYN
  and FIN together. The firewall's own early chain drops exactly these, by
  exactly the same tests.
- **DHCP budgets.** A DHCP message to a server is counted three ways: per
  client, by hardware address, at the firewall's own ceiling of 60 a minute;
  per port; and in total.
- **Storm control.** Broadcast and multicast frames are counted per source,
  per port and in total, high enough for an ARP sweep of a whole subnet and
  the bursts of discovery protocols.

A budget is a rate and a burst, kept the way ITU-T I.371 describes its
generic cell rate algorithm: each budget remembers when it expects the next
frame, and a frame that comes earlier than the burst allows is dropped.
Every drop is counted by its reason, in a table the kernel keeps beside
the program.

A frame with VLAN tags is read behind them, as the kernel strips them, and
judged as the network it reaches: a frame tagged for one of the machine's
VLANs as that VLAN's, on the card it arrives on. A tag within a tag is
judged too, never passed on: the VLAN's interface strips the inner tag and
would hand the frame to its own listeners as untagged.

## DHCP starvation

A DHCP server answers clients that have no address yet, so it cannot know
who they are. It reads them through a *packet socket*, which Linux hands
every frame before `tc` and nftables run. atomos measured this on Linux
6.12: a frame the firewall drops still reaches the DHCP server. A flood of
DISCOVER messages, each from a different made-up hardware address, would
therefore reach the server at whatever rate the attacker sends, and each
looks like a new client, so no ceiling per client can stop it.

The program cannot tell a made-up address from a new client's -- nothing
at layer 2 can -- so it does what can be proven: it bounds what made-up
addresses take, and keeps them away from the clients that already hold a
lease. A client is *known* when the DHCP server's own lease file says it
holds a lease on that port; `atomos-node` reads the file every five
seconds and writes the known clients into a table the program only reads.
A known client is held to its own budget, the firewall's 60 a minute, and
to a generous share of its port -- but only a message that asks for the
address it is sent from: the DHCP server keys a lease by the hardware
address written inside the message, so a sender that borrows a known
client's address to ask for others is a newcomer. Every other hardware address is a
*newcomer*, however often it is seen, and all newcomers on a port share a
small budget: four messages a second, sixteen at once. A lease takes two
messages, a DISCOVER and a REQUEST, so a starvation takes at most eight
leases at once and two a second after. Seen twice, a made-up address is
still a newcomer; a record of a newcomer is made only for a message that
was let through, so a flood leaves nothing behind in the program's tables.

What counts as a message to the DHCP server is at least everything the
server's own packet filter takes for one: any UDP datagram to port 67,
whatever port it comes from, whatever address it goes to and whatever
length its IPv4 header claims. A narrower reading
-- only a client's port 68, say -- would let a flood sent from any other
port past every budget, since the server answers it all the same. An IPv4
header the kernel itself refuses, of another version or too short, is
dropped outright: no packet the stack would take, but one a packet socket
would still read.

What this proves, and what it does not: the clients that hold a lease keep
being served whatever a flood sends, and a pool empties no faster than two
addresses a second per port. A flood that lasts long enough still empties
it -- a /24 in about two minutes -- and a new client competes with the
flood for the newcomers' share while the flood lasts. Ending a starvation
takes a switch that limits the addresses each of its ports may use (port
security, IEEE 802.1X).

The claims of a router say this of the running machine: the prober leases
a client, waits until the program knows it, then floods the network's wire
with tens of thousands of made-up addresses, each asking twice and taking
every address it is offered. The client asks again during the flood and is
leased; the flood takes no more leases than the newcomers' budget lets;
and a new client after the flood still finds a free address. The same is
claimed of a flood sent from the known client's own address, asking for
made-up ones, and, on a network that arrives tagged, of a flood with a
second tag within the network's.

## An accelerator, never a guard

The firewall holds every rule whether the program runs or not. The program
only ever drops what the firewall would drop too, or what is over a budget;
it never lets through anything the firewall would refuse. So when it is not
there -- the object is unreadable, the kernel refuses it, the interface is
new -- nothing becomes reachable that was not, and only the DHCP budgets are
missing, which the machine's claims then report.

The program is loaded by `atomos-node`, the one process on the machine that
holds `CAP_BPF`, with `CAP_NET_ADMIN` beside it and nothing else: no socket
of any family, no file it may write. It attaches the program by *links*,
which the kernel closes when the process ends, so nothing it did outlives
it. Linux 6.12 checks no signature on a BPF program, so its integrity rests
on the verified image and on no other service holding `CAP_BPF`.

## What it cannot do

- **A flood larger than the line** fills the link before the program sees
  a frame. Only the provider upstream can drop it.
- **Generic XDP costs about what nftables costs.** On a card whose driver
  lacks native XDP the early drops save little; the DHCP budgets still
  work, because they run before the packet sockets.
- **Budgets bound a flood; they do not identify the attacker.** A port
  that floods with made-up addresses still takes the newcomers' share of
  that port; ending it there takes port security or IEEE 802.1X on the
  switch.
- **IPv6 is the firewall's alone.** The program reads IPv4; IPv6, DHCPv6
  and router advertisements pass it untouched.
- **A card that strips VLAN tags in hardware** would hand the program
  untagged frames on the parent interface, so atomos turns that offload off
  on every card, and the kernel takes the tag off in software. A frame
  tagged for one of the machine's VLANs is judged on the card as that
  VLAN's, because every listener on the card -- the DHCP server's among
  them -- sees it before the VLAN's own interface does. A frame with a
  priority tag, VLAN 0, is read behind the tag, as the kernel hands it on
  untagged. A frame of more than two tags is dropped.

## Related

- [Rate limits and floods](rate-limits-and-floods.md)
- [Floods and forged senders](floods-and-forgeries.md)
- [Closed by default](closed-by-default.md)
- [Expectations and claims](expectations-and-claims.md)
