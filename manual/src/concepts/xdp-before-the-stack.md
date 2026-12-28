---
type: explanation
area: networking
---

# XDP before the network stack

An atomos machine runs a small program on each frame some of its network
interfaces receive, before Linux builds anything of the frame: on the
networks where the program guards something the firewall cannot. The
program drops what the firewall would drop anyway, it holds DHCP to
budgets, so that a flood of made-up clients cannot take a DHCP server's
time from the real ones, and it keeps a DHCP message tagged for a VLAN the
machine does not carry from the machine's own DHCP client. This page
explains where the program runs, what it decides, why it never replaces
the firewall, and what it cannot do.

## Where it runs

XDP, the eXpress Data Path, is a hook in the Linux network driver. A
program attached there runs on the frame as the driver received it, before
the kernel allocates a socket buffer, and before any packet socket, `tc`
filter or nftables rule sees it. The program can let the frame pass or drop
it; dropping costs the driver almost nothing, because nothing has been
built yet.

A driver that has no XDP of its own still offers *generic* XDP, which the
kernel runs once it has built the socket buffer. It still runs before the
packet sockets, and that is what matters for DHCP (below). atomos attaches
natively where the driver can, and generically where it cannot.

A program attached to a card is not free even when it drops nothing. A
virtual machine's card, virtio, gives up its receive offloads while any
program is attached: the host hands the guest every segment on its own
rather than coalesced ones, and a virtual router forwards TCP at a fraction
of its speed without the program. Generic XDP costs more still. So atomos
attaches the program only where it guards something the firewall cannot:

- on every network the machine **provides**, where its DHCP server reads
  the clients through a packet socket that no firewall rule stands before;
- on every network the machine's own **DHCP client** listens on untagged,
  wired or wireless, where a host on another VLAN of the same switch port
  could otherwise hand the client an address, a gateway and name servers;
- on every **VLAN of a port** the program runs on for one of those, so
  that the program knows the port carries it.

On every other network -- a server's or a cluster member's at a static
address, an uplink at a static address -- the firewall's early chain drops
the same frames for every packet, and no program is attached. The machine's
decisions say which networks it left out. A card that carries a network the
program runs on keeps it for every frame, though: an uplink at a static
address untagged on the card a served VLAN is tagged on loses its receive
offloads with it, and a virtual router's served networks always pay that
cost.

The program is written in C, compiled by clang when the image is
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
holds a lease on that port; a service that holds no privilege at all
reads the file whenever the server writes it, and writes the known clients
into a table the program only reads.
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

A sender on the same network can also borrow one neighbour's hardware
address, and nothing at layer 2 tells the two apart. It then spends the
budget the neighbour is held to: a newcomer's, where the neighbour holds
no lease yet, or the neighbour's own, where the sender copies the address
into its messages too. The neighbour gets no address while that lasts. Once
it ends, the neighbour is let through again within one of its budget's
intervals and for a whole exchange within two -- 2 and 4 seconds for a
newcomer, 1 and 2 for a client with a lease -- which a client's own
retransmissions, about 4 seconds apart and then longer (RFC 2131), meet at
its second try, its third at the latest. A neighbour that holds a lease
loses nothing when only its address is borrowed. Refusing such a sender
also takes the switch's port security or IEEE 802.1X.

The claims of a router say this of the running machine: the prober leases
a client, waits until the program knows it, then floods the network's wire
with tens of thousands of made-up addresses, each asking twice and taking
every address it is offered. The client asks again during the flood and is
leased; the flood takes no more leases than the newcomers' budget lets;
and a new client after the flood still finds a free address. The same is
claimed of a flood sent from the known client's own address, asking for
made-up ones, and, on a network that arrives tagged, of a flood with a
second tag within the network's.

## Who loads it, and who holds what

Loading and attaching a program in the kernel takes `CAP_BPF` and
`CAP_NET_ADMIN`, two of the strongest capabilities Linux has. atomos keeps
them out of every process that keeps running, and out of every process
that reads what a network's clients send.

{{#diagram xdp-units-and-the-dhcp-server}}

- **One unit loads the program**, `atomos-ingress.service`: it reads the
  object from the verified system, lets the kernel's verifier judge it,
  writes the budgets, and *pins* the program and its tables -- gives them
  a name in a BPF file system of the program's own, so that they outlive
  the process -- and exits. It reaches no interface.
- **One unit for each network attaches it**,
  `atomos-ingress@<network>.service`: it tells the program what to do on
  the network, links it to the network's port -- the card, or for a VLAN
  the card the VLAN is on; for a bond, each of the bond's cards, because
  the kernel hands a bond's frames to every listener on a card before the
  bond sees them -- pins the link, states the port it protects, and exits. A pinned link stays on the port after its maker is gone;
  taking the pin away takes the program off.
- **One service tells it the clients that hold a lease**,
  `atomos-ingress-clients.service`. The DHCP server's lease file holds
  what clients sent -- their names and identifiers -- so the process that
  reads it holds no capability at all. Linux lets a process open a pinned
  table by the file's permissions alone, and the program's file system
  lets this service's group write the one table of known clients and
  nothing else. It tells systemd it is ready once it has written the table
  the first time, and that it is alive while it runs; one that hangs is
  stopped and started again, sooner at first and then once a minute, for
  as long as it takes.
- **One unit judges the boot**, `atomos-ingress-assessment.service`, once
  the networks' units and their DHCP servers have started. It is among the
  checks that decide whether a new version is kept (below).

Once the units have run, **no process on the machine holds `CAP_BPF`**,
and a claim of every machine checks exactly that.

## The DHCP server waits for it

The budgets protect the DHCP server only where the program runs, and
interfaces do not all exist when the machine starts. NetworkManager makes a
VLAN's or a bond's interface after the boot has begun, and a USB card may
be plugged in at any time. Started first, the server would answer on a new
interface before the program judged it -- a window of unlimited DHCP,
which is exactly what the program is there to close. So atomos fails
closed: **the DHCP server answers on no network before the program
protects it.**

- **Each network has its own DHCP server**, `atomos-kea@<network>.service`,
  with its own configuration and its own lease file. One process for all of
  a machine's networks would let one network's fault -- a packet that
  crashes it, a card taken out -- stop every network's DHCP; one per
  network keeps the others serving.
- The network's server is bound to the network's unit and starts after
  it, and the unit is bound to the network's interface: no interface, no
  unit; no unit, no server. No polling, just the order systemd keeps.
- When an interface appears later -- a card plugged in, a VLAN made again
  -- its network's unit starts again, upheld by the interface's device for
  as long as it is there, and that network's server, bound to it, starts
  again after it. Every other network's server runs on undisturbed. A
  server that fails is started again, sooner at first and then once a
  minute, without a limit.
- A bond's card put back is no new interface of the bond's: a unit of the
  card's own, upheld by the card's device, puts the program on it as it
  appears, and nothing of the bond stops -- its networks' servers go on
  serving on its other cards throughout. Nothing waits for a card: one
  that never comes is said by the boot's assessment. The one moment not
  yet closed is a race of NetworkManager's: where it makes the card the
  bond's while the card's unit is looking for it, the card's frames reach
  the bond unjudged until the unit's next look, 200 milliseconds later --
  the firewall still holding every rule -- until atomos's own network
  manager puts the program on a card before it brings the link up.
- A card the kernel refuses the program is said once, at the journal's
  error level, and its unit is done until the card goes and comes back:
  run again at once, as a failed unit would be, it would say the same
  refusal again and again. The card stays unjudged meanwhile, and the
  machine says so for as long as it lasts: the card's unit states the
  refusal, and the claim that the program runs on the network's cards
  fails, naming the card and the kernel's reason.

**Each boot is judged, and two kinds of fault are told apart.** The
assessment looks at every network the program should protect:

- **absent** -- the network's interface is not there. A card missing is a
  fault of the hardware, not of the image: a previous version would find
  it missing too. It is said at the journal's critical level, the boot is
  kept, and every network that is there is served. A card of a bond that
  is there, missing, is said the same way, once, and the bond's networks
  are served on its other cards.
- **unmade** -- the card is there, but the VLAN or bond NetworkManager
  should have made on it is not: a fault of the configuration this version
  brought.
- **unprotected** -- the interface is there and the program is not on it.
- **unserved** -- protected, and its DHCP server holds no socket on it
  within a minute.

The last three are faults of the version: the boot fails its check, and a
version on trial is rolled back to the one before it.

Claims of every router show this on the running machine: the program on
every network's port, a VLAN's and each of a bond's cards among them; a
frame tagged for a network judged as that network's; each network's server
serving it, or the network said missing; with one network's unit held
back, that server holding no socket and every other serving on, and one
again once released; and a card taken off its bus and found again, or a
VLAN made again, its servers serving only after the program is on it.

## An accelerator, never a guard

The firewall holds every rule whether the program runs or not. The program
only ever drops what the firewall would drop too, or what is over a budget;
it never lets through anything the firewall would refuse. So when it is not
there -- the object is unreadable, the kernel refuses it, the interface is
new -- nothing becomes reachable that was not, and the DHCP server, which
the budgets guard, does not answer there, as the preceding section says.
Linux 6.12 checks no signature on a BPF program, so its integrity rests on
the verified image and on no running process holding `CAP_BPF`.

## What it cannot do

- **A flood larger than the line** fills the link before the program sees
  a frame. Only the provider upstream can drop it.
- **It costs a virtual router its speed on the networks it serves.** On
  a virtual card the program takes the receive offloads with it, and
  generic XDP, on a card whose driver lacks native XDP, costs more still;
  the DHCP budgets still work either way, because they run before the
  packet sockets. A served network keeps the program all the same: a DHCP
  server without a limit is not a state atomos ships.
- **Budgets bound a flood; they do not identify the attacker.** A port
  that floods with made-up addresses still takes the newcomers' share of
  that port; ending it there takes port security or IEEE 802.1X on the
  switch.
- **A bond is judged on its cards.** The program is attached to each of
  a bond's cards, natively where the card's driver can and generically
  where it cannot, so a bond costs what its cards' drivers allow -- never
  less than generic XDP costs.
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
