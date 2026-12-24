---
type: explanation
area: networking
---

# The network manager

The atomos Network Manager keeps a machine's links, addresses, routes and
rules as its network plan declares them. It is the one program that writes
them, and every other service on the machine learns the network's state from
it rather than from the kernel. This page explains the principles it works
by: one writer for each kind of object, a fixed order for every change, and
a model of the network that other services read but never configure.

The network manager is being built. Images still configure their networks
through NetworkManager, and nothing in a project selects the new one yet;
a test can ask for it in an image it builds, with `atomos test
--network-manager-preview`.

## One writer, and the plan

The build turns the project's networks into a network plan: every link,
address, route and rule the machine has, written into the image and read
once when the service starts. The plan does not change while the machine
runs; a new plan comes with a new version of the image.

The service reads the kernel whole at every look and compares what it finds
with what the plan and the leases it learnt ask for. It then writes the
difference, in an order that never opens what the plan keeps closed:
withdrawals first, a link made and protected before it goes up, routes last.
Every route, rule and address it adds carries a mark of its own, and it
only ever takes away what carries that mark. A link of another kind under a
declared name is a conflict, said and left as it is.

## The model, and who may read it

The service keeps a model of the network: each network, each link and how
far the kernel holds it, each lease the machine learnt with the routes it
names, each route the kernel holds in a learnt network's own table, each
lease it gave out and each element the firewall is asked to block. A
learnt table's routes are read back from the kernel, as a link's state is:
the model says what the machine holds, never what a lease asked for. Each
change of the
model is a generation with a number. Other services read the model over
Varlink, the protocol systemd uses between its own services, on the socket
`/run/atomos-network-manager/de.ts13.atomos.NetworkManager`. `varlinkctl` on the
machine reads it too.

A service subscribes to the kinds of object it needs. It is sent every
object of those kinds at the current generation, and then each later
generation's changes as whole objects, with a removal for each object taken
away. While its subscription lasts, a service that keeps the last object it
saw for each name is right. A subscriber that falls more than 1 MiB behind
is not waited for: it is told to subscribe again, and the network manager
goes on.

Every answer names the model's lineage, an identifier of 32 hexadecimal
digits. The service draws a new one when it starts without a model to take
up, and when a change cannot be kept for a restart; a restart that takes
its model up keeps it. A subscriber that subscribes again -- told to, or
after a restart -- compares. If the new snapshot is of the lineage it
followed, at a generation no lower than the last it saw, the snapshot is
the whole truth: whatever it lacks was removed while the subscriber was
away. If the lineage is another, or the generation lower, the service lost
what the subscriber saw, and the subscriber keeps what it holds until it is
told otherwise.

The kernel says who is on the other end of the socket. The service looks
the caller's user up in a table compiled into it:

| Account | May read | May send |
| --- | --- | --- |
| `atomos-firewall` | The enforcement, the leases learnt and their tables' routes | Its acknowledgement of a generation |
| `atomos-kea-leases` | Nothing | The leases Kea gave out on the networks the machine serves |
| `atomos-respond` | Nothing | Elements of the intrusion detection's two sets of blocks |
| `atomos-ingress-clients`, `atomos-lease-names` | The leases given out | Nothing |
| `atomos-dyndns` | The networks and the leases learnt | Nothing |
| `atomos-time-adapter` | The networks | Nothing |
| `atomos-node`, `atomos-network-manager-front` | Everything | Nothing |
| `root` | Everything, and the whole model as one document | Nothing |
| Any other user | Whether a network is configured | Nothing |

Nothing on the socket changes the configuration. A service may tell the
network manager a fact it learnt or ask for an element to be blocked, each
held to its row of the table and to the plan, and each refused whole, with
the reason, where it does not fit. Every object can be explained: the
service answers with the changes that made it, what caused each and what
came of it.

## Tighten first, loosen last

Every change -- a lease learnt or lost, a block asked for, a block that
expired, the kernel's own news -- is one transaction, made in one fixed
order. At no moment in between does the network allow a flow that both the
state before and the state after forbid.

{{#diagram a-transaction-of-the-network-manager}}

A block the firewall is asked for is published first, and the network
manager waits until the firewall's writer acknowledges the generation that
carried it. Only then does anything new go up. If the acknowledgement does
not come within five seconds, nothing is loosened and nothing new goes up;
the network manager says so and waits again, twice as long each time, up to
a minute. A lease that is lost is applied at once, because taking an address
away only closes: failing over never waits for the firewall.

Changes that arrive while a transaction is made wait, the latest value of
each object only, so a lease that changes ten times in a second is one
transaction. An uplink whose lease comes back within ten seconds of being
lost waits out those ten seconds, so that a flapping uplink does not move
every route at each flap.

## Kept across a restart

After every change of a lease or of the enforcement, the service hands its
model to systemd, sealed so that nobody can change it, and systemd keeps it
for as long as the service's unit exists. When the service restarts, systemd
hands the model back; the service takes it up, its leases and blocks
included, and its lineage and generations go on from the one kept. Because
a block may
have been kept before the firewall's writer acknowledged it, nothing new
goes up after a restart until the writer acknowledges the model taken up.
A model written by another version of atomos is not taken up: the service
starts afresh and learns everything again.

A start without a model kept, the first or one after an update, begins a
new lineage and publishes no blocks at all until they are asked for again.
The firewall's writer therefore keeps a block across a change of lineage
until it is told to remove it or until its own timeout ends; within the
lineage it follows, a snapshot that lacks a block removes it.

When systemd is asked to keep the model, it holds at most two copies, under
the names `model-a` and `model-b`, the newer stored before the older is
removed. If a stop fell between the two, the service is handed both, takes
up the newer, and stores its next model in place of the older.

## A person's own networks

On a machine with a desktop session, the person at it joins networks the
configuration does not declare: a wireless network, a cable plugged into a
socket no declared network uses, a WireGuard client. These are their
profiles, kept one file each in `/var/lib/atomos-network-manager/profiles`
-- a person's own without any secret, which their Secret Service keeps; one
for everyone with its own, readable by the service alone.

- **What the configuration declares stays the configuration's.** A profile
  of a wireless network the plan joins, or on a link the plan declares, is
  refused, and so is joining one on such a link, and a WireGuard client
  whose address lies in a network the configuration declares. However a
  person's
  profiles change, the links, addresses, routes and rules the configuration
  declares are the same.
- **A cable just works, privately.** Every card the configuration does not
  declare is brought up, so that a plugged-in cable is seen; a wired card
  with a carrier that nothing is joined on gets a profile of its own, made
  for it
  and kept nowhere -- or the person's kept profile of that card, where they
  made one. Its network is somebody else's until a cryptographic proof
  (802.1X) says it is the project's own: the machine then tells it as
  little about itself as it can.
- **A change can be tried and taken back.** A change of the profiles may be
  made under a checkpoint with a time to confirm it in. Until it is
  confirmed nothing of it is written to the profiles' directory; not
  confirmed in time, rolled back on request, or the service restarted in
  between, the profiles return to what the directory holds and the network
  follows. One checkpoint is open at a time: while it is open only the
  person who took it changes the profiles, and only they or root confirm
  it or roll it back; a person's checkpoint lasts ten minutes at most, so
  that nobody holds the network from the others for long. What a
  wireless profile learnt by being joined -- that its network asks a
  secret, that it takes WPA3's SAE, the channels it was last found on -- is
  kept at once; no rollback takes it away, and no later change of the
  profile for the same network lowers it.
- **A restart changes nothing.** The service keeps which profile is joined
  on which link with its model, and joins them again when it restarts. A
  profile whose network or card the configuration has declared since is
  not taken, and the journal says why.

On a machine without a desktop session none of this exists: the
configuration is the whole of the network, and a socket no declared network
uses stays down.

## What is not there yet

- The engines that learn leases, dial sessions and hold a router pair's
  shared address, each a process of its own with only its link's sockets.
- The firewall's writer, which writes the blocks and acknowledges them.
- A link protected by the ingress filter (XDP) before it goes up, and a
  bridge port's flags: until then a link is protected by being in its bond
  or bridge before it goes up.
- The desktop's own interface to the profiles -- the networks a person may
  see, scans, joining and leaving, airplane mode --, the prompt for a
  secret, and the plan's word that a machine has a desktop session, which
  switches its persons' profiles on: until it comes, a person's profiles
  are off on every machine, and what a wireless network taught its profile
  reaches it once the wireless engine hands it on.
- A joined network's own address from its DHCP server, and a WireGuard
  client's link, which come with their engine and with WireGuard's writer.
- A support document with addresses and names replaced, which root can hand
  to someone else.

## Related

- [Floods and forged senders](floods-and-forgeries.md)
- [Router pairs](router-pairs.md)
- [Closed by default](closed-by-default.md)
- [Security model and hardening](security-model.md)
