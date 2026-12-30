---
type: explanation
area: security
---

# Closed by default

Every atomos machine starts closed: its firewall lets nothing in and
nothing through. A configuration then opens single things, each where it is
said -- this service, from this network; this route, from that network to
another -- and nothing wholesale. This page explains what a machine lets in
by itself, how a configuration opens something, what stays closed, and how
atomos checks the openings across a whole project before anything is built
and on the running machine after.

## The firewall is always on

Each machine has one firewall, written by atomos from the whole
configuration into one ruleset, which the machine loads at boot. No field
turns it off, and no mode loosens it: a switch is something somebody sets
once and nobody sees again. Its three chains decide this:

- **What comes in to the machine** is dropped, but for the answers to what
  the machine itself began, what the machine says to itself, and the
  openings below.
- **What crosses the machine**, from one of its networks to another, is
  dropped, but for the routes the configuration writes.
- **What the machine sends** is let out: what it says is its own business;
  what reaches it is not.

Every opening in the ruleset is written beside the reason it exists, so
that somebody who reads a running machine's ruleset finds why a port is
open, not only that it is. Every opening has a limit for each client on
top of it as well, which nobody has to switch on. [Rate limits and
floods](rate-limits-and-floods.md) explains them.

## One way to open a thing

Who may reach a thing is said on the thing reached, in one way:
`reachable_from`, the networks it answers from. SSH says it in its `ssh`
block, a service of the project's in its entry under `services`, and the
receiver of the versions an administrator publishes in `updates`. A
network that `reachable_from` does not name reaches nothing of it.

A service says what it speaks -- `https`, `smtp`, `postgresql` -- and the
ports follow from each protocol's standard. What it speaks opens nothing by
itself: a service that speaks and names no network is refused. [Expose a
service](../guides/services/expose-a-service.md) shows the steps.

What atomos runs for a network follows from the network: a machine that
runs a network, as its `provider`, answers its clients' questions for an
address, a name and the time there, and on no other network.

Traffic between two networks crosses a machine only where its `firewall`
block writes a route, `from` one network `to` another, in that direction
alone: the answers come back, and nothing begins the other way. A route
out to the internet is what lets a network's clients out; it lets nothing
in.

## What stays closed

- **Every network a configuration does not name** for an opening. A port is
  open on the networks its `reachable_from` names and closed on every
  other, the machine's other networks among them.
- **The clients of a network, from each other.** A network a machine of the
  project runs keeps its clients apart: one reaches another only through
  the machine that runs the network, and only what a machine of the project
  opens on that network, at that machine's address. Everything else from
  one client to another is dropped and counted. `isolation: none` on a
  network lets them reach each other, a weakening the configuration has to
  acknowledge.
- **The internet, where a network is behind somebody else's router.** On a
  network the internet is behind and does not reach into, `internet:
  outbound`, what a machine opens there is accepted from the network's own
  range alone.
- **The internet, where it reaches in.** A network the internet reaches
  into, `internet: exposed`, gets nothing inward unless a `reachable_from`
  names it. Naming it makes that service public. Where the service speaks
  something that has no business on the internet -- DNS, a database, an
  administration interface such as SSH -- or something atomos cannot judge,
  `atomos validate` raises the warning `reached-from-the-internet`, which
  holds the build until the configuration acknowledges it.

## Checked before the build

`atomos validate`, and every build, read the openings across the whole
project before anything is built:

- A port is the machine's for one thing: a service on a port another
  service or atomos's own uses, on any network, is refused, as one program
  binds a port on every address the machine has.
- The ruleset the build writes is read as the kernel loads it and proved
  against what the configuration means: that a new conversation between two
  networks is accepted only where a route permits it, and that SSH is
  accepted on each network it names. Where the proof fails, the build is
  refused.
- The summary of a project's check ends with what the internet reaches
  across the project: each machine with a network the internet reaches
  into, and what it reaches there, service by service.

## Asked of the running machine

The machine's test asks the openings of the running machine, from a second
machine on each of its networks, the prober. It asks that what answers at
the machine's address on each network is what the ruleset opens there and
nothing else, scanning every TCP port; that each service and SSH answer
from each network they name and not from any other; and that traffic
crosses where a route permits it and not between any other two networks.
Then it breaks each claim on purpose and checks that the test notices.
[How a machine is tested](how-a-machine-is-tested.md) explains both.

## Related

- [How atomos protects each network](how-atomos-protects-each-network.md)
- [Rate limits and floods](rate-limits-and-floods.md)
- [A protection stays on while the machine runs](protections-stay-on.md)
- [Expose a service](../guides/services/expose-a-service.md)
- [Packet filtering and
  nftables](../foundations/networking/packet-filtering.md), from the
  ground up.
