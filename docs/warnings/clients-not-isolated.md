# clients-not-isolated

**A network's clients reach each other unfiltered.** · Category: security ·
Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the network as its subject.

## What it says

A network this machine provides says `isolation: none`: its clients -- every
device it hands an address to, its WireGuard peers, the machines of the
project on it -- reach each other through it, and on a wire past it. It is
said at the network's `isolation`, naming the network and what it carries,
once for the network.

## Why it is held

atomos keeps every network's clients apart by default
([Q-492](../QUESTIONS.md#settled)): no device needs to talk to another
directly, and one reaches another only through the network's provider, on
what a machine of the project there opens to the network (its
`reachable_from`), where the firewall counts every other attempt and the
provider's inspection sees the flow -- on a wire, where the switch keeps its
ports apart ([`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md)). A network that lets its clients reach
each other gives that up: a device taken over there -- a laptop, a printer, a
camera, a guest's telephone -- reaches every other one on it, on every port,
which is how an intrusion moves from its first device to the next (NIST
SP 800-207's east-west traffic). `none` is written, and so it is a weakening
the file chose ([decision 0100](../decisions/0100-no-implicit-choices.md),
Q-518), held until the configuration says why.

## What to do

Take `isolation: none` out, and let what clients must reach be reached as a
service: a machine of the project that answers there names the network in
its `reachable_from`, and its provider lets the network's clients through to
that machine's address on those ports, and to nothing else. A foreign device
that others must reach -- a printer, a NAS -- goes on a network of its own,
reached by a route narrowed to its ports.

Where the devices of the network truly talk to each other by nature,
acknowledge it in the project's file, where `isolation` is written, naming
the network, with the reason:

```yaml
acknowledge:
  - warning: clients-not-isolated
    subject: voice
    digest: b7b009efb2cd3992738e6d0d41552190eceff284aeaeab8abdf7b26021098d78
    because: the desk phones send their calls to each other directly
```

On a wire, isolation holds only where the switch between two clients keeps
them apart as well -- protected ports or an isolated private VLAN, the
router's port promiscuous: a frame a switch carries from one client straight
to another never reaches the provider. That is a fact of the wiring, which no
configuration states; until an administrator states, signed, that the
switch keeps its ports apart, which a leak found at run time revokes
(M5.74), each machine that provides wired networks kept apart says so
once, an operational finding ([`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md)).
