# single-switch

**Machines others depend on reach their networks through one switch.** ·
Category: reliability · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file,
naming the place as its subject.

## What it says

Machines others depend on, at one place -- a room of a site, or a site's
machines that name no room -- each reach a network through one switch: the
switch lost takes down what the machine serves on it, however redundant
the rest of it is. It is said once for the place, never once for each
machine (Q-617: one finding per root cause), naming every such machine,
why others depend on it, and each network it reaches through one switch,
and why one:

```text
warning[single-switch]: the machines of room berlin/server-room that others depend on reach their networks through one switch each: files (it hosts services): lan on the socket pci-0000:03:00.0, which reaches one switch; ... -- a switch lost takes each it carries down. ...
```

([the three servers](single-power-feed.md#what-it-says), as `atomos
validate` says it.)

What a machine's networks reach the switches through is the wiring, which
atomos derives where it can, otherwise asks ([the
classes](../schema/rules.md#defaults-and-absence)), and judges only where
it is known:

- **A network on a socket that is no bond** reaches one switch: a socket
  is plugged into one. Derived, never asked (D8).
- **A network on a bond** reaches the switches the bond's `switches`
  states. Where it states none, one is assumed -- the assumption that
  makes the analysis stricter (D5) -- and the finding says so.
- **A network whose socket the machine's settings bind** -- the
  installer's, as a configuration that binds its networks at installation
  leaves them (Q-119) -- reaches switches that cannot be known until its
  socket is bound at installation. No build claims a single switch of it,
  and none is held for it: like [the hardware's
  findings](README.md#the-categories), it is judged only where the wiring
  is known, never by a build. Every build says the socket, and with it the
  switches, are not known yet, in
  [`unbuilt-network-sockets`](unbuilt-network-sockets.md); nothing is
  acknowledged.
- **A virtual machine's network** reaches its host's switch, whatever its
  own cards are: derived (D8), and the finding says it is mended on the
  host.

Counted are the networks a switch carries: not a wireless network a
machine joins, a WireGuard network it ends, a PPPoE session it dials, nor a
network the internet is exposed on, a site's uplink -- a site's own single
points (roadmap M5.24). A network that reaches the internet outbound only,
through another router of the building, is counted: a switch carries it to
that router. A switch is a device atomos does not build, and it is
described by no entry of its own (Q-487): its number is a fact of the bond
whose sockets reach it.

A virtual machine's network cards and power are its host's: its single
switch is its host's switch, which nothing in its own file ends. Its
power is its host's supplies, which its entry in the project's file states
as the host's (`power_supplies: 2` where the host draws through two; see
[`single-power-feed`](single-power-feed.md#what-to-do)).

## Where it is raised

Only where it matters (Q-617, roadmap M4.83), exactly as for a
[single power feed](single-power-feed.md#where-it-is-raised): the machines
it names are those others depend on -- reached from the internet at a
service, serving a network, hosting services, or holding the site's
backups -- and it is raised where its severity is high or more: its own
impact, medium, raised a step where the most exposed of them is exposed
high, against the project's scale. A household or a small enterprise is
never told of its one switch; a large one is wherever a machine others
depend on reaches a network through one. A router pair's two members stand
in one place, and both are named.

Every machine it names raises it alike, at the place's line of the
project's file, so that `atomos validate` says it once and the project's
file acknowledges it once. Its facts, which an acknowledgement's digest
binds, are the place and the machines it names.

## Why it is held

A switch carries every machine plugged into it: a firmware fault, a power
supply, a loop on one of its ports or an update that restarts it takes
them all off their networks at once. A mirror on the machine, or a pair of
machines on the one switch, does not outlast it. Most of it is found only
in operation (Q-613); the configuration is where it is known first.

## What to do

Bond two sockets of the machine, each plugged into another switch, and
state it on the bond in the machine's file:

```yaml
bonds:
  - name: trunk
    mode: active-backup
    sockets: [pci-0000:03:00.0, pci-0000:03:00.1]
    switches: 2
networks:
  - network: lan
    socket: trunk
```

`active-backup` needs nothing of the switches; `lacp` across two needs
switches that share one aggregation between them, which their maker calls
a stack or multi-chassis link aggregation.

Where the configuration has no such bond, the finding says for the
machine what ends it:

- **A virtual machine**: its switch is its host's; mend it on the host --
  the host's own `single-switch`, where the host is a machine of the
  project -- or acknowledge it here, with that reason.

A network whose socket the installer binds is named by no finding here
(above): nothing is to be done for it in the configuration, which binds
it where each machine of the image has the same sockets -- `socket:`
beneath the network, and a bond with `switches: 2` -- and leaves it to
the installer otherwise.

Where one switch is right -- a cabinet with one, whose loss the people
there wait out -- acknowledge it in the project's file, naming the place,
with the digest its refusal says:

```yaml
acknowledge:
  - warning: single-switch
    subject: room berlin/server-room
    digest: <the digest its refusal says>
    because: one switch in the cabinet, and a spare on the shelf
```
