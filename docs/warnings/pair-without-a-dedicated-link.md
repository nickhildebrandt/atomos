# pair-without-a-dedicated-link

**A router pair's members check each other where anybody can forge what they
say.** · Category: security · Acknowledgeable: Yes, with a reason in the
pair's machine file, and a build error until it is — [settings that weaken
the machine](README.md#settings-that-weaken-the-machine).

## What it says

A router pair, `instances: pair` in the project's file, whose members have
no link of their own between them: they hear each other's VRRP
advertisements only on the networks they provide. Said once for the pair,
at its entry, by each member's build. Nothing in a project declares such a
link yet (roadmap M5.5), so today every pair raises it.

## Why it warns

VRRP version 3 authenticates nothing ([decision
0151](../decisions/0151-vrrp-a-state-machine-of-atomos-s-own.md)): any host
on a network the pair provides can send advertisements in a member's name,
from its address, with its priority. A link that joins the two members by a
cable of their own is the one way no such host is on, and the pair believes
what it hears there over what it hears on a shared network. Without it:

- **A dead active member stays "alive".** A host that keeps forging the
  active member's advertisements stops the backup from taking over when
  the active member dies: the networks' clients lose their router, their
  resolver and their clock until the forging stops.
- **The virtual addresses can be moved.** Forged advertisements of a
  higher priority, held for three advertisement intervals, make the active
  member step down: the backup takes the addresses, the PPPoE session and
  the tunnel move. A single forged advertisement, or a burst, moves
  nothing.

## What to do

Join the two members by a cable of their own, port to port and through no
switch, once a project can declare it (roadmap M5.5): the pair then
believes only that link while it has carrier. Until then, or where the
members cannot be cabled together, keep the networks the pair provides to
hosts you trust, and acknowledge the warning in the pair's machine file
with the reason.
