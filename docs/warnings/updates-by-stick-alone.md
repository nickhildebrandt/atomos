# updates-by-stick-alone

**Versions reach the machine by an installer stick alone.** · Category:
security · Acknowledgeable: Yes, with a reason, and a build error until it
is — [settings that weaken the machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Never weighed away: a machine nobody can update from afar is one whose
every fix waits for somebody at it, whatever it carries and however it is
reached, and that is a risk accepted, not a level of one
([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md)).

## What it says

No network reaches the machine's receiver, so a new version reaches it only
by an installer stick. Every single machine of a project that admits an
administrator takes the versions an administrator pushes with `atomos
publish` by default: it runs a receiver of its own, which admits over
mutual TLS a certificate an administrator issues for this machine alone,
and opens the receiver's port on the networks `updates.reachable_from`
names -- left out, the networks the project runs that the machine is on,
but one the internet reaches into or one for guests. It is said in two
cases:

- the machine's file writes `updates.reachable_from: []`: no receiver, no
  account, no opening;
- its file names no network and none is derived: the machine is on
  networks somebody else runs alone -- a provider's, a customer's, a
  cafe's -- or on the project's guest networks and the internet's.

## Why it warns

A version is how a fix reaches a machine: the next Debian security update,
a key rotated, a rule made stricter. Pushed, it is there within the hour
the administrator publishes it. By stick, it is there when somebody walks
to the machine with one -- for a machine at a branch office, a cupboard or
a customer's site, weeks later, or never. The machine runs what it was
installed with in the meantime, its known flaws among it.

## What to do

Where the machine can be reached from a network an administrator pushes
from, name it: `updates.reachable_from: [<network>]` -- on a network the
internet is behind, the receiver is reached from that network's own
subnet alone, and its receiver admits a certificate for this machine
alone, for fifteen minutes at most. Where it must not be reachable at all
-- a machine on an isolated network, one whose owner forbids any server on
it -- acknowledge the warning with that reason, and update it by stick.
