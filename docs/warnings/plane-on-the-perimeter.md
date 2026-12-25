# plane-on-the-perimeter

**The Management Plane runs on the perimeter, where another machine could
carry it.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file.

## What it says

The project's `plane` names a machine on the perimeter -- a
network the internet reaches into is one of its own, or it serves networks
to other machines -- and another single machine of the project with no
desktop session stands off it: neither does the internet reach it, nor
does it serve a network. Where every machine off the perimeter has a
desktop session -- a router, or a router pair, and the laptops it serves
-- nothing is said: the placement model ranks a desktop session first
(Q-622: "only a desktop should not carry them"), and puts the plane on the
perimeter itself. The
finding names what puts the plane's machine on the perimeter, and the
machine the placement model would put the plane on instead ([where the
plane runs](../../manual/src/concepts/the-management-plane.md#where-it-runs)).
Said at the project's `plane`, on the plane's machine.

The perimeter is a fact of the files, never a kind of machine (Q-623: no
special cases by role; the owner, 2026-12-23 08:28: atomos cannot know a
server from a desktop and builds nothing on it): a
machine is on it by what the internet reaches of it and what it serves,
whatever it is called.

## Why it is held

The plane holds the project's management key, its directory of persons
and devices, its CA and its telemetry: what reaches the plane's machine
reaches all of them at once. The perimeter is where an attack arrives
first -- every packet from the internet, every client a network serves,
passes it -- so a plane there shares the exposure of the most attacked
machine of the project, where a machine behind it would not.
(**Corrected 2026-12-25:** this once named Q-345's rule for the CA,
never an internet-facing router where a server exists, as its
precedent; the owner reversed that rule, D-20261225-0427 and -0429, and
the finding rests on the exposure alone.)

## What to do

Write the machine the finding names as `plane`, and the plane
moves there with the next build. Where the perimeter is the right place
-- a home or a small office whose router is the only machine that never
sleeps, which Q-622 allows, k3s and the plane in their own slice below
routing, the router held to the plane's floor --
acknowledge the finding in the project's `acknowledge` with the reason
and the digest its refusal names: the digest is of the plane's machine and
what puts it on the perimeter, so a network it comes to serve, or another
the internet reaches, asks again
([acknowledging a finding](README.md#acknowledging-a-finding)):

```yaml
acknowledge:
  - warning: plane-on-the-perimeter
    digest: 5ea70d35b729e182707fe0a19ee9bba541ef9946406f707d220dcc939d9229f4
    because: the router is the one machine of the office that never sleeps
```
