---
type: explanation
area: security
---

# A protection stays on while the machine runs

Nobody switches a protection off on a running atomos machine: not an
administrator, not root, and not to look for a fault either. A protection
is changed in the project, tested, and then rolled out as a new version.
This page explains which protections are kept on, what still stops them,
what root can still do, and how a protection taken away is found.

## Why

A machine that runs is the plan, built and tested. A protection switched
off by hand on one machine is a state nobody tested, that no record shows
and that the next person to log in does not know about. A fault is looked
for in the test record, the journal and the claims the machine makes about
itself, all of which read the machine without changing it; a change that a
fault needs goes through the project, like every other change.

## What is kept on

Every unit whose stop would take a protection away from the running
machine. atomos derives them from the configuration, by the module that
runs each, and nobody lists them by hand:

- the firewall's `nftables.service`, on every machine: its stop empties the
  ruleset;
- where the XDP program is attached (see
  [XDP before the network stack](xdp-before-the-stack.md)),
  `atomos-ingress.service`, which loads it, the file system it is pinned in
  (`/run/atomos-ingress/bpf`), each network's
  `atomos-ingress@<interface>.service`, and each card's of a bond,
  `atomos-ingress-card@<network>-<number>.service` -- named by the bond's
  first network and the card's number there -- whose stop takes the
  program off the card.

Device admission and the audit join this list, by the same rule, as their
modules are built.

Each of these units carries one drop-in, `10-atomos-kept-on.conf`. systemd
then refuses a stop asked for by hand, root's included, saying in its own
words that the unit `may be requested by dependency only`. A restart by
hand is refused with it, since a restart stops first. `systemctl rescue`
and `systemctl emergency` leave the units running. `systemctl status <unit>`
lists the drop-in among the unit's files and as its `Docs:`, and
`systemctl cat <unit>` shows its header, which says why and points to this
page. There is no flag, mode or confirmation that lets a stop through.

## What still stops them

What the machine orders itself still stops them, as it always did: its
shutdown and reboot, an update's restart among them, and the stop of what
a unit is bound to, such as a network's unit when its interface goes. When
a card of a bond is plugged in again, a unit of the card's own attaches
the XDP program to it, the network's unit is not started again, and its
DHCP server keeps serving. The card is not filtered throughout: where
NetworkManager makes it the bond's while its unit is still looking for
it, for about 200 ms, while the card joins the bond, its packets pass
without the filter -- the firewall still holds every rule -- until the
unit's next look puts the program on it. That moment closes once atomos's
own network manager puts the program on a card before it brings the link
up.

## What root can still do

The refusal is systemd's. Root can still go round it:

- lift the drop-in, by one of its own under `/run` or by editing the
  image's in the writable layer, and stop the unit;
- mask the unit, `systemctl mask --runtime` among it, have systemd read
  its units again with `systemctl daemon-reload`, and stop it;
- start a unit that conflicts with it, whose start stops it as a
  dependency;
- take the protection away beside systemd: empty the ruleset with `nft`,
  or unpin the XDP program's links.

Each of these is a departure from the plan. atomos never repairs one by
itself; the machine's next start brings the plan back, since the writable
layer is in memory. `systemctl disable` takes nothing away while the
machine runs.

Two refusals of the kernel's own are planned, and neither is built yet:
the firewall's own tables, held by `atomos-firewall`, are to refuse every
other process's change, and the XDP program's links, held by the network
manager, are to be out of reach of netlink.

## How a protection taken away is found

A protection taken away is said when the machine's state is next read, not
at once. The claims a machine makes about itself read whether each unit is
still kept on and whether each protection still holds; they never switch
one off to see whether it may. They are read by the machine's claims
runner and, once its security and network items are built, by a status
command atomos does not have yet. Nothing on the machine watches between
two readings yet, so a protection taken away and put back in between is
not seen.

## Related

- [XDP before the network stack](xdp-before-the-stack.md)
- [Closed by default](closed-by-default.md)
- [Expectations and claims](expectations-and-claims.md)
