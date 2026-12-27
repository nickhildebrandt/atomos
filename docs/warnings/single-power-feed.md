# single-power-feed

**Machines others depend on draw from one power feed.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
project's file, naming the place as its subject.

## What it says

A place -- a room of a site, or a site's machines that name no room -- is
supplied by one power feed, or a machine there draws through one supply of
its own, and machines others depend on are among them: a feed lost takes
down every machine it supplies, and a supply lost its machine, whatever
else of theirs is redundant.
It is said once for the place, never once for each machine (Q-617: one
finding per root cause), naming every such machine and why others depend
on it. Three servers in the server room of an office of 300 people
([docs/listings/refused/one-feed](../listings/refused/one-feed/atomos.project.yaml)),
the room's feeds, the servers' supplies and their switches not written, each hold the build
by the room's one feed and its switching, the same two findings on each:

```
$ atomos validate docs/listings/refused/one-feed/web.atomos.yaml
? failed
Validate docs/listings/refused/one-feed/web.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                              [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[finding-not-acknowledged]: docs/listings/refused/one-feed/web.atomos.yaml: warning[single-power-feed] holds the build until it is acknowledged
                                   --> the project's file, line 15, sites.rooms
                                    = the machines of room berlin/server-room that others depend on draw from one power feed: files (it hosts services): on one supply, as its entry's `power_supplies` is not written and one is assumed, and on one feed, as its room's `power_feeds` is not written and one is assumed; mail (it hosts services): on one supply, as its entry's `power_supplies` is not written and one is assumed, and on one feed, as its room's `power_feeds` is not written and one is assumed; web (it hosts services): on one supply, as its entry's `power_supplies` is not written and one is assumed, and on one feed, as its room's `power_feeds` is not written and one is assumed -- a feed lost takes down every machine it supplies, together. A second, independent feed, each machine drawing from both through a supply of its own, ends it: stated as `power_feeds: 2` on the room, and `power_supplies: 2` on each machine's entry
                                    = severity: high -- what is at stake on the machine, against its project's scale
                                    = mend it -- docs/warnings/single-power-feed.md says how -- or acknowledge it in the project's file, with why it is right anyway:
                                        acknowledge:
                                          - warning: single-power-feed
                                            subject: room berlin/server-room
                                            digest: e62f95ee3941a50d0553a18e22a292da640f6c5688fe03b75c3c739ca0587e03
                                            because: <why it is right anyway>
error[finding-not-acknowledged]: docs/listings/refused/one-feed/web.atomos.yaml: warning[single-switch] holds the build until it is acknowledged
                                   --> the project's file, line 15, sites.rooms
                                    = the machines of room berlin/server-room that others depend on reach their networks through one switch each: files (it hosts services): lan on the socket pci-0000:03:00.0, which reaches one switch; mail (it hosts services): lan on the socket pci-0000:03:00.0, which reaches one switch; web (it hosts services): lan on the socket pci-0000:03:00.0, which reaches one switch -- a switch lost takes each it carries down. A bond whose sockets reach two independent switches, stated as `switches: 2` on the bond, ends it for its machine; where the configuration has no such bond, the machine's line says what does
                                    = severity: high -- what is at stake on the machine, against its project's scale
                                    = mend it -- docs/warnings/single-switch.md says how -- or acknowledge it in the project's file, with why it is right anyway:
                                        acknowledge:
                                          - warning: single-switch
                                            subject: room berlin/server-room
                                            digest: 948bf7012b7f23d97215e37f0a10eddac3871540c2bbdd57b8d3e1fa9b4c0285
                                            because: <why it is right anyway>
error: refused: 2 refusals above, each of them to mend
```

How many independent feeds supply a machine is two facts atomos cannot
know ([the classes](../schema/rules.md#defaults-and-absence)), each with
one home ([decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)):
a fact of the building, the room's `power_feeds`, or the site's for its
machines that name no room; and a fact of the machine, its entry's
`power_supplies` in the project's file -- how many supplies of its own it
draws through, each on another feed. The two are read together: a machine
of one supply draws from one feed whatever its place has, and one of two
supplies in a place of one feed draws from that one -- a storage server
with two supplies beside a web server with one, in a room fed twice, names
the web server alone. Where a fact is not written, one is assumed -- the
assumption that makes the analysis stricter (D5). The finding says for
each machine which facts it read. Most single feeds are
found only in operation (Q-613, the owner, 2026-12-20); the configuration
is where they are known first.

## Where it is raised

Only where it matters (Q-617, roadmap M4.83), as the risk analysis weighs
it:

- **The machines it names are those others depend on**, as
  [`pool-without-integrity`](pool-without-integrity.md) counts them: one
  the internet reaches at a service of it, one that serves a network, one
  that hosts services, or its site's backup hub. A machine nobody depends
  on is never named, whatever its hardware -- a desk at the office does
  not stop the office, nor does a desk the backup hub pulls from, as a
  feed lost stops it and loses no data -- and a place none of whose
  machines others depend on raises nothing. Known facts alone decide, never a role a machine is
  said to have (the owner's decision of 2026-12-23, 08:28).
- **It is raised where its severity is high or more**: its own impact,
  medium -- what a feed lost costs is the time the machines are down, not
  their data -- raised a step where the most exposed of the machines it
  names is exposed high, against the project's scale
  ([the severity](README.md#severity)). A household or a small
  enterprise -- fewer than 50 people and machines -- is never told of its
  one feed; a medium-sized one where a machine it names is exposed high,
  as the risk analysis weighs its exposure; a large one, 250 people or
  machines or more, wherever a machine others depend on draws from one.
- **A router pair's two members** stand in one place, as the project
  enters them together: one feed takes both down, and both are named.

Every machine it names raises it alike -- one subject, one digest, one
severity -- at the place's line of the project's file, so that `atomos
validate` says it once and the project's file acknowledges it once. Its
facts, which an acknowledgement's digest binds, are the place and the
machines it names: a machine that comes to depend on the feed lapses the
acknowledgement, which was given without it; the words, and whether the
fact is written or assumed, do not.

## Why it is held

A feed is the one thing every machine of a place shares: a breaker that
trips, a supply cut for works, a fault on the floor's distribution takes
every machine on it down at once. A mirror, a pair, a second network: none
survives the machines it protects going dark together. ZFS keeps what was
written whole through a loss of power, so it is the time down and not the
data that is at stake -- the own impact medium -- but every client of the
machines waits for the power to come back, and what has no second feed is
only known for certain the day it fails.

## What to do

Bring a second, independent feed to the place -- a data centre's A and B
feeds -- and state it on the room or the site, and give each machine
others depend on a power supply of its own on each, stated on its entry:

```yaml
# atomos.project.yaml
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 300
    rooms:
      - name: server-room
        power_feeds: 2
machines:
  - name: storage
    room: server-room
    instances: one
    power_supplies: 2
```

A machine of one supply in a place fed twice is named alone, by its own
`power_supplies` -- written `1`, or not written. A virtual machine's
supplies are its host's: state them on its entry as the host's.

Where one feed is right -- a site whose outage the people there wait out,
a building that has one -- acknowledge it in the project's file, naming the
place, with the digest its refusal says:

```yaml
acknowledge:
  - warning: single-power-feed
    subject: room berlin/server-room
    digest: <the digest its refusal says>
    because: the building has one supply, and the office stops with it anyway
```

A battery that rides through a short cut, an uninterruptible power supply,
is not a second feed: it lasts minutes, and a supply's own fault still
takes its machines down.
