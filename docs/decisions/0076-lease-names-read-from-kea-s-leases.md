# 0076 -- The names of the leases, read from Kea's own file

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
builder, as the answer to the review of roadmap M5.4; amended the same day
by the coordinator, secure by default: names nobody can take, and every
lease's name in its network's own subdomain; amended 2026-12-17 by the
builder (stage 3's long run): told again at a reload of Unbound's, never on
a clock; amended 2026-12-25 (leasenames): a program of atomos's own in
Rust over atomos's own client of Unbound, its retelling ordered after
Unbound's reload by systemd · **Amended by:**
[0128](0128-a-router-pair-shares-its-leases-through-kea.md) (2026-12-20): on
a member of a router pair, each network's Kea loads ISC's High Availability
hook and its lease commands, and speaks to its partner's alone ·
**Paragraphs:** §5a, §7, §12, §12a

## Context

A client of a network this machine serves names itself, and the network's
resolver answers that name for as long as its lease lasts -- what dnsmasq
did as one program, and what Kea and Unbound have to do between them since
[decision 0047](0047-k3s-and-the-cluster-stack.md). The first build ran a
program from Kea's `run_script` hook, as Kea's user, in Unbound's group: it
told Unbound each lease's name over the control socket and kept the names in
a file Unbound included at its start.

The review found that a blocker. Kea parses every packet any client of the
network sends, and the hook gave a Kea taken over by one of them two ways
into the resolver: the control socket, which changes where Unbound forwards
and what it answers for any name, validation included; and a file Unbound
reads as configuration, in which a line can say anything Unbound's
configuration can. What a client can make a resolver answer has to be what
a lease may be called, whatever Kea does.

Three more findings followed from the hook: it ran asynchronously, so a
lease expiring and the same address handed out again could reach the lock
in the wrong order and take the new name away; it relied on Kea to qualify a
bare label, which Kea does only for names it sends to a DNS server; and a
client on a network without a subdomain could name itself `com` and make the
resolver answer for a top-level domain.

A security review of the reader found two more. A name went to the lease
that asked for it last, as dnsmasq gave it: any client could take a project
machine's name -- a printer's, a file server's on DHCP -- or `wpad`, which a
browser looks its proxy's configuration up by unasked. And names were kept
per name, not per network, while every network without a subdomain is under
the instance's domain: subdomains are unique (coherence), but two such
networks share one domain, so a client on one could take the name a machine
on the other is expected to hold.

A last review found the shadowing that sharing the instance's domain
allows: on a network without a subdomain a lease was named directly under
the instance's domain, and that domain is commonly a public one. A client
calling itself `mail` became `mail.example.com` in the network's resolver,
and every client of the network that asked for the company's mail server
was answered with the client's address.

## Decision

**Kea tells nobody anything. A service of atomos's own,
`atomos-lease-names`, reads Kea's lease file, holds every lease to what a
lease may be named, and tells Unbound what it finds, as records it writes
itself.**

- **Kea**: no hook library, in no group of Unbound's, and nothing writable
  beyond its own state, runtime and log directories. What a Kea taken over
  can do is write its own lease file. *(Amended 2026-12-20 by [decision
  0128](0128-a-router-pair-shares-its-leases-through-kea.md): on a member of
  a router pair, each network's Kea loads `libdhcp_ha.so` and
  `libdhcp_lease_cmds.so`, and sends every lease it hands out to its
  partner's Kea and takes the partner's -- over mutual TLS on 8001/tcp,
  from the partner's address alone, with a certificate of the pair's own
  authority, the HA hook's commands and no other. Kea still tells Unbound
  nothing: the partner's leases land in the member's own lease file, which
  this decision's reader holds to the same rules. A single router's Kea
  loads no hook.)*
- **The narrow interface** is that file -- one per network's Kea since
  decision 0086 gave each network its own, `/var/lib/kea/kea-leases4-<network>.csv` --
  read as Kea itself reads it at its start: the file its cleanup made or the
  two it makes that from, then the one it writes to; the last line of an
  address wins. A lease is answered only where it is one Kea still holds
  (state default, a lifetime, not expired), on a network this machine
  serves, at an address inside that network, under a name of one label --
  letters, digits and hyphens, at most 63, lower-cased -- qualified with the
  network's own subdomain alone, never nothing.
- **Every lease's name is in its network's own subdomain** (the second
  amendment): the `subdomain` the network declares, or, where it hands
  addresses out and declares none, its name -- `laptop.office.example.com`
  on a network `office` under `example.com`. Never directly under the
  instance's domain, where a public name is: a client asking for `mail` is
  `mail.office.example.com`, and `mail.example.com` stays the public one's.
  The subdomain is a static zone of the network's resolver and the clients'
  domain, as a declared one is; coherence refuses two networks under one
  subdomain, declared or derived, at the machine and across the project.
  Nor does a subdomain hide a name the project uses: coherence refuses one
  that is a name a machine reaches or serves -- a project machine's name,
  a test's site, page, audit or asked name, the kiosk's page, a time
  server, the server that keeps the domain, a backup target -- or that sits
  above a name a machine serves other than its own name there, at the
  machine and across the project, naming both lines and the fix
  (`subdomain: lan`, or another name). A name a machine only reaches may
  sit below it: that is a client's lease, what the zone answers.
  Claimed on the running router: a client of the prober's asks for `mail`,
  and the resolver does not answer `mail.<domain>` with its address; broken
  by naming the network's leases under the instance's domain in its file of
  names (`networks:lease_name_in_its_subdomain`).
- **Names nobody can take** (the amendment). Every refusal is the reader's,
  from the network's file of names:
  1. *Never given*: `wpad`, `isatap` and `localhost` (and so every name
     under it, RFC 6761), on every network (`refused`).
  2. *Published*: the machine's own name, every name the configuration gives
     a machine with an address of its own, and an alias below (`taken`).
  3. *Reserved*: the name of each project machine that takes its address on
     the network by DHCP is given only to the lease of the hardware address
     its file names its socket by (`port:`, Q-119), on that network
     (`reserved <name> <card>`); where the configuration knows no card -- a
     slot, a bond, the settings -- it is given to no client (`reserved
     <name> -`). A static lease is no way to know a machine: a reservation
     binds an address to a card, never a name.
  4. *Held*: of the leases left asking one name, the one that holds it keeps
     it while its lease lasts, and a free name goes to the first to ask (the
     earliest lease, by Kea's `expire - valid_lifetime`). Which lease holds
     which name is the reader's own state, what it last told Unbound.
  Each refusal is said once on the journal at warning, with the name, the
  hardware address and the address -- what was validated -- and again only
  after it stopped and came back. Each rule is claimed on the running
  router, asked by the prober as a client from cards of its own, and broken
  through the file of names (`networks:lease_name_never_given`,
  `networks:lease_name_reserved`, `networks:lease_name_held`).
- **What reaches Unbound** is an `A` record, its `PTR` and the aliases of a
  project machine on DHCP, each formatted by the service from validated
  fields, over `unbound-control local_datas` and `local_datas_remove` --
  never a byte of the file. Unbound includes nothing any service writes.
- **State, not events**: the whole file is read every time Kea adds a line,
  at the reader's start and at a reload of Unbound's, and what was told
  before is compared with what holds now. No ordering of events can take a
  name away wrongly; a name whose lease ended while the service was not
  running is taken back at its next start; what Unbound forgets at a reload
  is told again at once -- the reader is reloaded with Unbound
  (`ReloadPropagatedFrom=`) -- and once more ten seconds later, by when
  Unbound has read its configuration again, which its reload does after it
  returned; and what it forgets when it stops is told again as the service,
  bound to it, starts with it. A telling that fails is tried again every ten
  seconds until it is told. **Amended 2026-12-17**: it was read every ten
  seconds besides, whether or not anything had changed -- eight programs
  started each time, which held an emulated router at a fifth of its pace
  in the long run and wakes a real one for nothing.
- **The reader is confined**: a user systemd makes up for it, Kea's group to
  read the file and Unbound's to reach the control socket, `AF_UNIX` and
  `AF_NETLINK` (over which `unbound-control` lists the machine's addresses
  to resolve Unbound's `control-interface:`, found by stage 3, 2026-12-14),
  no capability, 64 MB and 16 tasks, writing its own state directory alone;
  `systemd-analyze security` scores it 1.0, held under 1.3 by a claim.
- **Kea follows a re-created interface**: bound to its network's unit,
  which the interface's device upholds, it starts again after the unit
  when an interface it serves is added again (measured: Kea answers nobody
  on an interface made after its start; decision 0086).
- **Amended 2026-12-25** (leasenames, roadmap M4.73; decision 0313's
  departure for the names ended): the reader is `atomos-lease-names`, a
  program of atomos's own in Rust, in three parts -- its source of leases
  (Kea's files today, by atomos-ingress-definition's one reader of them, each lease
  whole; the Network Manager's model's served leases once atomos serves
  DHCP itself, M21.21), its policy (the rules above, a pure function), and
  what tells Unbound -- in place of the shell daemon over `awk`, `sort`,
  `comm`, `tail -F` and a FIFO. It tells Unbound over the control socket by
  atomos's own client (`local_datas`, `local_datas_remove`), only what
  changed; it wakes when a Kea writes its state directory (inotify, across
  the cleanup's renames) and when the first lease it read ends, and at
  nothing else. **The ten seconds are gone**: at a reload of Unbound's,
  systemd sends the reader `SIGHUP` once Unbound's own reload is done
  (`Type=notify-reload`, ordered after Unbound), and the reload is done
  once it told every name again (`RELOADING=1`, then `READY=1`). That
  reload is a job of its own, queued once Unbound's is done, and
  `systemctl reload unbound` returns when Unbound's job ends: for one round
  of the reader -- the time it takes to tell every name, no clock -- a
  question finds the names gone, and once systemd's job queue is empty they
  are all answered again (a claim asks it on every booted router). A reload
  past systemd (`unbound-control reload`) is propagated to nobody: the
  names stay gone until the reader's next start or reload, which is why
  `unbound-control` is to leave the image (decision 0313's departure;
  amended 2026-12-26: it has left every image, and Unbound's reload is
  atomos's own `atomos-unbound-reload`, which only its unit runs -- decision
  0313, its amendment of 2026-12-26). A
  telling Unbound does not take ends the reader, which systemd starts again
  after a wait that grows (`Restart=on-failure`), started after Unbound is
  ready: no loop of its own. Each refusal is the catalogue's message
  `lease-name-refused` (decision 0256), its name, card, address and reason
  in fields of their own. Confined to `AF_UNIX` alone (the client reaches
  the socket by its path and lists no address) and 4 tasks. **A lease zone
  Unbound reads (`auth-zone` with `zonefile:`, told by `auth_zone_reload`)
  was weighed and not taken**, measured against Debian's Unbound (the
  oracle `a_zone_unbound_reads_beneath_a_local_zone_is_never_answered`):
  Unbound answers its local zones before an authority zone, and the network's subdomain is a static local zone, as is
  every RFC 1918 reverse zone of Unbound's defaults (RFC 6303), so each
  would have to be undone per network and per /24; the aliases of a project
  machine on DHCP are names under the instance's domain, where no zone of
  the reader's may be; a reverse zone of a network not on an octet boundary
  is either up to 128 zones of /24 or one wider than the network; and the
  file would be one Unbound reads that a service writes, which this
  decision refuses above.

## Alternatives

- **Hook kept, the socket kept from Kea**: the hook as a client of a
  narrow privileged helper -- a second program with a protocol of its own,
  and Kea still running code at every lease.
- **Kea's `lease_cmds` hook, polled**: a control channel into Kea, which is
  one more interface of Kea's exposed, and the same validation afterwards.
  *(Still refused for the names. A router pair loads the hook for another
  reason, its leases shared with the partner, on a channel only the partner
  reaches: [decision 0128](0128-a-router-pair-shares-its-leases-through-kea.md).)*
- **DDNS (RFC 2136) from Kea to Unbound**: Unbound accepts no dynamic
  updates; it would need an authoritative server beside it.
- **The names written into a file Unbound includes, by the reader**: a file
  Unbound reads as configuration can say anything its configuration can;
  the control socket's `local_datas` takes records alone.
- **The last to ask keeps a name**, as dnsmasq did: any client takes any
  name. Refused by the amendment.
- **Two networks refused one domain** (a subdomain demanded of every pooled
  network beyond the first): refuses configurations that are sound, as the
  wired test world's two networks are. Superseded by the second amendment,
  which gives every pooled network a subdomain of its name without a rule.
- **Lease names directly under the instance's domain, the published names
  refused one by one**: the reader cannot know which names the public zone
  holds, and a list of common ones (`mail`, `www`, `vpn`) is never whole. A
  subdomain of the network's own keeps every public name out by
  construction.
- **A project machine bound by a DHCP client identifier** derived from a
  project secret: it needs no card in the configuration, but it is sent in
  the clear on the network like a card's address, and the secret would be in
  every image. Not taken; a card's address is what Kea already records.

## Consequences

- A name appears in the time the reader takes to see Kea's line -- within
  a second in the oracle -- and a reload leaves names unanswered for ten
  seconds at most, usually not at all. An idle reader runs nothing.
  *(Amended 2026-12-25: after a reload of Unbound's through systemd, the
  names are gone for one round of the reader and answered again once
  systemd's job queue is empty -- no clock; idle, the reader is never
  woken.)*
- *(Added 2026-12-25)* A held name is the lease's by its address and its
  client's card together: another client given the address holds nothing.
  What the reader told lives in its state directory, rebuilt at every start
  of the machine (decision 0094), so after a reboot a contested name goes to
  the first to ask, as before.
- The reader holds the control socket, which is more than records: it is
  trusted code of atomos's own, reading a file whose every field it
  validates, confined as above. A flaw in it is a flaw of atomos's, tested by
  an oracle that feeds it a file written by an adversary.
- A card's address is no secret: a client on the same wire that copies a
  project machine's card can take its name while that machine is away, as it
  could take its traffic. The binding stops every client that does not.
- A project machine on DHCP whose socket is not named by its card -- the
  wired test world's client, on a bond of slots -- has no name on the
  network, and is asked none (`networks:named` is not derived). Its file names
  its card, or gives it an address, where it is to be found by name.
- A network with a pool and no subdomain makes its name a zone of its
  resolver: a network named `www` under `example.com` would hide the public
  `www.example.com` from its clients. The name is the operator's, written in
  the configuration, as a declared subdomain is; a client can no longer
  choose one, and coherence refuses it where the configuration names
  `www.example.com` anywhere. A public name the configuration never names
  it cannot know of: the network's name is the operator's to choose apart
  from those.
- A bare name a client looks up is searched in its network's subdomain, as
  on a network with a declared one: another client's lease answers `laptop`,
  and a public name is asked by its whole name.
- The end-to-end oracle runs Debian's Kea, the reader and Unbound with a
  DHCP client on a wire, and stage 3 boots a router and a client; the udev
  rule and the binding to Unbound are proven on a booted machine alone.
