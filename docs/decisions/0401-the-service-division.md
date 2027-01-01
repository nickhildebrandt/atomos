# 0401 -- The service division: what atomos offers, what belongs together, and what needs what

**Date:** 2026-12-27 · **Status:** amended; accepted (the owner, by voice,
2026-12-25 08:33 to 08:56, on the page of services he was shown:
D-20261225-0844, -0844-2, -0844-3, -0844-4, -0851, -0851-2, -0851-3,
-0851-4, -0852, -0856 and -0856-2; with his later decisions on the parts
it names, each cited where it is used; the coordinator's ruling on native
services of the same morning; §2's writer across sites the coordinator's
decision D-20261230-1133-7 of 2026-12-30, the study storewriters' form
(a), marked there as the coordinator's; written by the block
servicedivision) · **Amended by:** D-20261229-2348-3 (the coordinator,
2026-12-29 23:48, on the owner's words of 21:52: a router alone is a
project without a plane), 2026-12-31; D-20261229-2152-16 (the owner,
2026-12-29 21:52: a project without a plane has one administrator),
2027-01-01 ·
**Paragraphs:** §6a, §11b, §11c, §11d, §12

## Context

atomos had grown its services one by one, each with its own trigger:
the atomos Management Plane by Q-511, Q-515 and Q-621, the router by
F11, Q-622 and Q-623, the backup role by decision 0058, the desktop by
its modules. Nobody could see in one place which services atomos has,
which belong together, and what each needs. The owner was shown one page
of every service and its needs on 2026-12-25 and decided the division by
voice between 08:33 and 08:56. This record writes it down once; the
atomos Manual's page [What atomos offers](../../manual/src/overview/what-atomos-offers.md)
is its table.

**Words.** The owner said "control plane". The project's name for that
thing, which he accepted on 2026-12-17 (Q-511), is the *atomos Management
Plane*, and this record uses it: "control plane" names another thing in
the records, the administrators' plane of Q-392, and one word has one
sense.

## Decision

1. **The atomos Management Plane is offered whole or not at all**
   (D-20261225-0844), and it is **the same everywhere**: a small site runs
   all of it too, and 16 GB of memory there is acceptable (D-20261225-0856,
   which refuses a smaller part for small sites). Its parts are atomos
   Identity, the project's certificates, the build, its tests and the
   updates it hands out, device and fleet management, the project store
   and its ledger, monitoring and alarms and mail. It is written in the
   project's file and never switched on by itself (the owner's page; "no
   magic", D-20261225-0856-2).
2. **Once chosen, it runs at every site** of the project, its state kept
   alike through PostgreSQL (D-20261225-0851-2), with one writer: a
   global system has one writer, a site that cannot reach enough others
   only reads, and nothing is written at two sites to be merged later
   (D-20261225-0432, -0432-2, -0437; D-20261225-0915: PostgreSQL's one
   primary is the writer, every instance of Identity writes through it;
   a person's own devices are the one exception, D-20261225-0837). Which
   site's PostgreSQL writes, and when that moves, the sites' etcd group
   decides (the coordinator's, D-20261230-1133-7: the study storewriters'
   form (a)): the plane's stores are one writer group, of the kind
   *shared*, with one record in the group and one heartbeat per site; a
   take is valid only with a majority's attestation, after the holder's
   site was silent for the full wait on each attester's own clock; the old
   writer is fenced by its own site, passively, by a write deadline in its
   poolers and gateways, then demoted. PostgreSQL's replication carries
   the state from the site the record names; the plane's per-project
   singletons keep their claim through the primary, its epoch the pair
   (timeline, row epoch). Every site has a k3s of its own
   (D-20261225-0425).
3. **A service offered to others needs the plane, native programs
   included** (Q-511, the coordinator, 2026-12-25): one rule, no
   exception. So does a team of several administrators: several
   administrators and single administration rights exist only with the
   plane and Identity, and a project without the plane has exactly one
   administrator (D-20261225-0852, carried by its own block); the
   administrators read the project's secrets without a second signature
   (D-20261225-0851-5).
4. **The router is a block of its own** (D-20261225-0844-3): networks,
   DHCP or fixed addresses, DNS of its own or an existing server, threat
   lists, intrusion detection, port security, the admission of devices by
   certificates of the plane's CA, and the time handed on inside its
   networks. The site authority that issues the devices' certificates
   and the admission at the network ports run on every router, also where
   the site has a server (D-20261225-0427, -0429, which replace the
   owner's rule of 2026-12-12 that kept them off an internet router).
   Each part can be switched off or replaced, with a warning
   that fits it. VPN, site links and DynDNS are chosen in addition. The
   router, **where the project has a plane, uses its own site's**
   (D-20261225-0844, -0851-2); a router alone is a project without one
   (D-20261229-2348-3, amended 2026-12-31); its routing goes on without it (Q-622,
   Q-623: the lower layer never depends on the upper). At a site whose
   only machines that serve others are a router pair, the plane runs on
   one member of the pair, named in the project and pinned there; after
   that member's failure it is not moved by itself (§9, D-20261226-1644),
   and routing goes on through the other member by VRRP, since a
   router's own function never depends on the plane (Q-622; the
   coordinator, 2026-12-29).
5. **On top, chosen one by one:** your own applications, each a finished
   container image (D-20261226-2106) with a database of its own; a
   database by itself, for a program atomos does not run
   (D-20261225-0851-3, roadmap M5.106); S3; virtual machines;
   synchronised passwords, a service of its own (D-20261225-0844-2,
   narrowing D-20261225-0833); central printing, one print service in the
   cluster of each site, a job's release configurable
   (D-20261225-0907, -0907-2); static web sites (D-20261225-0856-3).
   Beneath them, at each site and only where something needs it: k3s,
   PostgreSQL, the web entry -- atomos's own reverse proxy, which inspects
   web traffic for attacks (D-20261225-0902, -0915-3) -- and a store of
   container images, never exposed to people (D-20261225-0859, -0911,
   D-20261226-2106).
6. **The desktop** (D-20261225-0844-4): the keyring and the machine's
   password store, printers and scanners on USB, Chromium with its
   profile, apps that can be deselected and administrative presets (the
   background picture, the policies). Each of a person's applications
   runs as a user of its own, by a fixed number (D-20261226-1654, -1655),
   and its settings are kept in atomos's own store (D-20261225-0931). The
   kiosk and the development environments are switched on for a machine.
   A project of desktop images alone, at several places, with no router,
   no server and no plane, is valid (D-20261225-0851).
7. **Backup is an area of its own** (D-20261225-0851-4, -0856-2): set up
   centrally, in one way, for every part; what atomos knows backs itself
   up; what, where, how and how much is customisable; single parts are
   restored; `atomos test` tests the restore. Nothing is switched on that
   is not written: without a backup target, atomos says what should be
   done and recommends S3 outside the house (D-20261225-0915-2) or the
   backup role on a pool, and whoever wants no backup acknowledges it.
   Several sites back up to each other, as written.
8. **On every machine:** the firewall and the vault (D-20261225-0844-4),
   updates, the secured time, the hardware's health and ZFS on its data
   disks (the owner's page, "always there, not to be deselected"). Administration is by SSH; no console offers a
   text login (D-20261226-1715).
9. **Nothing moves by itself** (D-20261226-1644, -1658, -1658-2,
   -1709): no guard service, no automatic move of an application or a
   virtual machine after a failure, between sites neither; a planned
   shutdown hands its workloads over; moving by hand is by commands alone.
10. **The configuration explains itself** (D-20261225-0856-2): no
    boilerplate and nothing done by magic. What a choice brings along --
    k3s, PostgreSQL, the web entry -- is shown by `atomos validate` and
    by the plan, each with its reason in one line.

Every technology a row of the table names exists once and is shared
(D-20261226-2153): the web entry is built from atomos's own HTTP library,
the services are to serve through the one serving loop the map of core
technologies names, and a second way is a finding of the standing review
of core technologies.

## The table

The table is the atomos Manual's page
[What atomos offers](../../manual/src/overview/what-atomos-offers.md),
one table for each area, and there is no other copy of it. A row is one
service: its name, what it is, what it needs and why, and the programs
(`crates/atomos-programs/programs.tsv`) and units (the modules' goldens,
`crates/atomos-modules/tests/golden/`) that carry it. A row changed is
this decision changed: the change amends this record in the same commit.

It stands in the manual rather than here because the manual is where the
people who choose services read, and the manual's build reads only its own
sources (`cargo xtask manual check` builds a second time from a copy of
`manual/`), so a table here could not be shown there without a copy. The
rule that holds it to the programs and the units -- every program and
every unit atomos writes into an image in exactly one row, and each row's
state, built or planned, derived from what the image builder lays -- is
roadmap M14.60's.

## Alternatives

- **A table in this record, copied into the manual.** Two copies drift;
  refused by the brief's own condition that neither can drift from the
  other.
- **The table as data in Rust, the page generated from it** (as
  `atomos_config::requirements` makes `docs/requirements.md` and its
  manual chapter). It holds program names as typed references, which a
  table of text cannot; it is the form the rule of M14.60 may choose, at
  the cost of a generator in `atomos-manual-build`. Not taken in this
  block, whose kind is documentation.
- **A smaller plane for small sites.** Proposed by the coordinator,
  refused by the owner (D-20261225-0856).
- **The plane's parts chosen one by one.** Refused: the plane is whole or
  not at all (D-20261225-0844, Q-511).

## Consequences

The division is decided; much of it is not built. Where the schema and
`atomos validate` say something else today, each difference is listed
below with the roadmap row that carries it.

| What the division says | What the schema and `validate` say today | Carried by |
| --- | --- | --- |
| The plane at every site of a project that has one, a router there on its own site's (a router alone has none, D-20261229-2348-3); at a site of a router pair alone, on one named member of the pair (§1, §2, §4) | One `plane` for the project, naming one single machine; a second refused, and a router pair refused as the plane's machine (`atomos-config`'s `project/plane.rs`); nothing ties a router to a plane at its site | roadmap M9.97 (new); M9.56 amended |
| A service offered to others needs the plane, native programs included (§3) | Holds: an offered service makes the project managed (`project/plane.rs`, its triggers) | M9.56, built in part |
| Several administrators only with the plane and Identity; one without (§3) | Holds: a project without a plane has one administrator (`project/administration.rs`, `beyond_the_one`); `atomos validate` refuses a second person at their admission, saying the way -- name one administrator, or set up a plane -- and `atomos admin add` refuses to admit one before anything is written; several only with the plane, whose Identity admits them (D-20261225-0852, D-20261229-2152-16; amended 2027-01-01) | planelessone, built, which restores D-20261225-0852 and D-20261229-2152-16 |
| The plane's parts: Identity, certificates, build, fleet, project store and ledger, monitoring and alarms, mail (§1) | None runs; the manual names the Management Server, telemetry and Grafana, Identity, the CA with RADIUS and notification; `telemetry` names a receiver outside the project | M9.23 and the rows after it; mail: M5.109 to M5.113 and M9.29; monitoring: M7.6, M9.30; the store and ledger: M9.38, M9.33; fleet: M17's rows |
| A router's parts switched off or replaced with a warning (§4) | DHCP is left out by not writing `networks.dhcp`, with no warning; atomos's own resolver cannot be replaced by a server the site has | roadmap M3.303 (new) |
| What a choice brings along shown with its reason (§10) | `validate`'s *Decisions* say the plane's place, the cluster's membership and the services, nothing of k3s, PostgreSQL or the web entry | roadmap M3.304 (new) |
| Synchronised passwords chosen in addition (§5) | No field | roadmap M22.270, amended |
| Central printing in each site's cluster (§5) | A print service of the machine's own (decision 0249); no field for a central one | D-20261225-0907's block, printstore (M12.2 and its rows) |
| A database by itself (§5) | A database cluster with no workload is valid | roadmap M5.106 |
| Static web sites (§5) | No field | the block staticsites' rows |
| The image store at every site (§5) | No field | the block imagestore's rows (D-20261225-0859, -0911, D-20261226-2106) |
| The web entry, atomos's own proxy (§5) | Traefik switched off in k3s; no web entry runs | the block httpcore's rows and the edge's blocks |
| The desktop's apps deselectable (§6) | The `desktop` block has `users` alone; every app comes with it | roadmap M22.632 (new) |
| The desktop's presets and Chromium's profile (§6) | No field | the block prefsimage's rows (M22.18's successors) |
| A person's applications each a user of its own (§6) | Not built | the block appaccounts' rows |
| Backup: without a target, atomos says what to do and recommends S3 or the backup role (§7) | The held finding `data-without-backup` where data has no hub; no S3 target | roadmap M10.14 (the external copy), the block externalcopy |
| The vault on every machine (§8) | Only where something needs a secret (`schema::Config`) | roadmap M4.241 (new) |
| ZFS on every data disk (§8) | Where the machine has persistent storage | holds |
| No text login on any console (§8) | The kiosk's chord opens a login on the second console; `getty@` kept | D-20261226-1715's block, nologinserial |
| Nothing moves by itself (§9) | Roadmap M5.114, the guard service, still planned | D-20261226-1644's blocks, moveremoval and plannedmove |
| Every program and unit in one row of the table, its state derived | No rule | roadmap M14.60 (new) |

**Put to the owner, unchanged until he answers** (Q-714):

- *The plane off the perimeter.* The placement model ranks first a
  machine off the perimeter, and the held finding `plane-on-the-perimeter`
  (REQ-PLANE-12, REQ-PLANE-13, the manual's step "Off the perimeter",
  the claim `plane:never-on-exposed` of M9.56) rest on Q-345's precedent
  for the CA: never the machine with the internet uplink where another
  suitable host exists. The owner replaced that rule for the site
  authority and the admission (D-20261225-0427, -0429: they run on every
  router), and this division places a router beside its site's plane
  where the project has one (a router alone is a project without one,
  D-20261229-2348-3); no decision of his says whether the plane itself should
  stand off the perimeter where another machine of its site could carry
  it. The options: (a) keep them, based on this record -- a
  recommendation within each site, acknowledged where the router is the
  right place; (b) remove them. The recommendation is (a): the plane
  holds the project's signing key, its root of trust and its directory,
  and an attack on the perimeter reaching them at once is the risk the
  finding names (§12, the hardening maxim); a site with another machine
  pays one line of acknowledgement.

What would reverse it: the owner's word; nothing of the division is a
lane's to change.
