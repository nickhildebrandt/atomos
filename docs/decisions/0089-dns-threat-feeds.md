# 0089 -- DNS threat feeds: security lists only, fetched by atomos, refused by the resolver

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice; built 2026-12-14 on `feat/dns-protection`, reworked the same
day after its review (bounds, belief, abuse.ch's own zones, the project's
allowances and off switch); the virtual-machine scenario waiting for stage 3
· **Research:** atomos-coordination `research/gateway-security.md` §4 ·
**Paragraphs:** §3, §5, §6a, §12, §12b · **Amended by:**
[0160](0160-three-retention-classes.md),
[0428](0428-a-program-s-data-fetched-by-the-router-and-compiled-on-the-machine.md)

> **Amended 2026-12-28** ([decision
> 0428](0428-a-program-s-data-fetched-by-the-router-and-compiled-on-the-machine.md),
> the block webfeeds): the catalogue holds a program's lists beside the
> threat feeds -- the browser's filter lists and lists of dangerous sites,
> each with its licence, the address where it is stated, the day it was
> read and whether it may be passed on and derived from -- fetched by the
> same code; a row is taken only where its licence allows both, so
> URLhaus, under abuse.ch's terms, is in no program's set.

> **Amended 2026-12-23 by roadmap M5.175** (Q7 of the security
> interfaces, answered 2026-12-22 evening: atomos-coordination
> `fragen-2026-12-22-abend.md`, item 4.7): a
> project may declare its organisation's own TAXII 2.1 collection as a
> feed, off until declared, fetched with its credentials from the vault,
> its indicators of single equality comparisons alone, under every check
> below (`docs/modules/threats.md`, "The organisation's own collection").
>
> **Amended 2026-12-20** (reconciliation R-03, R-10, R-43). The text below
> stays for its reasons; these parts of it no longer hold:
> - **Filter categories, opt-in** (Q-569). The owner, voice, 2026-12-15
>   about 21:15: one filtering model across the DNS and IP filters, chosen
>   by category; security (malware, command and control, phishing,
>   botnets) on by default; advertising and tracking, adult, gambling and
>   risky content opt-in categories for companies, schools and public
>   institutions. In the owner's words this "changes decision 0089's
>   'never advertising lists'" to never by default, advertising an opt-in
>   category. The same category spelling serves DNS (RPZ) and IP sets;
>   the safeguards against overblocking below stay (fail open, never the
>   updates or the project's own names, `atomos dns why`, allowances), and
>   filtering employees is subject to a works council's consent. "No
>   advertising, tracking or adult list is in the catalogue, nor will be"
>   is superseded. Roadmap M5.54 widens to the model.
> - **No `use:` field, and no refusal of abuse.ch's key** (Q-496, owner,
>   voice 2026-12-16 about 05:25): every free feed is on for everyone; a
>   feed that needs an account is activated explicitly in the
>   configuration, naming its vault entry in the project's one
>   vault-reference spelling, and activating it shows the provider's terms
>   as a hint. The `use: commercial | not_for_profit | licensed` bullet
>   below, and its refusal of the key for a commercial project, are
>   superseded; the licence terms go with whoever holds the key.
> - **The refusal lines are personal detail** ([decision
>   0160](0160-three-retention-classes.md), Q-562): a line naming a
>   client's address is to be kept for the personal-detail class's period,
>   not the journal's ninety days (`journal.keep`) the bullet "Every
>   refusal is logged" names, once roadmap M7.51 separates it from the
>   evidence -- the sealed journal cannot drop single lines (Q-439); the
>   works-council note stays. *(Amended 2026-12-22: journald seals nothing
>   until atomos's own sealer, roadmap M4.123, which seals the journal
>   likewise and takes over its retention; the reason stands.)*
>   **2026-12-23** (M7.51 built): `journal.keep` is gone; the journal, and
>   the refusal lines in it, are kept for the project's
>   `retention.security_evidence` until roadmap M7.69 keeps the lines apart
>   under the personal detail's period.

> **Reopened 2026-12-23** (Nick, voice, 07:20, D-20261223-0720-4): whether
> the newest systemd's own sealing seals the journal well enough is tested
> first (the block systemd263); atomos's own sealer is built only if it
> does not, and then in the most elegant form. Where this record says that
> atomos seals the journal itself (roadmap M4.123), that holds only on
> that condition.

> **Amended 2026-12-23** ([decision
> 0313](0313-unbound-s-control-spoken-by-atomos-s-own-client.md), the
> controlclients block): the loader tells Unbound by atomos's own client of
> its control socket, `atomos-feeds reload <zone>...`, each zone apart and
> the versions' last, in place of a Debian `unbound-control` started for
> each zone; it has the local address family alone, no longer netlink.

## Context

A machine that serves a network is its clients' resolver. Every name a
client looks up passes through it, so it is the one place in a small
company's network where a connection to a known botnet controller, a
phishing site or a malware download can be refused for every device at
once -- the printer and the camera as much as the laptop. The owner's
words: well maintained, supported security lists, so that a company can
restrict and manage access to the internet centrally; never advertising or
tracking lists.

Two facts decide the shape. First, the lists are other people's work under
their terms: abuse.ch, the reference for malware infrastructure, changed
its terms in 2025 -- Feodo Tracker, SSL Blacklist and YARAify are CC0, free
for any use; URLhaus, ThreatFox and MalwareBazaar are free for
not-for-profit use alone, to authenticated users, and a company buys them
through Spamhaus. Second, a resolver that refuses names is a single point
of failure: a list that is wrong, poisoned or empty must not cut the
machine off from its own updates, its clock or its certificates.

## Decision

**Unbound refuses what DNS threat feeds list, by response policy zones
(RPZ).** Every machine whose resolver asks upstream runs it. What an
operator narrows is what is let through. The owner's line governs every
choice: security lists alone, and never a block that is wrong and costs
hours to find -- where a feed is doubtful, the protection fails open.

- **Security feeds only, chosen by their terms.** A project says what its
  machines are used for in `atomos.project.yaml`, `use: commercial |
  not_for_profit | licensed`, and is taken to be `commercial` where it says
  nothing. A commercial project fetches Feodo Tracker (CC0, abuse.ch's terms
  clause 3.4: the addresses of botnets' command-and-control servers) alone;
  a project whose use is `not_for_profit` (clause 3.1), or `licensed` --
  a company that holds Spamhaus's commercial licence (clause 4.1) -- and
  that gives abuse.ch's key (`dns.feeds_key`, from the vault) fetches
  URLhaus (malware distribution) and ThreatFox (indicators of compromise)
  beside it. The key with a commercial project is refused, with the remedy.
  No advertising, tracking or adult list is in the catalogue, nor will be.
- **Nothing derived from abuse.ch's restricted data.** abuse.ch's terms
  (effective 4 November 2025, last updated 21 October 2026, clause 7.3)
  forbid anybody to "copy, adapt, alter, translate, modify or make
  derivative works" without consent. URLhaus and ThreatFox publish response
  policy zones of their own (`rpz.txt`, `threatfox.rpz`): atomos fetches
  those, checks them and keeps them as published, byte for byte, and has
  the resolver read them through a zone of its own that includes the file
  (`$INCLUDE`) and adds the feed's canary. Feodo Tracker's CC0 list is
  written as atomos's own zone. abuse.ch signs none of its files: HTTPS to
  its own hosts, checked against the machine's certificates, and the checks
  below stand in for a signature.
- **atomos fetches and checks the lists itself**: `atomos-feeds`, a
  program of atomos's in Rust, over HTTPS with `atomos-https` alone, as its
  own account with the internet and nothing else, every fifteen minutes
  spread over two -- three times abuse.ch's own interval of five, and each
  fetch asks whether the version changed (`If-None-Match`,
  `If-Modified-Since`); a publisher that answers 429 or 503 is left alone
  until its `Retry-After`, an hour where it names none (§12). **Amended
  2026-12-15** (stage 3 of 758cedc9, the coordinator's decision): a fetch
  that never reached its publisher -- a name unresolved, a server not
  connected to, as a boot whose network comes up late has it -- is retried
  after one, two, four and eight minutes, then left to the quarter-hourly
  cadence until the publisher answers: the run exits 75, the unit's
  `RestartForceExitStatus=` with `RestartSec=`, `RestartSteps=` and
  `RestartMaxDelaySec=` times the retries, the program counts them per
  feed, and a retry asks only the feeds not reached -- no second timer, and
  nothing asked of a publisher that answered within minutes. The key is
  checked to be hexadecimal before it goes into an address.
- **A version is refused whole, and the last good one kept**, on one line
  it cannot read; on more than five times the feed's usual count (5,000
  addresses for Feodo Tracker); on more than twice the version kept, or
  twice the usual count where that is more; on half or more of a large zone
  vanishing at once; and past 64 MiB. **Amended 2026-12-25** (M0.129 fix
  round 1, the review's pair 18): this bullet first also refused, for a
  feed of addresses, a version that lists a resolver the machine asks or an
  address a never-refused name resolves to (accepted 2026-12-14). That is
  superseded by decision [0092](0092-ip-reputation-and-country-narrowing.md)
  (accepted 2026-12-15), the later record, which names and replaces it:
  such a version is kept and said at `warning`, and the needed address is
  taken out of the zone and every set. A provider's zone holds
  its SOA, NS and `$TTL`, and `<name> CNAME .` records alone: no other
  directive, no name outside the zone, no wildcard, no trigger of another
  kind, no action but "does not exist"; the resolver overrides every action
  of a feed's zone to NXDOMAIN all the same.
- **A version is believed for as long as its entries stay true**: seven
  days for Feodo Tracker, whose servers are rented machines given to
  somebody else within days; two days for URLhaus; seven for ThreatFox --
  each answer of the publisher's, a version or "unchanged", confirming it.
  A failure is said at `warning` while the version is believed; past it,
  the version is withdrawn, the zone refuses its canary alone, and the
  failure is said at `error`. A feed's failure is the world's state, not the
  machine's fault: the unit ends well, so that an update's first boot is
  not held back and rolled back for an outage at abuse.ch.
- **The resolver loads each zone as a file**, `/var/lib/atomos-feeds/
  <feed>.rpz`; a loader with Unbound's control socket alone and no network
  tells it to read a changed zone again (`auth_zone_reload`). A zone not
  fetched yet is a file not there yet, which Unbound 1.26 warns of once and
  starts without. The versions' zone, `versions.threats.atomos.ts13.de`,
  says each feed's kept version as a TXT record any client may ask: since
  when it lists what it lists, and how many entries.
- **The names never refused are derived**, and nobody edits them: the
  instance's domain, every name the configuration serves or reaches -- a
  name an operator's test asks is none: a test observes, and a name it asks
  that a feed lists fails it until an allowance says why -- the
  default time servers where no `time` block names others, the update
  address, the name the resolvers prove over TLS, each feed's own host, and
  every host atomos's own tools reach from a network the machine serves --
  Debian's archive and snapshots, the scanner's sources, OpenZFS's
  releases, the certificate authorities' issuance and revocation services.
  A guard test holds every address in the code base to that list. They are
  the first zone the resolver asks, and a pass there ends the search -- a
  name below them is never refused by any feed. Names a machine answers
  from its own data (its name, its leases, the project's machines) are
  answered before any policy, as Unbound does.
- **An operator lets a name through** under `dns.allowances`, with every
  name below it, with the reason in their words (`because`, required), for
  every client or scoped to networks the machine serves and client groups
  its firewall declares (`client_groups`). The project's own `dns.allowances` holds on every
  machine of it whose clients it names -- a company with forty gateways
  writes an allowance once -- scoped to the project's networks, never to a
  group, and is said among each machine's decisions. Clients are told apart
  by Unbound's tags: a network by its range, a group's client by its
  address. A name let through ends the search for its clients, an answer
  whose address a feed lists included.
  *Amended 2026-12-16 (owner, voice): client groups are removed; an
  allowance is scoped to networks alone.*
- **The project alone turns the protection off**, `dns.threat_protection:
  false`, and only as an acknowledged risk acceptance -- MAB's form
  (decision 0085, Q-338's acknowledgement): the warning
  `threat-protection-off` is a build error on every machine it would apply
  to until the project's `acknowledge` names it with the reason, and is said
  at every build after.
- **Every refusal is logged**, under the feed's word, the client's address
  and the name: `rpz: applied [feodo] 45.33.32.156/32 rpz-nxdomain
  192.168.10.5@55372 c2.example.net. A IN`. A refusal answers NXDOMAIN; a
  name a feed lists by name is answered with authority and recursion said
  unavailable, which tells it from a name that does not exist; an answer
  refused for a listed address keeps recursion available, as Unbound
  answers it, and the log alone tells it apart. A name let through is
  answered and not logged. The log is the machine's journal, kept for
  `journal.keep` days (ninety by default); in Germany, a works council
  co-determines its introduction on a company's network (§87(1) no. 6
  BetrVG).
- **`atomos dns why <name>`** answers why a name is refused or not: it asks
  the machine's resolver and, for comparison, a resolver the machine asks
  upstream; says which feed refuses it, by name or by an address of its
  answer; shows each feed's kept version and since when; always prints the
  journal line to read on the machine for an address feed; and prints the
  allowance that would let it through, as a configuration line to copy.
- **Each feed's canary**, `canary.<feed>.threats.atomos.ts13.de`, is
  written into every version kept; the running machine's claim
  `dns:threats/<feed>` asks that it is refused and the refusal logged --
  which holds only once the feed was fetched, checked, kept and read.

## Consequences

- Feodo Tracker lists addresses, not names: a company's protection from it
  is the answer refused where it names a listed address. Name-level
  protection for a company waits for a feed whose terms allow commercial
  use -- the paid option, or a project's own (roadmap).
- Category filtering (gambling and the like, for a company that wants it)
  is not built here: it is a company's choice about its people, which in
  Germany is the works council's to agree to (§87(1) no. 6 BetrVG, the
  monitoring of employees' behaviour). It is roadmap G5, with the
  the University of Toulouse Capitole's lists (CC BY-SA 4.0) as the candidate.
- DNS filtering does not help where a client does not ask the machine:
  DNS over HTTPS or TLS to a resolver of its own, an address written
  literally, a VPN. The firewall's outbound rules are the answer to those,
  and the manual's explanation page says so.
- The terms of every feed are written into its zone, the module page and
  the manual; a change of a publisher's terms is a change of the catalogue.
- A project that says nothing of its use is a company's: the conservative
  reading of a licence is the one atomos takes.
- abuse.ch's restricted feeds are fetched as abuse.ch's own zones; a
  change of their format or address is a change of the catalogue, and a
  version the reader does not know is refused, never guessed at.
- Feodo Tracker's recommended list held one address on 14 December 2026,
  last updated by abuse.ch in March: a company's protection by it is thin
  until a commercial feed is added (roadmap).

## Alternatives

- **dnsmasq or a blocklist in `local-zone` entries**: no logging per
  refusal, no scoping per client, a configuration reload per update.
- **Unbound fetching the zones itself** (`url:` in an `rpz:` clause):
  the resolver would reach the internet over HTTP itself, check nothing of
  what it fetched and keep nothing when a version is broken.
- **UT1 as the default**: broad, maintained, CC BY-SA 4.0, but one
  maintainer, no exclusion of popular names and categories mixed with
  security: kept for G5.
- **Converting abuse.ch's hosts files into zones of atomos's own**: what
  the first build did; a derived work clause 7.3 forbids without consent,
  when abuse.ch publishes the zones itself.
- **A hard cap alone** (ten times today's count): a poisoned Feodo Tracker
  version a thousand times its usual size listing a content network's
  addresses would refuse every name hosted there, for every client; the
  relative bounds and the addresses the machine needs refuse it.
- **Keeping a version until the next good one, however old**: a server of
  a botnet's last month is somebody else's this month, and a stale list
  blocks the innocent; a version past belief is withdrawn.
- **No off switch, as no hardening of atomos's has one**: the first
  decision. A wrong feed on a company's forty gateways needs a way out
  that is not forty allowances; the project's acknowledged switch is that
  way, said at every build.

**Amended 2026-12-25** (projectlayout, roadmap M3.292; [decision 0282's
layout](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md#amended-2026-12-25-the-projects-layout),
L4): the allowances have one home, the project's top-level `allowances`.
The project's `dns` block, which held them alone, is gone, and a
machine's `dns.allowances` with it: since the client groups went (the
owner, 2026-12-16) a machine's allowance could name only networks the
project declares, or every client of the machine, which the project's
allowance says naming the same networks -- so a forty-gateway company
and a single router write an allowance the same way, once, and a machine
takes each that holds on it -- naming it among its `machines`, or naming
none -- for the networks it serves, or every client where it names none.
**Confirmed 2026-12-25** (the coordinator, ruling on the review of
M3.292, as the reading of the owner's rule of 2026-12-22 20:23): the
networks are the project's, so an allowance has one home there, naming its
machines; a machine's own allowance is the project's naming that machine.
The project's `dns.threat_protection`, removed before (Q-518, decision
0100), went with its block. What this record says above of the machine's
and the project's `dns.allowances` reads, from this day, as the project's
`allowances`.
