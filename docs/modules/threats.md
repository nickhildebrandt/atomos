# threats

## Summary

The resolver of a machine that serves a network refuses what DNS threat
feeds list: the addresses of botnets' command-and-control servers, malware
distribution sites and indicators of compromise
([decision 0089](../decisions/0089-dns-threat-feeds.md)). The feeds are
security lists, maintained and published by abuse.ch, never advertising or
tracking lists; which of them a machine fetches is decided by their terms
and the project's `use`. Unbound refuses by response policy zones (RPZ), one
zone a feed; the manual's
[DNS threat protection](../../manual/src/concepts/dns-threat-protection.md)
explains the mechanism and where it does not help.

The owner's line governs every choice: security lists alone, and never a
block that is wrong and costs hours to find. Where a feed is doubtful, the
protection fails open -- it refuses less, never more.

Every machine whose resolver asks upstream -- one that serves a network and
names resolvers in `dns.upstream` -- runs it. What an operator narrows is
what is let through, `dns.allowances`, in the machine's file or the
project's. Only the project turns it off, `dns.threat_protection: false`,
and only beside its acknowledgement of
[`threat-protection-off`](../warnings/threat-protection-off.md): a risk
accepted, said at every build.

What the build writes for it:

- **The fetcher's settings**, `/etc/atomos/threats`: the feeds, a line each,
  `feed feodo`; the resolvers the machine asks, `upstream 9.9.9.9`; and the
  names it never refuses, `passed deb.debian.org`. Never a key.
- **The fetcher**, `atomos-threats.service`, through
  [`systemd-unit`](systemd-unit.md) and so under the baseline every unit
  carries: `atomos-threats fetch`, as its own account `atomos-threats`,
  which owns `/var/lib/atomos-threats` (§12b: the zones outlive each run),
  with the internet and nothing else, up once executed (`Type=exec`, so
  the boot never waits for the world), at boot and from
  `atomos-threats.timer` every quarter of an hour, spread over two minutes;
  and again after one, two, four and eight minutes where it could not
  reach a publisher (below).
  Each feed is asked over HTTPS by `atomos-https` whether it changed, read
  whole, checked and kept; the versions' zone is written again where a zone
  changed, and `changed` last. Feeds are asked over IPv4 only: IPv6 is off
  as a stack in every atomos image, so a publisher's IPv6 address is never
  tried. `atomos dns why` likewise asks the machine's resolver and its
  upstream resolvers, which are IPv4 addresses (`dns.upstream`), from an
  IPv4 socket alone.
- **The loader**, `atomos-threats-load.service`, started by
  `atomos-threats-load.path` when `changed` is written: a user systemd makes
  up for it, in Unbound's group, on local sockets alone, which runs
  `unbound-control auth_zone_reload <zone>` for each feed's zone and the
  versions'.
- **The keyring's table** for it, `/etc/atomos/credentials.d/threats`, where
  a feed needs abuse.ch's key: the unit's credential `feeds_key` is the
  vault entry `dns.feeds_key` names.
- **The resolver's zones and fragment**, through [`unbound`](unbound.md):
  `/etc/unbound/policies/passthru.atomos.ts13.de.rpz`, the names never
  refused; `allow-<n>.atomos.ts13.de.rpz`, one for each allowance, the
  machine's and then the project's; and
  `/etc/unbound/atomos.d/20-threats.conf`, which tags the clients an
  allowance is scoped to and names every zone in the order they are asked:
  the names never refused, the allowances, the versions' zone, the feeds.
- **Debian's OpenSSL** (`libssl3t64`), which the program is linked against,
  and **Debian's certificates** (`ca-certificates`), which it checks the
  feeds' servers against.

The program is one atomos ships, put into the image by the build -- beside
the `atomos` binary in a release, or named with `--threats`
([the CLI](../cli.md)).

### The feeds

| Feed | What it lists | Fetched as | Terms | Fetched where |
| --- | --- | --- | --- | --- |
| abuse.ch Feodo Tracker | The addresses of botnets' command-and-control servers (`ipblocklist_recommended.txt`) | A list of addresses, written by atomos as its zone; refused in an answer | CC0 1.0, for any use (clause 3.4) | Always |
| abuse.ch URLhaus | Hosts that distribute malware, active or of the last 48 hours, the Tranco top million left out | abuse.ch's own zone, `rpz.txt`, kept unchanged | Not-for-profit use, or Spamhaus's licence, with abuse.ch's key | `use: not_for_profit` or `licensed`, and `dns.feeds_key` |
| abuse.ch ThreatFox | Domains of command and control and payload delivery of the last six months | abuse.ch's own zone, `threatfox.rpz`, kept unchanged | Not-for-profit use, or Spamhaus's licence, with abuse.ch's key | `use: not_for_profit` or `licensed`, and `dns.feeds_key` |

The terms are abuse.ch's, <https://abuse.ch/terms-of-use/>, effective
4 November 2025 and last updated 21 October 2026. Clause 3.1 lets an
authenticated user use URLhaus and ThreatFox for not-for-profit purposes;
clause 4.1 says a commercial use may need Spamhaus's paid subscription;
clause 3.4 puts Feodo Tracker under CC0. Clause 7.3 forbids anybody to
"copy, adapt, alter, translate, modify or make derivative works" without
consent: so atomos converts nothing of URLhaus's or ThreatFox's. It fetches
the response policy zone each publishes itself, keeps it as it was
published, byte for byte (`<feed>.published`), and has the resolver read it
through a zone of atomos's own that includes it and adds the feed's canary:

```text
; abuse.ch URLhaus: the hosts that serve malware.
; Published under abuse.ch's terms of use of 21 October 2026, ...
$INCLUDE /var/lib/atomos-threats/urlhaus.published
canary.urlhaus.threats.atomos.ts13.de CNAME .
```

A project that says nothing of its `use` in `atomos.project.yaml` is taken
to be commercial, and fetches Feodo Tracker alone; abuse.ch's key with a
commercial project is refused. abuse.ch signs none of its files: what
stands for a signature is HTTPS to abuse.ch's own hosts, checked against
the machine's certificates, and the checks below.

### What a version has to be

A version is refused whole, and the one before kept, where:

- a line is not what the feed's format writes. An address is one the
  internet routes -- never a private, loopback, documentation or reserved
  one. A provider's zone holds its SOA and NS at its apex, `$TTL`, and
  records `<name> CNAME .` alone: no other directive (`$INCLUDE` would have
  the resolver read a file of the machine's), no name outside the zone, no
  wildcard, no trigger of another kind (`rpz-ip`, `rpz-nsdname`), and no
  action but "does not exist". The resolver holds every refusal of a feed
  to NXDOMAIN all the same (`rpz-action-override`).
- it lists more than five times what the feed usually lists: 5,000
  addresses for Feodo Tracker, 50,000 names for URLhaus, 200,000 for
  ThreatFox -- the bound of a first version;
- it lists more than twice the version kept, or twice the feed's usual
  count where that is more: a feed that grows is followed, one that floods
  is not;
- half or more of a zone of 1,000 entries or more vanished at once;
- a feed of addresses lists one the machine needs: a resolver in
  `dns.upstream`, or an address a name it never refuses resolves to now --
  what a poisoned version looks like;
- it is larger than 64 MiB, or the fetch takes longer than five minutes.

### How long a version is believed

A version kept is believed for as long as its feed's entries stay true:
seven days for Feodo Tracker, whose servers are rented machines given to
somebody else within days; two days for URLhaus, which lists what is active
or of the last 48 hours; seven days for ThreatFox. Each fetch that the
publisher answers -- with a version, or with "unchanged" (304) -- confirms
it. A feed that fails is said at `warning` while its version is believed.
Past that, the version is **withdrawn**: the zone refuses its canary alone,
the failure is said at `error`, and the feed blocks nothing until a version
is fetched again, which is then held to the bounds of a first one. A feed
of which no version is kept refuses nothing, and says so at `error`.

The run ends well all the same: a unit that failed would hold the boot back
from being counted good, and a new version of the machine would fall back
for an outage at abuse.ch.

### A publisher that could not be reached

A fetch that never reached its publisher -- the name did not resolve, the
server could not be connected to or did not answer in time -- says the
state of the way to it, which a boot whose network comes up late has for
its first minutes. Left to the quarter-hourly timer, such a machine would
refuse nothing for a quarter of an hour. So the run exits 75 (`EX_TEMPFAIL`
of sysexits.h), and the unit starts it again on that status alone, after
waits that double:

```ini
Restart=no
RestartForceExitStatus=75
RestartSec=1min
RestartSteps=3
RestartMaxDelaySec=8min
```

one, two, four and eight minutes -- a quarter of an hour in all, the
cadence's own interval. systemd times the retries; the program counts them,
in `<feed>.unreached`, the runs in a row its publisher could not be
reached in. After the fourth retry, the run ends well, and the feed is
asked with the others every quarter of an hour until its publisher
answers; then the count is forgotten, and a later outage is retried again.
No second timer runs for ever.

- **Only what was not reached is asked again.** A run while a feed is
  retried asks that feed alone: a publisher that answered is not asked
  again within minutes, and abuse.ch's least interval between two fetches
  of one export, five minutes, is kept. A retry costs a publisher nothing,
  since nothing reached it. An answer of any kind -- a version, 304, a 429
  that asks to be left alone, a status refused -- is the publisher's, and
  is never retried soon.
- **A failure of its own is not retried.** Exit 2 -- settings that do not
  read, a resolver that could not be told -- leaves the unit failed, as it
  should. A count that cannot be kept is said at `error`, and the run is not
  started again: without a count it would retry without end.
- **The boot does not wait, and nothing failed to start.** The fetcher is
  `Type=exec`: up once its program was executed, so its start job is done
  before the run ends. A oneshot's start is its run: a backoff would either
  hold `multi-user.target` for a quarter of an hour (`RestartMode=direct`)
  or fail its start at the console at every try, for the world's state --
  the unit module refuses a oneshot that backs off. Its run is bounded by
  `RuntimeMaxSec=10min`. While it waits, the unit is
  `activating (auto-restart)`, never failed, so
  `systemd-boot-check-no-failures` does not count it. Each start comes a
  minute or more after the one before, far inside systemd's start limit of
  five in ten seconds. A start by the timer during a wait runs at once, and
  counts as a retry; `systemctl start --wait` waits for one run.

### Asking the publisher politely

Each fetch asks whether the version changed (RFC 9110, 13.1): with its
entity tag, `If-None-Match`, or its date where there is none,
`If-Modified-Since`. An unchanged version costs the publisher an answer of a
few bytes. A publisher that answers 429 or 503 is left alone until the
moment its `Retry-After` names -- seconds or an HTTP date -- an hour where
it names none, at most a day; the wait is kept in `<feed>.waiting` and
outlives the run. abuse.ch's key is checked to be hexadecimal digits alone
before it goes into an address, and taken out of whatever is said.

### The versions' zone

`versions.threats.atomos.ts13.de` says each feed's kept version as a TXT
record, which any client of the machine may ask:

```text
$ dig +short TXT feodo.versions.threats.atomos.ts13.de
"since=1797272714 entries=1"
```

Since when it lists what it lists, in seconds since 1970, and how many
entries -- none where it was withdrawn. `atomos dns why` asks it.

### The names never refused

Derived, and nobody edits them: the instance's domain, every name the
configuration serves or reaches -- its backup target, the server that
keeps its domain, its kiosk's page, but no name a test asks: a test
observes, and one whose name a feed lists fails until `dns.allowances` lets
the name through with its reason --, the default time servers
where no `time` block names others, the address it takes its updates from,
the name its resolvers prove over TLS, each feed's own host, and every host
atomos's own tools reach from a network the machine serves: Debian's
archive and its snapshots, the scanner's sources, OpenZFS's releases, and
the certificate authorities' issuance and revocation services (Let's
Encrypt, DigiCert, Sectigo, GlobalSign, Google Trust Services), which every
client's TLS relies on. Each once, none below another. `atomos validate`
lists them among its decisions (`exempt`). A guard test holds every address
in atomos's code base to them: a host a tool of atomos's reaches is added
to the list (`atomos_config::threats::REACHED`), or the test fails. The
names the machine answers from its own data -- its own name, its leases,
the project's machines -- are answered before any zone.

### Refusals in the journal, and privacy

Every refusal is logged by Unbound under the feed's word, the client's
address and port, and the name asked:

```text
rpz: applied [feodo] 45.33.32.156/32 rpz-nxdomain 192.168.10.5@55372 c2.example.net. A IN
```

A client's address and the name it asked are personal data where the
client is a person's device. They are kept for one purpose, network
security -- which the GDPR names a legitimate interest (Art. 6(1)(f),
recital 49) -- and only where a feed refused a name: a name answered is not
logged. They live in the machine's journal, which keeps an entry for
`journal.keep` days, ninety where nothing is written (the BSI's minimum for
logging), and nothing across a reboot on a machine with no pool. Nothing
else collects them.

In Germany, a facility that records which device asked for which name is
one "suitable to monitor the behaviour or performance of employees"
(§87(1) no. 6 BetrVG): where a works council exists, it co-determines the
protection's introduction on a company's network, as it does a category
filter's. This is information, not legal advice.

## Parameters

| Field | Kind | Default | Says |
| --- | --- | --- | --- |
| `use` (project) | `commercial`, `not_for_profit` or `licensed` | `commercial` | What the project's machines are used for, which the feeds' terms are held to |
| `dns.threat_protection` (project) | boolean | `true` | `false` turns the protection off for every machine, acknowledged |
| `dns.allowances` (project) | list | none | Names every machine of the project lets through; networks are the project's; a client group, one machine's firewall's, is no key of the project's allowance |
| `dns.feeds_key` | vault reference | none | abuse.ch's key, with which URLhaus and ThreatFox are fetched |
| `dns.allowances` | list | none | Names let through all the same |
| `dns.allowances.name` | DNS name | required | The name, with every name below it |
| `dns.allowances.because` | text | required | Why it is safe, said wherever it is let through |
| `dns.allowances.networks` | network names | none | Networks this machine serves whose clients it is let through for |
| `dns.allowances.client_groups` | firewall client group names | none | The firewall's client groups whose clients it is let through for |

An allowance with neither networks nor client groups is let through for
every client. A project's allowance scoped to networks holds on the machines that
serve one of them. The full reference is
[docs/schema/reference](../schema/reference/reference.atomos.yaml).

## Prerequisites

[`unbound`](unbound.md), whose configuration the zones are held to;
[`account`](account.md), for the fetcher's account; [`apt`](apt.md);
[`systemd-unit`](systemd-unit.md); the keyring, where a feed needs a key.

## Declared ports

None: the fetcher makes outbound HTTPS requests and answers nothing.

## Hardening

Both units are written through the unit module, under its baseline. The
fetcher scores 1.6 in `systemd-analyze security`, held under 1.9
(`hardening:confined/atomos-threats.service`); the loader 1.0, held under
1.3. Neither is claimed running: each runs once and ends. The fetcher has
the internet and nothing else, writes its state directory alone, and reads
abuse.ch's key from its credentials; the loader has Unbound's control socket
and no network at all -- netlink beside it, over which `unbound-control`
lists the machine's addresses to resolve Unbound's `control-interface:`, and
refuses to ask where it cannot. Where AppArmor profiles are loaded (roadmap
M4.9),
Debian's profile for Unbound needs `/var/lib/atomos-threats/* r` beside
what it allows.

## Cut to atomos

- Unbound's own `url:` in an `rpz:` clause is not used: the resolver would
  fetch over plain HTTP itself, check nothing and keep nothing when a
  version is broken.
- abuse.ch's URLhaus and ThreatFox are left out of a commercial project's
  catalogue, as their terms require, and taken as abuse.ch publishes them,
  never converted; no adblock, tracking or category list is in the
  catalogue at all.
- The off switch is the project's alone, and a risk it acknowledges.

## Tests

- **Unit and property**: `atomos-threats`'s readers, bounds, withdrawal,
  conditional fetches, waits and runs, each failure said, a publisher not
  reached told apart from one that answered and retried four times and
  alone (`cargo test -p atomos-threats`); the backoff's directives, read
  by systemd in the unit-shape oracle (`crates/atomos-modules/tests/systemd.rs`);
  the configuration's feeds, names never
  refused, allowances of the machine and the project, the off switch,
  refusals and claims, and the guard that every host atomos's code reaches
  is never refused (`crates/atomos-config/tests/threats.rs`).
- **Golden and module**: what the build writes
  (`crates/atomos-modules/tests/threats.rs`).
- **Oracle**: the pinned Unbound, started on what the build wrote, refuses a
  listed name with NXDOMAIN and authority, an answer naming a listed
  address with NXDOMAIN, answers a name never refused that a feed lists --
  by its name and by its address -- as if nothing listed it, lets an
  allowance through for its clients alone, reads a provider's zone through
  atomos's, answers the versions' TXT, logs each refusal, and reads a
  changed zone again
  (`unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed`);
  `systemd-analyze security` scores both units
  (`systemd_analyze_scores_the_fetcher_and_the_loader_under_their_ceilings`).
- **Fuzz**: `read_threat_feeds` -- a provider's zone, a list of addresses,
  a `Retry-After`, the settings and what is kept.
- **Scenario and fault**: the gateway tested beside the prober, whose world
  serves Feodo Tracker's list: the canary refused, a listed answer refused
  and logged, an allowed name answered, the versions' TXT answered, a
  version that lists a clock's address refused whole and the one before
  kept while the clock's name still answers, and a fetch that fails keeping
  the version before
  (`a_router_refuses_what_its_threat_feed_lists_and_keeps_the_version_before`).
- **Claims**: `dns:threats/<feed>` (its canary refused and the refusal
  logged), `dns:threats/<feed>/version`, `dns:threats/fetched/<feed>`,
  `dns:threats/allows/<name>`, `dns:threats/retried` (the fetcher's
  backoff, as systemd loaded its unit; broken by a drop-in that takes the
  status away), and the two units' ceilings; where the
  project turns the protection off, `dns:threats/off` alone (no file of the
  resolver's configuration opens a response policy zone).

## Pitfalls

- A name let through is let through with every name below it.
- Feodo Tracker lists addresses: an answer is refused, never the question.
  A client that connects to a listed address without asking -- a literal
  address, its own resolver, DNS over HTTPS -- is not stopped here.
- A refusal by an address in an answer (Feodo Tracker) is NXDOMAIN with
  recursion available, as a name that does not exist is: the two cannot be
  told apart from the answer alone. A refusal by name (URLhaus, ThreatFox,
  a canary) is NXDOMAIN with authority and recursion said unavailable
  (`rpz-signal-nxdomain-ra`). `atomos dns why` asks a public resolver beside
  the machine to tell them apart, and the journal says it either way.
- A feed whose key is in a vault a TPM opens is not fetched until the
  installer that seals the vault to the machine is built.

## Example

A gateway of a company: Feodo Tracker alone, and a vendor's name a feed
listed by mistake let through for the private network's clients.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    role: provider
  - network: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
  allowances:
    - name: files.vendor.example.net
      because: the printers' firmware, which a feed listed by mistake
      networks: [private]
vault:
  unlock: passphrase
```

A club says so in its project, `use: not_for_profit` in
`atomos.project.yaml`, and gives abuse.ch's key from its vault --
`feeds_key: vault:feeds-key` in the `dns` block -- to fetch URLhaus and
ThreatFox beside it. A name every machine of a project lets through goes
under the project's own `dns.allowances`.

## See also

- [Decision 0089](../decisions/0089-dns-threat-feeds.md)
- [`unbound`](unbound.md)
- [`threat-protection-off`](../warnings/threat-protection-off.md)
- [DNS threat protection](../../manual/src/concepts/dns-threat-protection.md)
