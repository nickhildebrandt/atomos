# threats

## Summary

The resolver of a machine that serves a network refuses what DNS threat
feeds list: the addresses of botnets' command-and-control servers, malware
distribution sites and indicators of compromise
([decision 0089](../decisions/0089-dns-threat-feeds.md)). The feeds are
security lists, maintained and published by abuse.ch. Advertising,
tracking and the other categories of filtering are opt-in, never on by
default, and none of them is in the catalogue yet (Q-569, roadmap M5.54).
Which feeds a machine fetches is its project's to say, in its `threats`:
naming a feed accepts its terms, and a feed that needs an account names
the vault entry its key is kept in (Q-496, decision 0100). Unbound
refuses by response policy zones (RPZ), one zone a feed; the manual's
[DNS threat protection](../../manual/src/concepts/dns-threat-protection.md)
explains the mechanism and where it does not help.

The owner's line governs every choice (2026-12-14, as Q-569 amended it):
security lists by default, and never a block that is wrong and costs hours
to find. Where a feed is doubtful, the protection fails open -- it refuses
less, never more.

Every machine whose resolver asks upstream -- one that serves a network and
names resolvers in `dns.upstream` -- runs it. What an operator narrows is
what is let through, the project's `allowances`: written once for every
machine of the project, as the networks it names are the project's
(decision 0282's layout), and narrowed to the machines it names where it
is one machine's own. The project's `threats` lists the feeds its machines take
(decision 0100); a free feed left out of it, or `threats: []`, is a risk
accepted only beside the project's acknowledgement of
[`threat-feed-left-out`](../warnings/threat-feed-left-out.md), said at every
build.

What the build writes for it:

- **The fetcher's settings**, `/etc/atomos/feeds`: the feeds, a line each,
  `feed feodo`; every address the machine reaches by its address, with
  what it is, `needed 9.9.9.9 a resolver the machine asks upstream`; and
  the names it never refuses, `passed deb.debian.org`. Never a key.
- **The fetcher**, `atomos-feeds.service`, through
  [`systemd-unit`](systemd-unit.md) and so under the baseline every unit
  carries: `atomos-feeds fetch`, as its own account `atomos-feeds`,
  which owns `/var/lib/atomos-feeds` (§12b: the zones and lists outlive each run -- and each start of the machine where it has a pool, which keeps the directory as a dataset of its own, `<pool>/atomos-feeds` ([decision 0094](../decisions/0094-one-state-model.md)); without one they are in memory, and the resolver refuses nothing a feed lists, and the firewall drops nothing a list names, from a start until a fetch succeeds, said as the warning `state-in-memory`, which stops the build until it is acknowledged),
  with the internet and nothing else, up once executed (`Type=exec`, so
  the boot never waits for the world), as the machine's timers start and
  from `atomos-feeds.timer` every quarter of an hour, spread over two
  minutes; and again after one, two, four and eight minutes where it could
  not reach a publisher (below). As the timers start: wanted by
  `timers.target`, which is reached once the clock its TLS judges
  certificates by is set -- or the time service's waiter gave up on it, or
  ended at once where nothing the machine reaches can set the clock, or
  there is no waiter at all, on a machine whose configuration names nothing
  that could ([decision 0207](../decisions/0207-the-time-service.md)) --
  and which no target of the boot waits for. Wanted by `multi-user.target`, it would
  hold that target for the waiter's three minutes at every start of a
  machine whose clock nothing sets: systemd orders a timer before the service it starts, and a
  calendar timer after `time-sync.target` (systemd.timer(5)), so the
  [unit module](systemd-unit.md) refuses a timed service a target would wait
  for (REQ-BOOT-166).
  Each feed is asked over HTTPS by `atomos-https` whether it changed, read
  whole, checked and kept; the versions' zone is written again where a zone
  changed, and the request `changed` last -- `listed` where a list changed
  -- in `/run/atomos-feeds`, its runtime directory, kept until the machine
  stops and its group's to take a request away (below). Feeds are asked over IPv4 only: IPv6 is off
  as a stack in every atomos image, so a publisher's IPv6 address is never
  tried. `atomos dns why` likewise asks the machine's resolver and its
  upstream resolvers, which are IPv4 addresses (`dns.upstream`), from an
  IPv4 socket alone.
- **The loader**, `atomos-feeds-load.service`, started by
  `atomos-feeds-load.path` while the request `/run/atomos-feeds/changed`
  is there: a user systemd makes up for it, in Unbound's group and the
  fetcher's, on local sockets alone, which takes the request away
  (`atomos-feeds take changed`) and then tells Unbound to read each
  feed's zone again, and the versions' last -- `atomos-feeds reload
  <zone>...`, by atomos's own client of Unbound's control socket
  ([decision 0313](../decisions/0313-unbound-s-control-spoken-by-atomos-s-own-client.md)),
  `auth_zone_reload` a zone, each apart: a zone Unbound does not read is
  said at `error` and fails the run, and the others are read all the same.
  No program of Unbound's runs.
- **Requests, never lost.** A path unit watches nothing while the unit it
  starts runs, and checks its paths again as that unit ends
  (systemd.path(5)). Each loader is therefore started while its request
  is there (`PathExists=`) and takes it before it reads anything: a
  request the fetcher makes while the loader runs is there as it ends, and
  starts it again. A path unit started by a file being written
  (`PathChanged=`), as the first build had it, missed a list fetched while
  Debian's firewall had the loader read the one before at boot, and the
  firewall dropped nothing by it until the next list changed (stage 3 at
  d03b39fa). The loaders are in the fetcher's group, `atomos-feeds`, which
  may make and remove files in `/run/atomos-feeds` alone
  (`RuntimeDirectoryMode=0770`), and write nothing else there
  (`ReadWritePaths=-/run/atomos-feeds`, left out until the fetcher's first
  run makes it).
- **The keyring's table** for it, `/etc/atomos/credentials.d/threats`, where
  a feed needs abuse.ch's key: the unit's credential `feeds_key` is the
  vault entry the feed's `key` names in the project's `threats`.
- **The resolver's zones and fragment**, through [`unbound`](unbound.md):
  `/etc/unbound/policies/passthru.atomos.ts13.de.rpz`, the names never
  refused; `allow-<n>.atomos.ts13.de.rpz`, one for each of the project's
  allowances that holds for a client of the machine, in the project's
  order; and
  `/etc/unbound/atomos.d/20-threats.conf`, which tags the clients an
  allowance is scoped to and names every zone in the order they are asked:
  the names never refused, the allowances, the versions' zone, the feeds,
  and last `absent.atomos.ts13.de` (its file beside the others'), which
  answers every name beneath them that none holds as absent -- each zone
  beside a zone forwarded at its name to the machine's resolvers, without
  which Unbound would resolve a name beneath it from the root's servers in
  the clear ([unbound](unbound.md#response-policy-zones), rootleak).
  The order of the three layers is stated once, in the protection itself
  (`atomos_config::threats::Layer::ORDER`): the resolver's fragment is
  written in it, and `atomos dns why` reads its verdict from the same rules,
  the first that holds a name for a client deciding it -- so the two never
  disagree. The versions' zone opens the feeds' layer, before every feed,
  so that no feed's list refuses what the machine says of its feeds.
- **Debian's OpenSSL** (`libssl3t64`), which the program is linked against,
  and **Debian's certificates** (`ca-certificates`), which it checks the
  feeds' servers against.

The program is one atomos ships, put into the image by the build -- beside
the `atomos` binary in a release, or in the directory `--programs` names
([the CLI](../../manual/src/reference/commands.md)).

The same program keeps the firewall's lists
([decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)),
below: [The firewall's sets](#the-firewalls-sets).

### The feeds

| Feed | What it lists | Fetched as | Terms | Fetched where |
| --- | --- | --- | --- | --- |
| abuse.ch Feodo Tracker | The addresses of botnets' command-and-control servers (`ipblocklist_recommended.txt`) | A list of addresses, written by atomos as its zone; refused in an answer | CC0 1.0, for any use (clause 3.4) | Named in the project's `threats`, as atomos recommends |
| abuse.ch URLhaus | Hosts that distribute malware, active or of the last 48 hours, the Tranco top million left out | abuse.ch's own zone, `rpz.txt`, kept unchanged | Not-for-profit use, or Spamhaus's licence, with abuse.ch's key | Named in the project's `threats` with its `key` |
| abuse.ch ThreatFox | Domains of command and control and payload delivery of the last six months | abuse.ch's own zone, `threatfox.rpz`, kept unchanged | Not-for-profit use, or Spamhaus's licence, with abuse.ch's key | Named in the project's `threats` with its `key` |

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
$INCLUDE /var/lib/atomos-feeds/urlhaus.published
canary.urlhaus.threats.atomos.ts13.de CNAME .
```

A project takes URLhaus and ThreatFox by naming each in its `threats` with
the vault entry abuse.ch's key is kept in ([the example](#example)).
Whether its use is not-for-profit, or covered by Spamhaus's licence, is
for whoever holds the key to answer, never for atomos: naming the feed
accepts its terms (Q-496). A free feed takes no key, and one written
beside it is refused; a keyed feed without one is refused with the terms
it is published under. abuse.ch signs none of its files: what
stands for a signature is HTTPS to abuse.ch's own hosts, checked against
the machine's certificates, and the checks below.

### The organisation's own collection (TAXII 2.1)

An organisation that keeps its own threat intelligence -- in MISP, OpenCTI
or any server of OASIS's TAXII 2.1 -- takes it into its machines' resolvers
and firewalls as one more feed (roadmap M5.175, the owner's answer to Q7 of
the security interfaces, 2026-12-22). No project has it unless it declares
it, by the collection's URL and the vault entry of an account of the
server's:

```text
threats:
  - feed: feodo  # abuse.ch Feodo Tracker, CC0: the addresses of botnets' command-and-control servers
  - collection: https://cti.example.org/taxii2/api1/collections/91a7b528-80eb-42ed-a74d-c6fbd5a26116/
    key: vault:cti   # <user>:<password>, an account of the TAXII server's
```

- **How it is asked.** TAXII 2.1 is HTTPS alone (section 1.6.4). The fetcher
  asks the collection's `objects/` for its indicators
  (`match[type]=indicator`), with TAXII's media type and HTTP Basic
  authentication, which every TAXII server supports (section 1.6.8.1);
  where the server says it has more, it asks page after page with the
  `next` it named, or, where it named none, after the moment the page's
  last object was added (`added_after`, from `X-TAXII-Date-Added-Last`,
  section 3.7) -- a moment that has to move on from page to page. A page
  weighs 8 MiB at the most, as it is read whole and its JSON takes several
  times that in the fetcher's 512 MiB; the pages together a thousand at the
  most, as many bytes as one version may weigh (64 MiB), and the five
  minutes one version may take. TAXII has no
  validators of a version, and objects a server deletes never appear in a
  poll of what was added since (sections 3.4.2, 5.7): so the collection is
  asked whole at every run, every quarter of an hour, and a version is
  what it holds at that moment.
- **What is taken.** An indicator of STIX 2.1, of the STIX pattern
  language, not revoked, valid at the moment -- `valid_from` reached,
  `valid_until` not (STIX 2.1, section 4.7) -- whose pattern is a single
  equality comparison of one object's `value`: `ipv4-addr` (an address,
  or a network in CIDR notation no wider than a `/12`), `ipv6-addr` (an
  address), `domain-name`, or `url` where it names its host alone -- no
  path beyond `/`, no query -- whose host is taken, the authority ending
  at a backslash as at a slash, as browsers read it. A resolver and a
  firewall refuse a host whole: a URL of one page of a shared host (a
  repository of a code forge's, a file of a cloud drive's) would refuse
  all of it, and is passed over as a value no feed may list. The
  grammar is OASIS's `STIXPattern.g4` narrowed to that one form: white
  space between any two tokens, the path's `value` written bare or as a
  string literal, parentheses around the observation or the comparison,
  eight deep at the most. A network wider than a `/12` is passed over:
  2^20 addresses is the reach a collection is reckoned at, and one wider
  indicator would have every version of it refused by the checks below.
- **What is not, and said.** Every other object is passed over whole,
  never half read -- `[domain-name:value = 'a' OR ipv4-addr:value = 'b']`
  is no list of two -- and counted with its reason, the first five ids
  named, on a line of the fetcher's journal: another version, a value no
  feed may list (a network of somebody's own, a top-level domain, a URL of
  more than its host), a network wider than one indicator may refuse, a
  malformed object at `warning`, what the organisation may mend; no
  indicator, another language (Snort, YARA, Sigma), another pattern (a
  file's hash, two comparisons), revoked, not valid yet or no more at
  `info` -- what a collection holds as a matter of course, said again
  every run, where a warning would be one nobody reads.
  OASIS's APT1 report, read as one page: four `/15`s and three domains
  taken, three MD5s and two certificates passed over as patterns, 64
  objects of other types.
- **The same checks as every feed.** A version's entries -- each name,
  address and network once -- are held to the feed's bounds: 10,000 usual,
  50,000 at the most, no more than twice the version kept, not half of a
  large one vanished at once -- the version kept counted by its entries
  still valid: `ends` in `<feed>.kept` keeps when its entries end, in 32
  groups at the most, each counted from its earliest end, so that
  indicators that end on schedule are no version that vanished (the review
  of 2026-12-23); its networks to 2^20 addresses usual, five
  times that at the most, no more than twice the version kept
  (`widened`, `overreaching`); an address the machine needs taken out and
  said; the names never refused, the collection's own server among them,
  asked first. A version refused, or a page that is no envelope, or
  credentials the server refuses (401), keeps the version before.
- **How long it is believed.** A week after it was last fetched, as Feodo
  Tracker's -- and never past the moment the last of its indicators ends,
  where every one names its end (`until` in `<feed>.kept`). Past it, the
  version is withdrawn and the zone refuses its canary alone, until the
  server answers again. An indicator that ends before the others is left
  out of the next version, a quarter of an hour later at the latest; while
  the server cannot be reached, the version is kept whole, as every feed's
  is -- refusing a little past an indicator's end rather than dropping
  what is still valid with it (fail open). The first indicator's end
  bounding the whole version had withdrawn all of it with the one that
  ended first (the self-review of 2026-12-23).
- **Where it goes.** atomos writes the zone (`collection.threats.atomos.ts13.de`,
  after the catalogue's) -- the names exactly, the addresses and networks
  in answers -- and the firewall's set `blocked.collection` of the IPv4
  addresses and networks, on a machine that forwards. `atomos dns why`
  names the collection by its id and its API root.
- **One collection a project.** Its zone, its set and its claims are the
  collection's; an organisation composes what its machines enforce on its
  server (an OpenCTI collection is a filter, a MISP one a selection).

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
- **A failure of its own is not retried.** Exit 1 -- settings that do not
  read, a resolver that could not be told -- leaves the unit failed, as it
  should; 2 is the usage status alone, for a command line its tree
  refuses, which no unit gives. A count that cannot be kept is said at `error`, and the run is not
  started again: without a count it would retry without end.
- **The boot does not wait, and nothing failed to start.** The fetcher is
  a batch run (`Kind::Batch`, `Type=exec`): up once its program was
  executed, so its start job is done before the run ends; and, as a run
  that ends by itself, its unit names it no journal's stream
  (`UnsetEnvironment=JOURNAL_STREAM`), so that its last lines keep their
  unit ([systemd-unit](systemd-unit.md), decision 0256 as amended
  2026-12-26). A oneshot's start is its run: a backoff would either
  hold its start job, and whatever is ordered after it, for a quarter of an
  hour (`RestartMode=direct`) or fail its start at the console at every try, for the world's state --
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
observes, and one whose name a feed lists fails until the project's
`allowances` lets the name through with its reason --, the default time servers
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
logged. They live in the machine's journal, which keeps an entry for the
security evidence's period of the project's `retention` (decision 0160), and
nothing across a reboot on a machine with no pool. Nothing else collects them. They are personal detail
(decision 0160), to be kept for that class's shorter period once they are
kept apart from the journal (roadmap M7.69); until then they share the
journal's.

In Germany, a facility that records which device asked for which name is
one "suitable to monitor the behaviour or performance of employees"
(§87(1) no. 6 BetrVG): where a works council exists, it co-determines the
protection's introduction on a company's network, as it does a category
filter's. This is information, not legal advice.

## The firewall's sets

A machine one of whose `firewall.routes` crosses it -- one that forwards for
others -- drops what Feodo Tracker and Spamhaus DROP list, both ways, in its
firewall; and a public service with `countries` is narrowed to them by
DB-IP's database
([decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md);
the manual's
[IP reputation and countries](../../manual/src/concepts/ip-reputation-and-countries.md)).
One fetcher keeps every list, the resolver's and the firewall's: Feodo
Tracker is fetched once for both.

| Feed | Word | Address | Asked | Believed | Bounds | Terms |
| --- | --- | --- | --- | --- | --- | --- |
| Spamhaus DROP | `drop` | `https://www.spamhaus.org/drop/drop.txt` | daily at most | 7 days | 2,000 usual, 10,000 at most; no network shorter than a `/8`; in addresses twice the kept version's or 2^24, a first version's too, and 83,886,080 (five times 2^24) whatever came before | Spamhaus's DROP Fair Use Policy: free of charge, revocable, Spamhaus not named in commercial material; a product credits The Spamhaus Project and keeps the list's date and copyright with it |
| DB-IP IP to Country Lite | `countries` | `https://download.db-ip.com/free/dbip-country-lite-<month>.csv.gz`, this month's, else last month's | daily | 92 days, then the image's floor | 400,000 ranges usual, 2,000,000 at most; 128 MiB unpacked; no range of a country wider than four `/8`s; a country a service names located; no set of countries losing more than a quarter of its addresses, or holding more than twice them (twice a `/16` at least), against the version kept and the image's floor | CC BY 4.0: "IP Geolocation by DB-IP", <https://db-ip.com> |

Spamhaus merged EDROP into DROP in April 2024: one list, kept as Spamhaus
published it. DB-IP publishes each month's file on its first day; until
then this month's address answers 404, and last month's is asked.

A version that lists an address the machine needs -- one of the settings'
`needed`, or what a name it never refuses resolved to when the fetcher
last asked, kept in `/var/lib/atomos-feeds/resolved`, at most 32 for
each name -- is said at `warning` and kept: the address is taken out of
what the resolver and the firewall are loaded with, and the rest holds.

The loader holds every list to the bounds again that it can measure by
what it trusts: the most entries and addresses a feed ever lists, a single
address for each of Feodo Tracker's entries, each set of countries against
the image's floor (one that shrank or opened past its bounds is loaded
from the floor, said at `error`), and the addresses resolved at most 32 for
each name never refused; every file it reads is read within a bound of its
weight. The bounds against the version kept before are the fetcher's
alone: a measure the loader kept itself would move with every load the
fetcher starts, and part from the fetcher's at a missed load.

What the build writes for it, beside the fetcher's:

- **The settings' lines** `blocked <feed>` and `countries <codes>`, for the
  loader; the fetcher reads them to check that it fetches what is loaded.
- **The loader**, `atomos-feeds-sets.service`: its own account,
  `atomos-feeds-sets`, with `CAP_NET_ADMIN` and `AF_NETLINK` alone, in the
  machine's network namespace; `atomos-feeds load` reads each kept list
  again, holds it to its feed's bounds, takes every needed address out of
  it, adds the feed's canary (`192.0.2.1` Feodo Tracker, `192.0.2.4`
  DROP), and writes `/run/atomos-feeds-sets/sets.nft` -- a `flush set`
  and `add element` lines for every set, one transaction, 2^18 prefixes a
  set at most -- which the unit then loads with `nft -f`; then
  `atomos-feeds settle` forgets the connections the kernel tracks to or
  from a network of a feed's set, over `ctnetlink`, and puts what each set
  holds where the monitoring reads it -- each run beginning with
  `atomos-feeds take listed`. Started by
  `atomos-feeds-sets.path` while the fetcher's request
  `/run/atomos-feeds/listed` is there, pulled in by Debian's `nftables.service`
  each time it starts, and restarted by
  `nftables.service.d/20-atomos-feeds-sets.conf` each time it reloads --
  both load the ruleset, which empties the sets.
- **The floor of DB-IP's database**, where a service is narrowed to
  countries: the month the build fetched and the project's lock list pins
  by SHA-256, as published, `/usr/share/atomos-feeds/countries.gz`; what is
  known of it beside it, `countries.kept`, its `fetched` the first second
  of the month the pinned address names; and the credits of the lists the
  machine uses -- DB-IP's attribution, Spamhaus's credit -- in
  `/usr/share/atomos-feeds/ATTRIBUTION`, which a machine that drops by a
  list and narrows nothing carries too. And the transaction that fills
  each set of countries from it, `countries.nft`, written by the build
  with the loader's own functions and included by the firewall's ruleset
  after its table: every start and every reload of the ruleset narrows by
  the floor before the loader runs. The build refuses a month that
  locates no range in a country a service names, or would fill a set
  with more than 2^18 prefixes.
- **Debian's zlib** (`zlib1g`), which unpacks DB-IP's database.
- **The firewall's sets, counters and rules**, through
  [`firewall`](firewall.md): `blocked.<feed>` empty until the loader
  fills it, `countries.<codes>` filled from the floor in the ruleset's own
  transaction, and filled again by the loader.

A feed fails open: one with no version believed leaves its set empty. A
set of countries falls to the floor and is never opened: where no
version fetched is believed, it is loaded from the database the image
carries, said at `notice`, or at `warning` once the floor is older than
92 days; where no table can be loaded at all -- an image that is broken
-- the set is left out of the transaction and keeps the floor the
ruleset filled it with, or the version loaded last, said at `error`. The
loader says each, and ends well.

What the floor costs, on DB-IP's database of December 2026: the fifteen
countries of the largest networks, the biggest selection a project
realistically narrows to, 176,827 prefixes and a `countries.nft` of
2,969,036 bytes, which the ruleset loads in 0.83 to 0.89 s (5.7 s at
boot, the network waiting on it) on the gateway's QEMU scenario; the
European Union's 27, 97,508 prefixes and 1,646,665 bytes; Germany,
Austria and Switzerland, 38,272 prefixes and 646,072 bytes
([decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)).

### Metrics for monitoring

Every drop is counted in `inet atomos` by a named counter, which
`nft list counters table inet atomos` prints and the monitoring of roadmap
M7 reads; no monitoring stack exists yet, so the panels are recorded here
for it to derive from the configuration:

| Counter | Counts | Panel for M7 |
| --- | --- | --- |
| `dropped.<feed>` | packets and bytes a client sent to a listed address | Connections stopped per feed, per hour, beside the logged clients (`atomos-blocked <feed>:` in the journal): which device calls a botnet's controller |
| `refused.<feed>` | packets and bytes a listed address sent through the machine, to a client (forward chain) | Unsolicited traffic from listed networks to the clients, per feed |
| `repelled.<feed>` | packets and bytes a listed address sent to the machine itself (input chain) | Unsolicited traffic from listed networks to the gateway, per feed |
| `narrowed.<service>` | packets from outside a service's countries, and over IPv6 | Share of a public service's traffic dropped by country, per service |

And each set says what it holds, once `nft` committed it, by
`io.systemd.Metrics` ([decision 0324](../decisions/0324-io-systemd-metrics-the-one-way-metrics-are-read.md),
roadmap M7.2): `atomos-feeds load` keeps the figures as a record in
`/run/atomos-feeds-sets/metrics`, and the sets' provider -- `atomos-feeds
metrics`, an instance for each reading at
`/run/systemd/report/de.ts13.atomos.FeedsSets`, as the feeds' account, seeing
that directory of `/run` alone -- answers them to `atomos-node`, which
ships them to the project's receiver ([telemetry](telemetry.md)). Each
family is by the field `set`:

| Family | Type | Says | Panel for M7 |
| --- | --- | --- | --- |
| `de.ts13.atomos.FeedsSets.Elements` | gauge | the prefixes the set is loaded with | Size of each list over time; a list emptied stands out |
| `de.ts13.atomos.FeedsSets.Addresses` | gauge | the addresses it holds | Reach of each list, and of each set of countries |
| `de.ts13.atomos.FeedsSets.VersionTimestamp` | gauge | when its version was last confirmed by its publisher, or made by the build, in seconds since 1970 | Age of each list's belief (`time() -` it), against its feed's 7 or 92 days |
| `de.ts13.atomos.FeedsSets.LoadedTimestamp` | gauge | when it was last loaded, in seconds since 1970 | Whether the loader runs |
| `de.ts13.atomos.FeedsSets.Source` | string: `believed`, `floor`, `open` or `unchanged` | what it was loaded from; a set left `unchanged` says nothing else | A feed failed open (`open`), a set on the image's floor (`floor`), or one no table could be loaded into (`unchanged`): the alert the journal alone said before |

Nothing of it exists on a machine that loads no set. And from the
fetcher's and the loader's journal: what each run fetched, refused and
kept.

## Parameters

| Field | Kind | Default | Says |
| --- | --- | --- | --- |
| `threats` (project) | list of feeds | refused where a machine takes one (`choice-not-written`) | The feeds the project's machines take, each by its word, `feed`, and a keyed one with its `key`, a vault reference: naming a feed accepts its terms (decision 0100) |
| `allowances` (project) | list | none | Names every machine of the project lets through all the same |
| `allowances.name` (project) | DNS name | required | The name, with every name below it |
| `allowances.because` (project) | text | required | Why it is safe, said wherever it is let through |
| `allowances.networks` (project) | network names | none | The project's networks whose clients it is let through for |
| `allowances.machines` (project) | machine names | none | The machines it is let through on, a router pair by its pair's name; every machine where none is written |
| `services.countries` | ISO 3166 codes | none, the whole internet | The countries a public service is reached from, over the network the internet reaches into |

An allowance without networks is let through for every client. One is never
scoped to a part of a network -- an address or a hardware address any of its
clients may take -- but to a network alone: a class of devices that needs a
name let through, as printers need their vendor's, is a network of its own
(the owner's decision of 2026-12-16). An allowance scoped to networks holds
on the machines that serve one of them, for those of them each serves. The
full reference is
[docs/schema/reference](../schema/reference/atomos.project.yaml).

## Prerequisites

[`unbound`](unbound.md), whose configuration the zones are held to;
[`account`](account.md), for the fetcher's account; [`apt`](apt.md);
[`systemd-unit`](systemd-unit.md); the keyring, where a feed needs a key.

## Declared ports

None: the fetcher makes outbound HTTPS requests and answers nothing.

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-feeds`](../rights/atomos-feeds.md),
[`atomos-feeds-load`](../rights/atomos-feeds-load.md),
[`atomos-feeds-sets`](../rights/atomos-feeds-sets.md).

The units are written through the unit module, under its baseline. The
firewall's loader scores 1.7
(`hardening:confined/atomos-feeds-sets.service`). The
fetcher scores 1.6 in `systemd-analyze security`
(`hardening:confined/atomos-feeds.service`); the loader 1.0. Each is held
under the ceiling its unit says (`X-AtomosExposure=`). Neither is claimed running: each runs once and ends. The fetcher has
the internet and nothing else, writes its state directory alone, and reads
abuse.ch's key from its credentials; the loader has Unbound's control socket
and no network at all, and no address family but the local one. Where
AppArmor profiles are loaded (roadmap M4.9), Debian's profile for Unbound
needs `/var/lib/atomos-feeds/* r` beside what it allows.

## Cut to atomos

- Unbound's own `url:` in an `rpz:` clause is not used: the resolver would
  fetch over plain HTTP itself, check nothing and keep nothing when a
  version is broken.
- abuse.ch's URLhaus and ThreatFox are taken as abuse.ch publishes them,
  never converted, and only where the project names each with its key --
  whose terms its holder answers for (Q-496). No advertising, tracking or
  other category list is in the catalogue yet: each is to be an opt-in
  category (Q-569, roadmap M5.54).
- There is no off switch: a project that takes no feed leaves them out of
  its `threats`, a weakening it acknowledges (`threat-feed-left-out`).

## Tests

- **Unit and property**: `atomos-feeds`'s readers, bounds, withdrawal,
  conditional fetches, waits and runs, each failure said, a publisher not
  reached told apart from one that answered and retried four times and
  alone (`cargo test -p atomos-feeds`); the backoff's directives, read
  by systemd in the unit-shape oracle (`crates/atomos-modules/tests/systemd.rs`);
  the project's collection read page by page from a loopback TAXII 2.1
  server of the testkit's (`Published::collection`) serving OASIS's own
  threat reports, its credentials and media type asked, a bad update and
  refused credentials keeping the version before, an indicator's end
  ending the version's belief; the reader held to OASIS's examples
  (`src/stix.rs`); the configuration's feeds, names never
  refused, the project's allowances on each machine, the feeds left out,
  refusals and claims, and the guard that every host atomos's code reaches
  is never refused (`crates/atomos-config/tests/threats.rs`).
- **Golden and module**: what the build writes
  (`crates/atomos-modules/tests/threats.rs`).
- **Oracle**: the pinned Unbound, started on what the build wrote, refuses a
  listed name with NXDOMAIN and authority, an answer naming a listed
  address with NXDOMAIN, answers a name never refused that a feed lists --
  by its name and by its address -- as if nothing listed it, lets an
  allowance through for its clients alone, reads a provider's zone through
  atomos's, answers the versions' TXT, logs each refusal, reads a
  changed zone again, and refuses a client of no network it serves with the
  reason in the answer, Extended DNS Error 18 -- and, told `ede: no`, without
  it (`unbound_refuses_what_a_feed_lists_and_lets_through_what_is_allowed`).
  A feed's refusal carries no such reason: Unbound 1.26 has none for a
  response policy's answer under the action atomos writes ([measurement
  0374](../measurements/0374-extended-dns-errors-from-unbound-to-chromium.md),
  roadmap M5.199);
  `systemd-analyze security` scores both units at the ceiling each says
  (the [unit module](systemd-unit.md#the-exposure-each-unit-says)).
- **Fuzz**: `read_threat_feeds` -- a provider's zone, a list of addresses,
  a `Retry-After`, the settings and what is kept; `read_threat_collection`
  -- a page of the project's collection, a pattern's comparison, the
  collection's URL; `read_networks` -- the
  DROP list, covered, its resolvers taken out, written as the transaction;
  `read_country_table` -- DB-IP's database, packed and unpacked.
- **Firewall oracle**: the ruleset and a transaction the loader would
  write loaded into the kernel's nftables in network namespaces of the
  test's own: a client's connection to a listed address dropped and
  counted, an unlisted one answered, a listed address refused at the
  router's service, a transaction that fails at its end changing nothing,
  and a service narrowed to countries answering inside them alone -- and,
  before a database is loaded, everybody
  (`crates/atomos-modules/tests/reputation.rs`).
- **Scenario and fault**: the gateway tested beside the prober, every
  claim broken and mended, whose world serves Feodo Tracker's and DROP's
  lists, in two tests run beside each other, each of its own gateway. The
  feeds: the canary refused, an allowed name answered, the versions' TXT
  answered, and a page narrowed to the fifteen countries of the largest
  networks by the database the image carries refused to the prober, which
  stands at an address no country holds, and answered once the set is the
  whole internet's -- the ruleset loading the floor's 176,827 prefixes
  alone, as at a start or a reload, three times within systemd's 90 s, each
  load's time said on the console
  (`a_router_refuses_what_its_threat_feed_lists`). The operator's tests of
  steps, each in a world of its own: a listed answer refused and logged, a
  clock's address that a version lists taken out of it -- said, out of the
  firewall's set, the clock still answered -- a version that would empty a
  large zone refused, and a fetch that fails keeping the version before and
  the set as it was -- each a test of its own
  (`a_router_keeps_the_version_before_where_its_threat_feed_fails` and the
  seven beside it in `crates/atomos-cli/tests/qemu.rs`).
- **Claims of the firewall**: `firewall:blocked/<feed>` (the feed's
  canary in its set), `firewall:blocked/<feed>/dropped` (the forward
  chain's rule, by its counter), `firewall:countries/<service>` (filled
  from a database believed or the image's floor: narrower than the
  internet), `firewall:countries/<service>/floor` (the ruleset loaded
  alone in a network namespace of the claim's own fills the set from the
  floor, never the whole internet; broken by the declaration before the
  floor bound over `countries.nft`),
  `firewall:countries/<service>/narrowed` (the early chain's
  rule, by its counter), `services:narrowed/<service>/<network>/tcp/<port>`
  (the prober refused where the internet reaches in; the SYN proxy, the
  window scale, the bogons, a forged source and the scan of open ports are
  asked of no port narrowed to countries,
  whose rule drops the prober before them), `firewall:sets/request_taken`
  (no request of the fetcher's left once the machine settled; broken by
  one made while the path unit is stopped, mended by starting it, which
  starts the loader for a request already there), and `firewall:blocked/off`
  where the project turned it off. The world serves pages as text and no
  version of DB-IP's gzip -- its host answers 404, so that the fetcher
  reached it and does not retry it -- and the countries' claims hold by the
  floor.
- **Claims**: `dns:threats/<feed>` (its canary refused and the refusal
  logged), `dns:threats/<feed>/version`, `dns:threats/fetched/<feed>`,
  `dns:threats/allows/<name>`, `dns:threats/request_taken` (as the
  firewall's), and the two units' ceilings; where the
  project turns the protection off, `dns:threats/off` alone (no file of the
  resolver's configuration opens a response policy zone). And wherever the
  fetcher runs -- for the resolver, the firewall's sets or a service's
  countries alone -- `dns:threats/retried` (its backoff, as systemd loaded
  its unit, from what makes it run; broken by a drop-in that takes the
  status away).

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

## Example

A gateway of a company whose project takes the free feeds atomos
recommends, `feodo` and `drop`.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:11.0
    tagged: false
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

A project whose use abuse.ch's terms allow -- a club's not-for-profit
use, or a company's under Spamhaus's licence -- names the keyed feeds in
its `threats`, each with its key from the vault, to fetch URLhaus and
ThreatFox beside the free feeds. Each line is the one `atomos validate`
proposes for its feed, the comment its terms:

```text
threats:
  - feed: feodo  # abuse.ch Feodo Tracker, CC0: the addresses of botnets' command-and-control servers
  - feed: drop  # Spamhaus DROP, free of charge, credit to Spamhaus: the netblocks hijacked or leased by spam and cybercrime operations
  - feed: urlhaus  # abuse.ch URLhaus, not-for-profit use, or Spamhaus's licence: the hosts that serve malware
    key: vault:abuse-ch
  - feed: threatfox  # abuse.ch ThreatFox, not-for-profit use, or Spamhaus's licence: the domains of malware's command and control and delivery
    key: vault:abuse-ch
```

A vendor's name a feed listed by mistake, let through for the clients of
the private network on every machine of the project that serves it, is
written in the project's file:

```text
allowances:
  - name: files.vendor.example.net
    because: the printers' firmware, which a feed listed by mistake
    networks: [private]
```

## See also

- [Decision 0089](../decisions/0089-dns-threat-feeds.md)
- [`unbound`](unbound.md)
- [`threat-feed-left-out`](../warnings/threat-feed-left-out.md)
- [Decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)
- [IP reputation and countries](../../manual/src/concepts/ip-reputation-and-countries.md)
- [DNS threat protection](../../manual/src/concepts/dns-threat-protection.md)
