# 0092 -- IP reputation sets and country narrowing in the firewall

**Date:** 2026-12-15 · **Status:** superseded in part; accepted 2026-12-15,
by the owner's voice (IP reputation lists from reliable sources wanted;
geo-IP as an additional factor and never the whole of the security; every
list self-maintaining; every feature with its metrics for the central
Grafana); built 2026-12-15 on `feat/ip-reputation`, its review round the
same day (the floor of countries, the bounds in addresses, the connections
forgotten, the reload, the per-set gauges, the crate renamed `atomos-feeds`,
the coordinator's answers); hardened 2026-12-16 after the security review (a
first version and every version bounded in addresses, the loader measuring
again what it can trust, ranges of a country and sets of countries bounded
in growth, the addresses resolved bounded per name); the countries' window
closed 2026-12-16 by the coordinator's answer to the hardening report (each
set of countries declared and filled from the floor in the ruleset's own
transaction, never `0.0.0.0/0`; the loader's last resort leaving a set
unchanged); the virtual-machine scenario waiting for stage 3 · **Research:**
atomos-coordination `research/gateway-security.md` §3 (G3) · **Paragraphs:**
§3, §5, §6a, §12, §12b · **Superseded in part by:**
[0125](0125-atomos-syscall.md) · **Amended by:**
[0309](0309-the-ruleset-proved-from-its-text.md);
[0324](0324-io-systemd-metrics-the-one-way-metrics-are-read.md), 2026-12-23
(the sets' metrics a provider of `io.systemd.Metrics`)

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

> **Amended 2026-12-23** by [decision
> 0309](0309-the-ruleset-proved-from-its-text.md) (the owner's A-8 (a) of
> 2026-12-18; roadmap M21.24): the feeds' screen of the input chain drops a
> listed address's new conversation to the machine everywhere but on the
> administrators' way in -- SSH on a network `ssh.reachable_from` names and
> the WireGuard access into one -- which no set the machine fills itself
> may cut. The proof before the version found the screen able to lock the
> administrators out on its first run.

## Context

Decision 0089 put security lists into the resolver. A client that does not
ask the resolver -- an address written literally, a resolver of its own,
DNS over HTTPS, malware that carries its controller's address -- passes
it. The firewall of a machine that forwards for others sees every such
connection, and is the one place a list of addresses holds for all of
them. Two lists are maintained for exactly that and free for any use:
abuse.ch's Feodo Tracker (CC0), the addresses of botnets' command-and-
control servers, which the resolver already fetches; and Spamhaus's DROP
list, the netblocks hijacked or leased to spam and cybercrime operations --
"Don't Route Or Peer". Spamhaus merged EDROP into DROP in April 2024 and
serves both at `drop.txt` (1,752 networks, 15,117,824 addresses, on 15
December 2026).

Spamhaus's terms, read 2026-12-15 -- the DROP page and the DROP Fair Use
Policy (`https://www.spamhaus.org/blocklists/drop-fair-use-policy/`):

- "The DROP Lists are provided to you free of charge subject to these
  Terms" (clause 2.1); the page: "The DROP list is free for any use".
- "We do ask, when used in a product, credit must be given to Spamhaus
  Project, and the date and © text should remain with the file and data."
- "You may under no circumstances use or permit any third party to use
  the 'Spamhaus' name ... in your marketing, promotional or any other
  commercial materials" (3.2); the right may be revoked "for any reason"
  (3.3).
- "The DROP list data should not be downloaded from our website more
  than once per day", beside "Please DO NOT auto-fetch the DROP list more
  than once per hour!"; and "They should not be imported into your
  networks filters without subsequent reviews" (4.2).

No clause forbids a commercial product: DROP stays on by default for every
`use`, and is not made opt-in as abuse.ch's feeds are.

A public service of a small company is often reached by people in one or
three countries alone. Narrowing it to them removes most of the
internet's scanning from its log and its attack surface; it proves
nothing about who connects -- a VPN or a rented server in the country
passes -- and so it is an additional factor, never the protection.
DB-IP's IP to Country Lite database is CC BY 4.0, monthly, complete
(711,000 ranges, IPv4 first), fetched without an account; MaxMind's
needs an account and its licence forbids redistribution; IPinfo Lite
needs a token and is CC BY-SA 4.0.

## Decision

**The firewall of every machine that forwards for others drops what Feodo
Tracker and Spamhaus DROP list, both ways, and logs it; a public service
may be narrowed to countries by DB-IP's database. One fetcher keeps every
list (decision 0089's `atomos-feeds`), a loader of its own fills the
firewall's sets in one transaction, and every list fails open.**

- **Where it holds.** A machine one of whose `firewall.routes` crosses it
  -- one that forwards for others -- drops by both feeds, whatever its
  project's `use`: both are free for commercial use. The project alone
  turns it off, `firewall.threat_protection: false` in
  `atomos.project.yaml`, as decision 0089's switch: the warning
  `firewall-threat-protection-off` is a build error on every machine it
  applies to until the project's `acknowledge` names it with the reason.
- **What is dropped.** In the forward chain, after what is tracked
  already: a new connection to a listed address, logged at most ten a
  second (`atomos-blocked <feed>:`, with the client's address) and
  counted (`dropped.<feed>`); a new connection from a listed address,
  counted (`refused.<feed>`); and, in the input chain beside the bogons,
  a new conversation from one to the machine itself, counted apart
  (`repelled.<feed>`).
- **A connection already tracked is cut** when a list comes to name one of
  its ends: once `nft` committed the sets, `atomos-feeds settle` dumps the
  kernel's connection tracker over `ctnetlink` and deletes each IPv4 entry
  whose original sender or receiver a feed's set holds, naming it by the
  original tuple the dump gave -- no program started, the unit's
  `CAP_NET_ADMIN` alone. Every entry a set holds, not only those of the
  networks newly added: the sets stopped the others from being made, so
  the two are the same, and nothing of what was loaded before has to be
  remembered, which a reload of the ruleset would leave wrong. With flow
  offload (F23) the ruleset no longer sees such a connection at all; the
  tracker's entry is the one place to cut it.
- **The sets.** `inet atomos` declares `blocked.<feed>` -- an IPv4
  interval set, empty -- for each feed, and `countries.<codes>` for each
  set of countries a service is narrowed to, empty too and filled from
  the image's floor in the same transaction: the build writes the floor's
  sets as the loader would load them (`atomos_feeds::floor::sets`, the
  loader's own `sets::transaction`) to
  `/usr/share/atomos-feeds/countries.nft`, and the ruleset includes that
  file after its table -- so that `nft -f /etc/nftables.conf`, at every
  start and every reload of `nftables.service`, declares each set and
  fills it from the floor at once, and a narrowed service is never
  reached from the whole internet, not even for the moment before the
  loader runs. A file that is missing fails the whole ruleset, and with it
  the network (measurement 0043): closed, never open. Both feeds list
  IPv4 alone, and so does DB-IP's narrowing here: an IPv6 connection is
  neither dropped nor narrowed by them.
- **Fetched as decision 0089 fetches**, by the same program, account and
  timer: conditional requests, `Retry-After`, each version checked whole
  and the last good one kept. DROP is asked at most once a day -- the
  stricter of Spamhaus's two sentences -- and believed seven days; it is
  kept as Spamhaus published it, its date and copyright line with it, as
  the terms ask of a product. Its bounds are 2,000 networks usual and
  10,000 at most, no network shorter than a `/8`, no address the internet
  does not route -- and, in addresses, no more than twice those of the
  version kept or 2^24 (its 15,117,824 of December 2026, rounded up),
  whichever is more, a first version measured from 2^24 as well: a version
  of the same count whose `/24`s became `/8`s is refused (`Widened`), and
  so is a first one made of them. Whatever came before, a version holds at
  most five times 2^24, 83,886,080 addresses (`Feed::most_reach`,
  `Overreaching`), as it lists at most five times its usual count: a
  version that widens twofold each day reaches that bound and no further.
  Feodo Tracker's list is of single addresses alone. DB-IP's database is
  asked once a day, for this month's file and, before it is published on
  the first, last month's; unpacked from gzip into at most 128 MiB;
  believed 92 days; its
  bounds 400,000 ranges usual, 2,000,000 at most; no range of a country
  -- its neighbours of the same country joined to it -- wider than 2^26,
  four `/8`s (`countries::WIDEST`): the widest in December 2026,
  28.0.0.0 to 30.255.255.255 in the United States, holds three, and only
  `ZZ`, where DB-IP knows no country and no service can be narrowed to,
  is wider (224.0.0.0/3). "No prefix shorter than a `/8`", as DROP is
  held to, would refuse DB-IP's real database for that range of the
  Department of Defense. Refused where it locates nothing in a country a
  service is narrowed to, and where any set of countries a service is
  narrowed to would lose more than a quarter of its addresses (`Shrunk`)
  or hold more than twice them, or twice a `/16`'s where that is more
  (`Opened`), against the version kept where one is believed and against
  the image's floor: a garbled month that moves a country's largest
  provider elsewhere would shut its customers out, and one that locates
  the internet in a country would open what is narrowed to it. Measured
  against the floor as well, a set drifts no further from the database the
  image was built with than one month may move it, and the fetcher keeps
  no version the loader would refuse.
- **What the machine needs is never dropped, and refuses no version.**
  The build derives every address of the internet's the machine reaches
  by its address (`atomos_config::threats::needed`): the resolvers it asks
  upstream, the servers its clock is kept from, the other end of each site
  link, its backup hub and the machines it pulls as one, the address it
  takes its updates from, the server that keeps its domain, the page its
  kiosk shows -- each with what it is, in the settings' `needed` lines.
  Each fetch resolves the names the machine never refuses (decision
  0089's, with each site link's other end among them) and keeps what they
  resolve to for the loader (`/var/lib/atomos-feeds/resolved`), the first
  32 addresses of each name (`settings::ADDRESSES_PER_NAME`), more said at
  `warning`. A version
  that lists one of them is said at `warning` and kept: the address is
  taken out of the resolver's zone of a feed of addresses, and the loader
  takes every needed address, the settings' and the resolved, out of
  every set (`networks::excluding`). Refusing the version instead -- as
  the first build did -- kept the version before it loaded, so that a name
  resolving into a network DROP lists left the machine on a list a week
  old.
- **The loader trusts nothing the fetcher kept.** `atomos-feeds-sets`,
  an account of its own with `CAP_NET_ADMIN` and netlink alone, in the
  machine's network namespace with no socket a packet leaves by, runs
  `atomos-feeds load`: it reads each file the fetcher kept within a bound
  of its weight, each kept list again with the reader of its kind, holds
  it to every bound it can measure by what it trusts -- the most entries
  and the most addresses its feed ever lists, a single address for each
  entry of Feodo Tracker's, and each set of countries against the image's
  floor, a set that shrank or opened past its bounds loaded from the floor
  -- takes every needed address out of it, at most 32 for each name never
  refused, adds the feed's canary (`192.0.2.<n>`, TEST-NET-1, which no
  machine is), covers it with the fewest prefixes, and writes one `nft`
  transaction -- `flush set` and `add element` for every set -- which the
  unit's `nft -f` loads atomically: a transaction that fails changes
  nothing. The fetcher's bounds against the version before it are not
  measured again: that version is the fetcher's own, and a measure the
  loader kept of its own would move by the factor with every load -- which
  the fetcher starts, by the file it writes -- and part from the fetcher's
  at a load missed or a reboot, emptying a set the fetcher rightly kept.
  The bound no history moves, `Feed::most_reach`, is what the loader holds
  every list to. A set holds at most 2^18 prefixes (`loading::MOST`): the
  fifteen countries of the largest networks make 187,000 together, and
  `nft` built a batch of 168,000 in 121 MB of the unit's 512; a feed's set
  that the needed addresses split past it drops nothing, said. A path
  unit starts it while the fetcher's request is there
  (`PathExists=/run/atomos-feeds/listed`), and its first step takes the
  request away (`atomos-feeds take listed`): systemd watches no path of a
  path unit while the unit it starts runs and checks them again as it
  ends, so a list fetched during a load starts the next one. Started by a
  file being written (`PathChanged=`), as first built, such a list stayed
  unloaded until the next one (stage 3 at d03b39fa, 2026-12-16). The
  loader is in the fetcher's group, whose runtime directory alone it may
  write (`RuntimeDirectoryMode=0770`). Debian's
  `nftables.service` pulls it in at every start of the ruleset, and a
  drop-in of that unit restarts it after every reload
  (`ExecReload=/usr/bin/systemctl --no-block restart
  atomos-feeds-sets.service`, `nftables.service.d/20-atomos-feeds-sets.conf`),
  as a reload loads the ruleset again and empties the sets. systemd's
  `ReloadPropagatedFrom=` reaches an active unit alone, and a oneshot that
  stayed active (`RemainAfterExit=`) would no longer be started again by
  its path unit: the drop-in is the one mechanism that serves both.
- **A feed fails open; a set of countries falls to the image's floor,
  and is never opened.**
  The owner's line is never a block that is wrong. A feed with no version
  believed leaves its set empty, said at `error`. A set of countries is
  never opened for want of data: the build fetches DB-IP's monthly file,
  pins it by SHA-256 in the project's lock list as every build input is
  pinned -- so that a build from the lock list is the same image -- and
  installs it as published in `/usr/share/atomos-feeds/countries.gz`, with
  what is known of it beside it -- `fetched` and `since` the first second,
  UTC, of the month the pinned address names, the day DB-IP published it:
  the build's `SOURCE_DATE_EPOCH` is the Debian archive's date, which moves
  with the archive and says nothing of how old the database is -- and the
  credits DB-IP's licence and Spamhaus's policy ask in
  `/usr/share/atomos-feeds/ATTRIBUTION`. The lock list holds it as
  `download dbip-country-lite <url> <sha256> <size> <image>...`; the engine
  pins every download a module's step names (`Step::downloading`) before
  any step is keyed, fetching this month's file, else last month's, where
  the lock list pins none, and `--locked` refuses one it does not pin. Where no
  version fetched is believed, the loader loads the sets of countries from
  it and says so -- at `notice` within the 92 days a version is believed,
  at `warning` past them, the floor kept until one is fetched. The fetcher
  replaces it at runtime as each month is published, the last good kept.
  The build refuses a floor that does not read, that locates no range in
  a country a service names -- the fetcher refuses such a version too --
  or that would fill a set with more than 2^18 prefixes, so that what the
  ruleset loads is what the loader would. Where the loader can load no
  table into a set of countries all the same -- the floor unreadable at
  runtime, an image that is broken -- it leaves the set out of its
  transaction, said at `error`: the set keeps the floor the ruleset
  filled it with, or the version loaded last, and the monitoring is told
  `unchanged`. The first build held the whole of IPv4 there, and declared
  every set of countries so until the loader ran; the coordinator closed
  that window on 2026-12-16. The loader ends well all the same, so that
  an outage at a publisher does not hold an update's first boot back.
- **What the floor costs, measured** on DB-IP's database of December
  2026 (366,769 ranges of 246 countries, merged as the reader merges
  them), by the build's own `floor::sets`: the biggest selection a
  project realistically narrows to, the fifteen countries of the largest
  networks (US, CA, GB, DE, FR, NL, JP, RU, AU, IN, HK, BR, SG, ES, PL),
  makes 176,827 prefixes and a file of 2,969,036 bytes; the European
  Union's 27, 97,508 prefixes and 1,646,665 bytes; Germany, Austria and
  Switzerland, 38,272 prefixes and 646,072 bytes. Every country at once
  covers almost the whole of IPv4 and makes 3,489 bytes. The ruleset
  itself grows by the one `include` line; the image by the file, on its
  compressed system. The load time is measured where the ruleset is
  loaded, as root: an unprivileged user namespace cannot -- `nft` raises
  its netlink socket's send buffer past `net.core.wmem_max` (212,992
  bytes here) only with `CAP_NET_ADMIN` in the initial namespace, and
  refuses a batch of DACH's size without it -- so the gateway's QEMU
  scenario narrows its page to the fifteen countries and loads the
  ruleset alone three times in a network namespace of its own: 830, 885
  and 868 ms for the whole ruleset with the 176,827 prefixes, on the
  scenario's virtual machine (4 GiB, KVM) while its host ran a load of 20
  on 16 cores; at boot, `nftables.service` took 5.7 s from its start to
  its end, the network waiting on it (measurement 0043) -- the price of
  the largest selection on the boot's critical path, paid once per start
  and per reload, and within the 90 s systemd gives the unit.
- **`services.countries`** narrows a public service: ISO 3166 codes, in
  capitals, as `sites.country`, each once; required to have a network the
  internet reaches into under `reachable_from`, which is what it narrows
  -- the others are the company's own. The narrowing is in the early
  chain, before the tracker and the SYN proxy hear of the packet, and
  counted per service (`narrowed.<service>`). Being before the tracker, it
  is asked of every packet to the port, answers too: a service is refused
  countries on a port the machine's own `WireGuard` -- an access, or a
  site link, either end of which begins a handshake as its keys age --
  sends from, as the answer of a peer outside them would be dropped. Over
  IPv6, of which no country is known, a narrowed port is dropped outright
  in the same chain: IPv6 is off on every machine (`disable_ipv6`), and
  the narrowing does not rest on it.
- **Metrics.** Every drop is a named counter in `inet atomos` --
  `dropped.<feed>`, `refused.<feed>`, `repelled.<feed>`,
  `narrowed.<service>` -- and each set says what it holds, once `nft`
  committed it, in the Prometheus text format VictoriaMetrics and the
  OpenTelemetry Collector read, in `/run/atomos-feeds-sets/sets.prom`:
  `atomos_feeds_set_elements`, `_addresses`,
  `_version_timestamp_seconds`, `_loaded_timestamp_seconds` and
  `_source{source="believed|floor|open|unchanged"}` per set -- a set left
  unchanged saying that alone -- times, never ages,
  so that a file left unchanged says the truth. Its runtime directory is
  kept past each run (`RuntimeDirectoryPreserve=yes`), which is why the
  unit runs as an account of its own and not as a user of the moment
  (§12b). Nothing of it exists on a machine that loads no set. The
  monitoring of M7 reads both; the module page lists the panels.

  > **Amended 2026-12-23** ([decision 0324](0324-io-systemd-metrics-the-one-way-metrics-are-read.md),
  > roadmap M7.2): no Prometheus text and no `sets.prom`. `atomos-feeds
  > load` keeps the same figures as a record in
  > `/run/atomos-feeds-sets/metrics`, and `atomos-feeds metrics` -- an
  > instance for each reading, at `/run/systemd/report/de.ts13.atomos.FeedsSets`,
  > as the feeds' account -- answers them by `io.systemd.Metrics`:
  > `de.ts13.atomos.FeedsSets.Elements`, `Addresses`, `VersionTimestamp`,
  > `LoadedTimestamp` and `Source` (a string: believed, floor, open or
  > unchanged), each by its set.
- **Claims.** `firewall:blocked/<feed>` asks the set for its canary --
  which holds only once the list was fetched, checked, kept and loaded;
  `firewall:blocked/<feed>/dropped` asks the forward chain for the rule
  that drops by its counter, `counter name "dropped.<feed>" drop` -- the
  log rule before it names the set too, and its prefix says " drop" --
  and is broken by that rule alone taken out;
  `firewall:blocked/off` holds where nothing is dropped;
  `firewall:countries/<service>` asks that the set was filled from a
  version believed or the floor, narrower than the internet;
  `firewall:countries/<service>/floor` loads the ruleset alone in a
  network namespace of the claim's own, as a start or a reload loads it,
  and asks that the set holds elements and not an address no country has
  -- broken by the declaration before the floor, `0.0.0.0/0`, bound over
  the floor's file; and `firewall:countries/<service>/narrowed` that the
  early chain drops by it. The prober stands at an address of the documentation blocks, which
  no country holds: on a network the internet reaches into, a narrowed
  service's port is asked refused to it
  (`services:narrowed/<service>/<network>/tcp/<port>`), broken by the set
  made the whole internet's, and the SYN proxy, the window scale, the
  bogons, a forged source, the way back and the scan of open ports are
  asked of no such port -- the early chain
  drops the prober before any of them hears it. The gateway's QEMU
  scenario narrows a page to the fifteen countries of the largest
  networks and breaks every one of these claims, by the floor alone. The
  network-namespace oracle loads the ruleset and a
  transaction into the kernel's nftables and sees a client's connection
  to a listed address dropped and counted, an unlisted one answered, a
  listed address refused at the service, a failed transaction change
  nothing, and a narrowed service answer inside its countries alone --
  by the ruleset's own floor before any transaction, and to everybody
  where the floor's file is replaced by the declaration before it.

- **`flate2` in `atomos-feeds`**, a new direct dependency of the
  crate: DB-IP publishes its database packed with gzip alone. The
  workspace's `flate2` already decompresses container layers (decision
  0007), over Debian's zlib (`zlib1g`, decision 0039), which the image
  ships for the fetcher; a gzip reader of atomos's own would be the
  failure mode decision 0007 pays a dependency to avoid. What it unpacks
  is held to 128 MiB, four times the database's size, read through a
  `take` -- a file that unpacks to more is refused, never held.

## Consequences

- DB-IP asks to be named: "IP Geolocation by DB-IP" with a link to
  `https://db-ip.com`, which the module page, the manual, the kept
  table's header and the image's `ATTRIBUTION` say. Spamhaus asks a
  product to credit The Spamhaus Project and keep its date and copyright
  with the data: the list is kept as published, and the image's
  `ATTRIBUTION` credits it. atomos's documentation names the list as its
  source; that is no marketing, which clause 3.2 is about.
- Spamhaus asks that DROP not be imported into filters "without
  subsequent reviews" (4.2). atomos imports it unreviewed -- the owner's
  rule that every list manages itself (Q-460) -- and holds each version
  to its bounds in count and in addresses instead, which is the review a
  machine can make; this is said openly in the manual.
- DB-IP keeps the current month's file alone at its address (2024-01's
  answers 404). A build from an older lock list fetches the pinned file
  from the build cache where it is kept; on a machine that never fetched
  it, that month cannot be had again, and `atomos lock update` raises the
  pin to the month published. A rebuild from a build's record refuses an
  image that downloads, as the record does not carry the pins yet.
- The narrowing is coarse by design: DB-IP's free database locates a
  range by country, not by city or network, and is wrong for some ranges.
  An address it places wrongly is refused or let in; the counter and the
  early chain's rule say which service it was.
- ASN reputation (IPinfo Lite, a token from the vault, CC BY-SA 4.0) is
  not built here: a credential, a share-alike licence and a second
  database for a factor the countries already give. Roadmap.
- With the floor in the image, the country claims of the virtual-machine
  scenario no longer wait for a world that serves gzip: the sets are
  loaded from the floor at the first start, and the claims are asked and
  broken there.
- One crate keeps lists for the resolver and the firewall alike: a fetch
  for both, one set of bounds and belief, one account. It keeps a
  database of countries that is no threat feed, and was renamed from
  `atomos-threats` to `atomos-feeds` -- crate, program, units, accounts,
  paths (`/etc/atomos/feeds`, `/var/lib/atomos-feeds`) -- the coordinator's
  answer to the review; nothing older is translated (decision 0082).
- **`rustix`'s netlink in `atomos-feeds`**, a new direct dependency of
  the crate, for the tracker's socket, as `atomos-dyndns` asks the
  kernel's addresses with it; the reader of the tracker's answers is
  atomos's own, pure and fuzzed (`read_conntrack_dump`).
- A UDP service that itself sends from the port it is narrowed on -- a
  SIP server calling a trunk abroad -- has the trunk's answers dropped:
  the configuration cannot know a program's own traffic. The manual says
  so; the narrowing is for what answers alone.

## Alternatives

- **A loader of nftables' own, or the fetcher writing the sets**: the
  fetcher holds the internet; holding the firewall too would join the two
  halves 0089 keeps apart. The loader has netlink and the one capability,
  and no socket a packet leaves by.
- **Calling libnftables from Rust**: `unsafe` outside `atomos-init` and a
  library of its own; the unit runs Debian's `nft` on a file the loader
  wrote instead, and the file is the one transaction.
- **Fail closed** (an empty set of countries: nobody reaches the service
  until a database is fetched): a fresh install or a long outage at DB-IP
  would take a company's service away for a factor the owner called
  additional. **Fail open** (the whole internet until a version is
  fetched), the first build's: a fresh install's service was not narrowed
  at all until its first fetch, and an outage past 92 days opened it. The
  floor in the image is neither: the narrowing holds from the first start
  with the month the build fetched.
- **The set declared `0.0.0.0/0` until the loader fills it from the
  floor**, the review round's: open at every start and every reload until
  the loader ran -- seconds, or for good where the loader failed. The
  floor's elements written into the set's declaration in the ruleset
  instead of an included transaction would load the same, but be a
  second writer of the same elements in a second form, and a ruleset of
  megabytes in `/etc`.
- **A floor pinned in atomos's code**, as OpenZFS's release is: every
  project would carry the month atomos was released in. Pinned in the
  project's lock list, it is raised by `atomos lock update` as Debian's
  archive is, and the same lock list builds the same image.
- **Deleting the tracker's entries with `conntrack -D`**: a program of
  conntrack-tools started by the unit, and a package in the image, for a
  dump and a delete the kernel's netlink answers directly.
- **The sets' metrics in the journal**: the journal is the log, not the
  monitoring's metrics; a gauge read from a file is what VictoriaMetrics
  and the OpenTelemetry Collector take as it is.
- **MaxMind GeoLite2**: an account, a licence key and redistribution
  forbidden; DB-IP Lite is CC BY 4.0 without either.
- **Spamhaus's `drop_v4.json`**: the same list in a second format; the
  text one is what every firewall reads, with its own comment syntax.
- **Narrowing every network a service is reached from**: a company's own
  networks and tunnels are no country's; only what the internet reaches
  into is narrowed.
