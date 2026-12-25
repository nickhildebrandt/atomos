# The configuration's rules

Every rule the configuration language follows, in one place, for every block
there is and every block still to come (round 15, [decided](../planning/decided.md#the-configurations-rulebook)).
A block that breaks one is wrong, and the block changes — never the rule for
one block. Where a rule can be checked by a program it is: the types the
schema is read into hold the values' rules, and a test walks the schema for
the names' ([where each rule is held](#where-each-rule-is-held)).

There is no second spelling of anything and no version of the format: a file
says what this atomos reads, or it is refused at the field, naming it and --
where a field was renamed -- the word written now among the keys its block
takes. Until atomos 1.0 nothing is translated, migrated or read in a former
spelling: a field rebuilt is refused in its old one (the owner, 2026-12-14;
Q-331).

## The principles

The owner's standing rule (Q-331, 2026-12-09), which every block follows and
every rule below serves:

- **Every sensible case can be said.** A LAN behind somebody else's router,
  an office server, a workstation, an edge or IoT device, a cluster, a server
  the internet reaches, several networks and several sites: where a case
  cannot be written, the language is short of a word, and the word is added.
- **The configuration says what is meant, not how it is done.** A field
  names a property of the machine or the network, never a program's option
  or a file's line; atomos derives the how, and says what it derived
  ([Derived, and said](#derived-and-said)).
- **Every choice written, once, and nothing else.** What has a real
  alternative is written where it applies; what follows from the files, and
  atomos's standard, are not. Everything stands at least once and at most
  once, without boilerplate (the owner, 2026-12-17, Q-518;
  [Defaults and absence](#defaults-and-absence)). Names and values read
  without the documentation.
- **One thing, one spelling, everywhere.** The same property is written the
  same way in every block -- `reachable_from` for who may reach a thing,
  a port as `tcp/<n>`, a network by its name -- and a block that needs it
  takes the word that exists rather than a new one.
- **Services, never ports** (Q-336). A configuration says which service is
  reachable, how and from where, and the firewall follows: a service says
  the application protocol it `speaks`, from [atomos's catalogue](protocols.md),
  whose standard gives its ports and whose judgement the risk analysis
  reads. A port number is written only where the software listens elsewhere
  than its protocol's standard, a difference of the environment, as
  WireGuard's `port` is.
- **Guards stay fixed, and are checked across the project.** Above all for
  networks and the firewall: `validate` names a dangerous combination over
  every machine of the project, says why it is dangerous and what is right.
  Dynamic where it can be, never at the cost of a guard.
- **Rebuilt where it must be.** Until atomos 1.0, a block may be thrown over
  for rules that hold together; an existing project gets a clear refusal that
  says what to write instead, and nothing reads the old spelling.

## The files

- **A project** is a directory with one project file, `atomos.project.yaml`,
  and a file for each machine, `<name>.atomos.yaml`. Every atomos undertaking
  is one, a single machine too ([projects](../planning/projects.md)).
- **Where each thing is said** (P2). Where a machine stands and how many
  there are -- its `name`, `file`, `site` and `instances` -- is its entry in
  the project file; what it is and what it does is its own file; the
  project's nouns -- sites, networks, links, administrators,
  tests between machines -- are the project file's. Nothing is said in both.
- **A machine's file is named after the machine**, `<name>.atomos.yaml`,
  and its entry writes no `file` where it is.
- A file is YAML, atomos's subset of YAML 1.2 (decision 0126), read by
  atomos's own reader: one spelling for each kind of value -- `true` and
  `false` the only yes and no, a number in decimal digits, `~` or `null` or
  nothing for no value -- and everything else text; `yes`, `on`, `0x1f` and
  `+5` are text, and refused where a yes or no or a number goes. No anchors,
  aliases, tags, document markers or folded text (`>`); text over several
  lines is a literal block (`|`). A refusal names its line and column and
  what to write instead.
- A file is rendered before it is read ([the template language](README.md#the-whole-template-language)):
  its `variables` are looked up and printed into it. What the rest of atomos
  reads is the rendered text, so nothing below meets a template.

## Three kinds of data

What a project's administrators and people decide, and what its devices
and services report, is of one of three kinds, and each is changed in its
own way and in no other (Q-356, the owner, 2026-12-12):

- **Configuration** is what this page rules: the project's files, YAML,
  changed by editing them and `atomos publish`, built and tested end to
  end before any machine runs it. A project is atomos's own project store,
  not a Git repository (Q-491).
- **Runtime data** are records of registered kinds -- people, groups,
  devices, assignments to roles, VPN profiles, print rights, and kinds to
  come -- changed online through the management API (Q-354), each change
  acting at once and recorded in the ledger. No project file writes one.
- **Observed state** is what devices and services report: measured, and
  never set.

**The criterion.** A change is configuration exactly when it changes an
artefact or a rule (Q-356): an image, or what any class of device may do.
The configuration describes atomos machines, networks and rules (Q-487).
Among the devices atomos builds, service impact draws the line (Q-357): one
that serves is a machine of the configuration, an ordinary client PC is
runtime data. A device atomos does not build is runtime data even where it
serves (Q-487), and a file names it only where another part of the
configuration refers to it -- a printer the print service uses. Policy is
configuration and membership is runtime data (Q-487): what a class of
device may do is rebuilt and tested; which device belongs to a class
already tested needs no rebuild.

**The invariants.**

- **Rights arise only in configuration** (Q-356): an administrator's is one
  of the five the signed administrator list holds (Q-482, [decision
  0096](../decisions/0096-the-administrators-rights.md)), and a person's
  comes through a role -- roadmap M3.34's `roles`, with which role, group
  and right are told apart.
- **Runtime data change only through the management API**, at once, and
  every change is recorded in the ledger (Q-354, Q-356); no API of atomos
  changes configuration ([the API standard](../api/standard.md), API-001).
- **Observed state is reported and measured, never set**: neither a file
  nor an API writes it.
- **A device's command line creates no persistent state outside
  configuration and runtime data** (Q-354): a group made on a device is
  refused, and the same group made through the API is allowed.

**Client PCs** (Q-357, Q-486, Q-487). An ordinary client PC, which serves
nothing, is runtime data: enrolled centrally through the management API
with an image that exists, never given an image of its own, and an
administrator's workstation is one. A device's record is an object of
atomos Identity's directory, beside its people and groups (Q-486), and every
project that provides has Identity; a project that only makes images has
no directory (reconciliation R-40).

**Outside the three kinds: what a device makes for itself** (Q-128,
[decision 0033](../decisions/0033-the-runtime-vault.md)). Its SSH host key
is made on the device at its first start and kept there, in its device
vault: it is no configuration, which says only which unit may keep what
-- the table the build writes -- no runtime data and no observed state.
The boundary of local actions above is about what a command on a device
makes; a device vault holds only what that table lets a unit keep.

## Words

- **Keys are English words in `snake_case`**: `reachable_from`,
  `working_directory`. A key is a whole word, never an abbreviation, but for
  the abbreviations that are the thing's own name: `dns`, `dhcp`, `vlan`,
  `ssh`, `tls`, `url`, `vm`, `nts`, `uki`, `pppoe`,
  `ssid`.
- **One word for one thing, everywhere, values included** (N1). An address
  is `address` — a WireGuard peer's as much as a machine's on a
  network; a network named is `network`; a TCP or UDP port is `port`, and a
  machine's connector for a network its `socket`. The [glossary](#the-glossary)
  lists the words and the values, and a new field takes one of them before
  it takes a new one.
- **Values name properties, never programs** (N2): a kiosk's `display:
  graphical` or `text`, not the name of the compositor. A program's name is written only where a
  package is meant, `package: nginx`.
- **Enumerated values are `snake_case` English words** (`consumer`,
  `together`), and a term of its owner's keeps its owner's spelling: the
  kernel's bonding modes `active-backup` and `balance-rr`.

## Blocks

- **A block that is a list is named by a plural noun** — `networks`, `users`,
  `pools`, `mounts`; **a block that is one map by a singular noun** — `ssh`,
  `kiosk`, the project's `backup`. The one block named for what the file does rather
  than what it holds is `acknowledge`.
- **A field sits on the noun whose property it is** (P1). Nesting only where
  something belongs to something: a pool owns its datasets and its size, a
  network its peers. A block that wraps a single list, or groups fields only
  because they sit well together, owns nothing and is not written: the
  machine's `keyboard` and `locale` are its own fields, its `pools` a list of
  the file's.
- **What only one kind of thing has is said on that thing**, and what every
  kind has is said the same way on each: `reachable_from` is spelled alike on
  SSH and on a service.

## Names

What the operator names — a machine, a network, a pool, a peer, a
vault entry, a test — is one grammar:

- **lowercase letters `a`–`z`, digits and hyphens**, beginning with a letter
  and not ending with a hyphen;
- **at most 63 characters**, which is one DNS label: machines become host
  names, `<name>.<domain>`;
- **at most 15 for a network**, which is what an interface name holds.

No underscore anywhere: a name that becomes a host name cannot carry one,
and a grammar that held for some names and not others would be one more thing
to remember. An account's name follows the same grammar, which is Debian's
own with the underscore left out.

**What atomos names itself is told apart by its spelling**: its vault
entries carry an underscore (`ca_root`, `wireguard_<network>`,
`backup_host_<machine>`), which no name has; its datasets begin with
`atomos-`, which no dataset's name may;
a network's WireGuard interface ends in `-wg`, which no network's name may.
So nothing the operator names is ever one of atomos's own.

A name is **unique among the things of its kind** — machines, networks and
sites in a project; pools, users and tests on a machine -- and a machine and
a network of a project never share one.

**A machine that serves a network has the instance's domain** (Q-278): the
names it hands out there -- its own, its clients', and the certificates the
internal CA issues for them -- are under it, and a name made up beside it
would be one nobody owns. So `domain` is required wherever a network is
served, and a file that says `role: provider` without it is refused at that
`role`. A home takes `home.arpa` (RFC 8375), an office a subdomain of the
company's own; a machine that only joins networks needs none.

**A network's subdomain hides no name in use** (decision 0076). Its
resolver holds the subdomain -- the one it declares, or its name where it
hands addresses out -- as a zone of its own, answering in it its clients'
leases and nothing else. So a subdomain is refused where it is a name the
configuration uses -- a machine's, or one a machine serves or reaches by
name: its tests' sites, pages, audits and asked names, the kiosk's page, a
time server, the dynamic DNS server -- and where it sits
above a name a machine serves other than its own name there. Every field
that names a host is collected in one place, `Config::names_in_use`, as
every secret is in `Config::references`: a field added that names one is
added there.

## Values

| A value that is | Is written | Refused |
| --- | --- | --- |
| **Yes or no** | `true` or `false` | `yes`, `on`, `1`, a quoted `"true"` |
| **A count** | a whole number: `disks: 2`, `concurrent: 8192` | a unit beside it |
| **A size** | a whole number and a binary unit, `B`, `KiB`, `MiB`, `GiB`, `TiB`: `512MiB`, `8GiB` | `8G`, `8GB`, `8 GiB`, a fraction |
| **A duration** | a whole number and one unit, `ms`, `s`, `min`, `h`, `d`: `30s`, `5min`, `90d` | `5m`, `1h30min`, a number alone |
| **A distance** | a whole number and one unit, `m` or `km`: `100m`, `5km` | `100`, `0.1km`, `100 m`, a mile |
| **A place on the Earth** | `latitude` and `longitude` in decimal degrees of WGS 84, north and east positive, and the `radius` the place is within, a distance: `latitude: 52.52`, `longitude: 13.405`, `radius: 100m` | degrees, minutes and seconds; a pair in a list |
| **No limit**, where one may be lifted | `unlimited` | `0`, `-1`, `none` |
| **A share** of a whole the field names | a whole number from 1 to 100 and `%`: `file_cache: 50%` | `0.5`, `50`, `50 %`, a fraction |
| **A rate of packets, requests or acts** | a count, `/` and a unit of time, `s`, `min`, `h`, `d`: `100/s`, `1000/min`, `100/d` | `100/minute`, `100 per second` |
| **A rate of bytes** | a size, `/` and a unit of time: `10MiB/s` | `10mbyte/second` |
| **A line's speed** | `kbit/s`, `Mbit/s` or `Gbit/s`, powers of ten as lines are sold: `100Mbit/s` | `100M`, `100mbps` |
| **An IPv4 address** | dotted: `192.168.10.5` | a leading zero, `localhost` |
| **An address on a network** | the address and the network's prefix length: `192.168.10.1/24` | a netmask |
| **A network's range** | its first address and prefix length: `192.168.10.0/24` | a host bit set |
| **A run of addresses** | first and last, joined by `-`: `192.168.10.100-192.168.10.200` | a count |
| **A port with its protocol** | `tcp/22`, `udp/53` | `22/tcp`, `ssh` |
| **What a service speaks** | an application protocol of [the catalogue](protocols.md), `https`; where the software listens elsewhere than its standard, `/` and the port, `postgresql/15432`; for software the catalogue does not describe, its transport and port, `tcp/7777` | a port alone where a protocol of the catalogue is meant; the standard port written, `https/443`; `80` |
| **A port whose protocol the field says** | the number: WireGuard's `port: 51820` (UDP) | `udp/51820` |
| **A path on the machine** | absolute: `/srv/backup` | relative, `~` |
| **A path on the build machine** | relative to the file that names it, or absolute | `~`, a variable of the shell |
| **A URL** | absolute, with its scheme: `https://intranet.example.com/` | a host alone |
| **A mail address** | RFC 5322's plain form: a dot-atom local part, `@`, a domain of two labels or more in lower-case letters, digits and hyphens -- `ada@example.org`, 254 characters at most | a display name, a quoted local part, an address literal, a capital in the domain |
| **A program to run** | a list: the program by its absolute path, then each argument — `[/usr/bin/git, rev-parse, HEAD]` | a string, a name looked up on `PATH` |
| **A secret** | a reference, `vault:<entry>` | the secret itself |
| **A time of day** | `HH:MM`, 24 hours, in the machine's timezone: `03:30` | `3:30am` |

Every one of these is a type of its own in the schema, with one reader, so
that a size is a size wherever it is written and one parser says what is wrong
with one.

## One spelling per field

- **A field has one type.** Never a text or a list, a number or a map: two
  shapes are two syntaxes to learn and two paths to test. Nor one text read
  two ways: a link's `between` names machines of the project, never an
  address in their place (Q-271).
- **Where a thing comes from one of several sources, each source is a field of
  its own, and exactly one is written**: a variable's `value`, `file` or
  `command`; a mount's `uuid` or `label`; a test's kind; a threat entry's
  `feed` or `collection`. Two are refused, and so is none, naming both.
- **A rate held each way alike is `rate`; held apart, `upload` and
  `download`** — each a field of its own, never `rate` as a map.
- **A reserved word inside a field's own domain** is not a second type: a
  WireGuard peer's `key` is a public key or `generate`, a network's
  `address` an address or `dhcp` — text either way, and the word cannot be
  mistaken for a value.

## Yes, no, or one of several

- **A yes/no names the property, positively**: `tagged`, `way_out`,
  `service`, `dot_files`. Never `enable_…`, `disable_…`, `no_…`,
  `use_…`.
- **Where a yes/no would hide a third answer, the field names the values**
  (Q-330, Q-331): `internet: none | outbound | exposed` says what the
  internet is to a network, where a yes/no left "behind somebody else's
  router" unsaid.
- **Where one answer protects, that answer is atomos's standard** and is
  never written; the other answer, written, is a weakening that holds the
  build until it is acknowledged (D6): `dnssec: false`, `encrypted: false`.
- **Where neither answer protects more**, the field is a choice or a fact,
  and written where it applies: `sleep` on a machine that provides nothing,
  `service` on an account, `dot_files` on a copied tree, `instances` on a
  machine.
- **An enumeration, not a yes/no**, where the two answers are not "with" and
  "without" one thing, or where a third answer is conceivable:
  `isolation: none | clients`, `tunnel: split | full`,
  `instances: one | many | pair` (a pair refused where it would be built
  until roadmap M21.11, decision 0128).

## Defaults and absence

**Absence means nothing, never something** (the owner, 2026-12-17; Q-518,
[decision 0100](../decisions/0100-no-implicit-choices.md)). What makes a
machine do something is written in its files, follows from what is
written, or is atomos's standard. A default -- a value filled in where
nothing is written -- does not exist: what was one is now the
*recommendation*, which `atomos init` and the assistant write and
`validate`'s refusal proposes, and which nothing fills in.

Every field is of exactly one class, and its class decides what writing it
and leaving it out mean:

| Class | The test | Absent | Written |
| --- | --- | --- | --- |
| **Choice** | Two competent operators who know the same facts would rightly write different values, because their purposes or priorities differ: retention, trust, licences, exposure, delivery, how memory is split, a person's preference | Refused wherever the choice applies (D7), with the recommended line to copy | Required exactly where it applies; refused where it does not (§11b) |
| **Fact** | A property of the world atomos cannot know: wiring, an address, a disk count, how the switch is set | Derived from the project where it can be, and said (D8); else assumed conservatively where one assumption is (D5); else refused (D4) | States the fact; refused where it contradicts what is derived |
| **Standard** | The best answer does not depend on purpose: a norm, an RFC, the cryptography standard or a measurement fixes it -- DNSSEC, NTS, clients kept apart, encrypted pools, the connection limits | The standard, documented once, on its module's page and in [what every image has](../build/what-every-image-has.md); where it applies is printed among the decisions | Only as a deviation, a weakening that holds the build until an acknowledgement answers it ([below](#acknowledging-a-deviation)). The standard itself written is refused: it states nothing |
| **Consequence** | Follows from what the files say; another value would contradict them | Derived, and printed among the decisions with the line it follows from ([Derived, and said](#derived-and-said)) | Refused: it follows from a line that is there |
| **Nothing** | The thing does not happen: a feature not turned on, a list with no entries, an opening not made, a narrowing not applied, nothing replaced, nothing shaped | Nothing happens, and the file says so by being silent | Turns the thing on. A protection whose absence would be weaker is never of this class; it is the standard |

Outside the classes is **the tool's own behaviour**: how long a test or a
variable's command may take, the status a test expects, where a command
runs. It shapes no machine, only atomos's verdict, so it is no machine's
choice: absent, it is atomos's own limit, said wherever it acts ("timed out
after 10 s, the test's limit").

### The kinds

[Every field](fields.md) is a row of one table, with its kind, and the
contract stage holds the table to the schema. The kinds are the classes
named for what a field does:

| Kind | Class | Examples |
| --- | --- | --- |
| **identity** | -- | `name`: a pool's, a dataset's, a test's, a service's. Never absent: required |
| **fact** | Fact | `disks`, `range`, `vlan`, `instances`, a bond's `mode`, an account's `service`, a machine's `address`, `site` and `way_out` |
| **choice** | Choice | `target`, `keyboard`, `locale`, `sleep`, `file_cache`, `updates.reachable_from`, `vault.unlock`; the project's `sites`, `proprietary`, `retention`'s periods, `time.servers`, `threats`, `backup.every`, `backup.keep`, `plane` and, with a desktop, `location.lookup` |
| **standard** | Standard | `dnssec`, `isolation`, a pool's `encrypted`, a network's `connections`, the project's `brake` limits |
| **consequence** | Consequence | a machine's `file` in the project's entry; the half of a field that does not apply (below) |
| **opening** | Nothing | `reachable_from`, a service's `speaks`, an account's `groups`, a kiosk's `allow` |
| **narrowing** | Nothing | a route's `ports`, an allowance's `networks` (D3) |
| **tool** | the tool's own | a test's `timeout`, `status`, `method` and `network`, a variable's `timeout` and `working_directory` |

A field that holds others is a *list* of one noun, absent none; a *feature*
block that turns something on, absent off; or a *part*, a block for what
every machine has whether it is written or not -- the `firewall`, the
project's `time`, `backup` and `retention` -- which holds that part's
own fields and is written where one of them is. What atomos's own commands
write and sign -- the administrators, the recovery key -- is a *record*,
never written by hand. A key the language once had and whose function left
it altogether -- `postgres`, when PostgreSQL went to CloudNativePG in k3s
(Q-362); `client_groups`, when atomos came to manage networks alone (the
owner, 2026-12-16); `use`, `feeds_key` and the two `threat_protection`
switches, when every free feed became recommended and the project's
`threats` the one list (Q-496, Q-518);
`dyndns.every`, when it became a bound of the standard (Q-518); a
machine's `journal`, when its days became the security evidence's in the
project's `retention` and its size a bound of the standard (decision 0160)
-- is *removed*: never written, so its absence is nothing,
and written it is refused at its line, naming the decision that took it
and what follows it. A key whose meaning went to another key is no such
row: it is a key nobody knows, refused with the keys its block takes, its
successor among them (Q-331). A key whose successor says something of
another kind, which no renaming carries over, is a removal again: a
service's `ports`, numbers, where `speaks` names the protocol (Q-336).

**One word, one kind** (N1): a leaf name is of one kind wherever a file
writes it -- `reachable_from` an opening on SSH as on a service,
`address` a fact. A word that holds others in one place does so
everywhere: `users` is a list wherever it is written. An opening and its
narrowing count as one, the two sides of who reaches what. A field that is
a choice or a fact where it applies and a consequence elsewhere is of the
first kind, and where it
applies is part of its row: `sleep`, free on a machine that provides
nothing and following from `role: provider` on one that does, is a choice. Apart are a record, as no
person writes one; a removed key, which names nothing there is; a test's
kind key, which names the property the test asks of (`tests.dhcp`) rather
than setting it (`networks.dhcp`); and a reference named, by P3, for the
list it refers to in a block that encloses it (an allowance's `networks`,
the names of the file's `networks`). An identity is always required; a
choice exactly where it applies; a fact where atomos can neither derive
nor conservatively assume it (a machine's `site`, refused where the project
has several); an opening never, but as its block's one field; a standard,
a consequence, a narrowing and the tool's own never.

### The rules

- **D1. Absence means nothing, never something.** A feature absent is off;
  a list absent has no entries; an opening absent opens nothing; a
  narrowing absent narrows nothing within what its entry opened (D3); a
  part absent holds the standard and what follows from the files. A block
  or list written empty is refused -- the absent field with more letters --
  except where emptiness says something of its own: `reachable: []`, no
  port answers; `updates.reachable_from: []`, versions by stick alone.
  `null` is refused. Nothing that makes a machine do something is filled in
  where it is not written: a choice is written where it applies (D7), a
  fact where atomos can neither derive nor assume it (D4), and the
  standard only to depart from it (D6).
- **D2. Choosing the recommendation: the ladder.** What was a default is
  now the recommendation: the best answer, chosen by the first rung that
  applies:
  1. One answer best in every context is recommended.
  2. One answer best everywhere but inconvenient for some is recommended;
     those it does not suit write the other, and the risk analysis judges
     what they wrote.
  3. Where the best answer depends on context atomos knows, the
     recommendation is derived from it and says so (Q-344): the networks a
     machine takes pushed versions on from the networks of the project it
     is on (decision 0098), the file cache's share from the memory budget
     of what the machine runs (M19.21), a site's timezone from the computer
     `init` runs on.
  4. Where the convenient answer is right for nearly everyone but unsafe in
     a context atomos *can be told*, the convenient answer is recommended,
     and a fact (D5) carries that context, so that the analysis warns
     exactly where it is unsafe.
  5. Otherwise nothing is recommended: the refusal names the answers and
     what each costs. How the vault opens is such a choice: the way
     decides who can open the machine's secrets.
- **D3. A narrowing never opens.** An absent narrowing -- a route's `ports`,
  a kiosk's `deny` -- leaves what its own entry deliberately
  opened as it is. It is the single case where absence means "more", and
  only within what that entry opened.
- **D4. A fact is required where atomos can neither know nor derive it,
  and no assumption about it is conservative**: where a wrong guess would
  change what the thing *is* -- its identity, its data, its security -- or
  leave it not working, without a line that says so. `instances` is: a
  wrong `one` silently clones identities, a wrong `many` silently renames
  and re-addresses a server. So are `dot_files`, a pool's `disks`, a bond's
  `mode` (a wrong guess of LACP leaves a bond that never comes up), an
  account's `service` (person or program), a kiosk's `display` beside a
  `command`, and the name upstream resolvers prove over TLS beside
  `dns.upstream` where atomos does not know the resolvers -- plain DNS is
  the deviation `tls_name: none`, acknowledged. Within a block the file
  writes, the block's one field is required to say what it was written for
  (`vault.unlock`).
- **D5. A fact of the world that is not written is assumed conservatively:**
  the assumption that makes the analysis stricter. Every warning that rests
  on such an assumption says so -- "absent, assumed …" -- and names both
  remedies: state the fact, or take the safe setting.
- **D6. The recommendation and the risk analysis** (Q-338, decision 0154).
  A recommended value never raises a finding by itself, but under D5. A
  written value that weakens the machine -- a choice away from its
  recommendation, a deviation from the standard -- is a finding that holds
  the build until it is acknowledged
  ([below](#acknowledging-a-deviation)); one that strengthens it is never
  said. The risk analysis decides only whether a finding exists and how it
  is worded -- a pool without a mirror is one only on a machine others
  depend on -- never that one which exists stops holding the build.
  *Written* is for what is somebody's to decide or to know; the analysis
  judges what was written, and never turns a field into a required one.
- **D7. A choice is written exactly where it applies.** Where it applies
  is itself a consequence of the files: `file_cache` on a machine with a
  pool, `sleep` on one that provides nothing, `holds: state` on one with
  several pools, `updates.reachable_from` on a single machine of a project
  that admits an administrator, the backup's `every` and `keep` where a
  pool of the project holds backups. Where a choice applies and is not
  written, `validate` refuses the file with the error `choice-not-written`
  -- every missing choice at once, never only the first -- which no
  acknowledgement answers. Each refusal shows the line to copy, with the
  recommended value and why, and the command that writes it (the
  assistant's, M3.61):

  ```text
  error[choice-not-written]: gw01.atomos.yaml: `keyboard` is not written
    --> gw01.atomos.yaml, after line 14
     |
     | keyboard: us  # the console's layout, for a passphrase typed at boot
     |
     = every choice is written where it applies (rules.md, D7); us is recommended
     = or run: atomos machine set gw01 keyboard=us
  ```

  `atomos init` and the assistant write each choice's recommendation with
  its one-line reason as a comment, beside a line they make and never over
  a person's. Where a choice applies is never weakened to save a line:
  a class (`instances: many`) writes its choices once for every device of
  it, so the lines grow with the variety of a project, not its size.
  The examples write every choice that applies and nothing the standard
  says, and the reference writes the same; a test holds each example to
  it.
- **D8. A derived fact is said where it is taken.** Writing a fact atomos
  derives states the value; that is no override, and is accepted -- a
  machine's `way_out` on the network the project derives it for -- where
  writing another value is refused at its line. A value that rests on what
  the file says elsewhere is said where it is taken, at the line that asked
  for it: the backup's keys atomos makes are said at the hub's `holds` and
  at the pulled machine's `site`, and a refusal of them points there.

And, for every field:

- **A field that does nothing where it is written is refused** (§11b), never
  read and ignored.
- **Nothing is said twice.** A list names nothing twice: the second entry
  is refused, naming the first. A consequence written, the standard
  written, or a choice written outside its home is refused, naming where it
  is said.
- **Every choice has one home, the noun it belongs to** (P1). What is the
  project's -- whose clocks it trusts (`time.servers`), which threat feeds
  it takes under whose terms (`threats`), how often its backups run and how
  long they are kept (`backup`), its sites and their timezones, whether its
  images take what is proprietary (`proprietary`), how long each class of
  its data is kept (`retention`, decision 0160) -- is the project file's;
  what is a machine's -- how its image reaches it, its console's layout,
  its file cache, where its versions arrive -- is its
  own file's. Nothing is inherited or overridden: a
  choice whose home is the project is refused in a machine's file.

**Where the reader stands.** Since M3.54 the reader holds D7: every
choice is required where it applies, and `validate` refuses all that are
missing at once (`choice-not-written`), each with the line to copy, after
which line of which file, what atomos recommends and why; nothing fills one
in. The fields this section names as removed are refused at their line.
[The table](fields.md) still names some kinds the reader had before --
`derived`, `tuning` and `settings` -- beside the rulebook's; M3.56 holds
the reader to the classes, M3.57 brings every example, fixture and listing
to them, and M3.59 generates the table from the schema. What is built from
now on is built to the rules above.

## References

- **A thing is declared once, in its block, and referred to by its name**
  everywhere else (§11c). A reference is the bare name; there is no path, no
  quoting, no `$`.
- **A field holding a reference is named for what it refers to** (P3) —
  `network`, `user`, `pool`, `machine` — and the plural for a list of them.
  **It is named for the relation only where one entry refers to two things
  of one kind**: a route's `from` and `to`, a test's `on` and its machine;
  and `reachable_from`, which is the relation every opening has.
- **Across files, a reference names a machine or a project's thing** — a
  network, a site — by its name, and nothing of another machine's but the
  machine itself. What one machine needs of another's services is derived,
  not referred to ([projects](../planning/projects.md#derivation)).
- **A reference only reads.** Nothing a file writes changes what another file
  says.
- **Every reference is resolved before anything is built**, and one that does
  not resolve is an error with its file, line and column, naming what it
  could have meant.

## Single machine or class

Every machine entry of a project says how many there are — `instances: one`,
`instances: many` or `instances: pair` — and has no default
([projects](../planning/projects.md#a-single-machine-a-class-or-a-router-pair)). Only a
single machine, or a router pair, provides anything, is referred to by name,
has a fixed address, or has a secret made for it at build time; a class's
devices are told apart by the installer. A pair is read as two single
machines, `<name>-a` and `<name>-b`, and every rule of a single machine
holds for each member; it is referred to by the pair's name, never a
member's, and it is refused where it would be built until roadmap M21.11
and M5.5 ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)).

- **Nothing one device makes for itself is in a class's image** (rule 4). A
  class's vault holds only what every device shares: its file and the
  project's lines it takes reach the vault through the passphrase of a
  wireless network every device joins, and no other field. The entries atomos keeps itself -- the CA's key, a tunnel
  end's key, a machine vault's passphrase -- are each one machine's -- a
  router pair's authority, `pair_<name>`, its two members' and no other
  machine's -- and no reference can name them. A class provides nothing, so it ends no tunnel
  and issues no certificate; it is at no link's end; its host name is its
  class's and its machine ID's, filled at boot; and its settings carry its
  wiring and disks but no `hostname`, which is refused there at its line.
- **A class's data is each device's** (rule 5): no hub pulls a class, whose
  devices have no fixed address to be reached at (Q-454); a device's own
  backup is M10's, still to be built.

## Reachability

- **What reaches a thing is said on the thing reached**, by
  `reachable_from: [<network>, …]`, naming networks the project declares --
  the one the internet reaches into among them, which makes the thing public
  (Q-336). On one the internet is behind and
  does not reach into, it is reached from the network's own subnet alone
  (Q-330). Absent, nothing reaches it, without exception.
  `updates.reachable_from`, the networks the receiver of pushed versions
  answers on, is a choice written where it applies (D7), its
  recommendation derived (D2, rung 3) -- the networks the project runs
  that the machine is on, but one the internet reaches into (decision
  0098, amended by 0100 and by Q-492) -- and written
  empty, none: versions by stick alone, a weakening acknowledged.
- **The internet reaches what is named for it** (Q-336), service by service,
  and the build lists it; where that has no business on the internet, the
  build warns with the reason.
- **What one network may reach of another through a machine** is that
  machine's `firewall.routes`, never from a network the internet reaches
  into.
- There is no other way to open anything: no port field that opens, no
  "everywhere", no flag.

## Secrets

- **A secret is a reference, `vault:<entry>`**, and the field's type admits
  nothing else: a literal password in a file is refused by the type, not by a
  check that can be forgotten on the next field.
- **A key the build may make** is the word `generate` in the field that holds
  the public half.
- **What must differ between devices is never made at build time for a
  class** — machine id, host keys, client certificates, WireGuard keys, the
  device vault's key — and the build refuses to bake one into a class's
  image ([Single machine or class](#single-machine-or-class)). The device
  vault's key waits for the installer: until it makes each device's, a
  class's devices derive it from the one vault their image carries.
- **Across the network, a certificate, never a password** (Q-264): what is
  reached over a network proves who connects with a certificate of the
  internal CA or a key, and no field takes a password for it.

## Acknowledging a deviation

```yaml
acknowledge:
  - warning: dns-without-dnssec
    digest: 3ab8910d9335d1a26ca1ea2d7cffa877b6bf070babb704c455612eff8be0cc2e
    because: the plant's resolver signs nothing and is on a network of its own
  - warning: reached-from-the-internet
    subject: ssh
    digest: <the digest its refusal says>
    because: the hosting provider's console is the only other way in
```

- **A finding has an identifier, a kind and a page** in
  [`docs/warnings`](../warnings/README.md) (decision 0154). Four kinds:
  *held until acknowledged* -- about the configuration's described
  state --, *operational* -- what an operation met --, *information* and
  *refused*.
- **Every finding about the configuration holds the build until it is
  acknowledged** with a reason: `atomos validate` and `atomos build` stop at
  it, and the installer at one about the hardware. There is no tier that
  lets one pass; only pure information -- no bearing on security,
  reliability or correctness -- is said as a note and builds.
- **The risk analysis decides whether a finding exists, never whether it
  holds** (Q-338). The same setting is harmless on one machine and
  matters on another, by the machine's role, its services, how it is
  reached and the data it holds. The analysis (M5.16) gives each machine a
  level -- low, elevated, high, critical, never a number that would claim a
  precision nobody has -- from three factors, each said with its reason:
  how it is reached (a service the internet reaches weighs two, WireGuard
  alone one), whether it carries other machines' traffic (a network it
  serves, a route through it), and whether it keeps data (a database, a
  pool); `atomos validate` shows it as its own section. Redundancy and a
  backup are findings only where it requires them: a pool without a mirror
  on a machine others depend on (Q-337), data no hub of the site pulls.
  Every written weakening is a finding on every machine.
- **An acknowledgement answers one finding**: its identifier and, where
  the entry raises more than one -- one for each pool, network, account or
  port --, its `subject`, which is required there and refused elsewhere.
  Acknowledged, it is said as a warning with its reason at every build.
- **What cannot work is an error and never acknowledgeable**; neither is
  what is about the operation rather than the file -- the archive's answer,
  the cache, a recovery key's use, a test that did not run: it is recorded,
  signed with the run's record, and shown. Four eyes in operation are an
  approval between administrators, never an acknowledgement.
- **An acknowledgement nothing raises is refused**, an error at its line.
- **Each file acknowledges what is raised at its own lines**: the project's
  `acknowledge` answers a finding raised at a line of the project's file,
  for every machine of it, and a machine's file what its build raises.

## Derived, and said

- **What the whole says, nobody writes**: a value that follows from the rest
  of the project is derived, never asked for — a provider used by all where
  the project has one, the other half of a relationship, an address from a
  name.
- **Every derivation is printed** among the build's decisions, with what it
  was derived from. Nothing is decided in the shadow (§6a).
- **No loops, no conditions, no inheritance, no overrides** in what the files
  describe: declare once, refer by name, derive the relationships. "No
  overrides" means that nothing in one file changes what another file says;
  a derived value written states it (D8).

## Errors

Every error names the file, the line and the column; says what was expected
and what was found; and says what to do. A contradiction names every line it
involves.

## The glossary

| Word | Means | Not |
| --- | --- | --- |
| `name` | What the operator calls a thing, by the grammar above | `id`, `label` (but a filesystem's label, which is its own) |
| `address` | An IPv4 address: a machine's on a network, a client's, a service's | `ip`, `host` |
| `network` | A network the project declares, by its name | `net`, `lan` |
| `port` | A TCP or UDP port: `tcp/22`, WireGuard's `51820` | a machine's connector, which is a `socket` |
| `speaks` | The application protocols a service answers in, by [the catalogue's](protocols.md) names: `https`, `postgresql/15432` | `ports`, `protocols`, `listens` |
| `socket` | Where a network reaches the machine: a card's hardware address, its PCI slot, or a bond | `port`, `interface`, `nic` |
| `dataset` | A ZFS dataset of a pool, mounted at its `path` | `subvolume` (but a btrfs filesystem's, which `mounts` names) |
| `url` | Where something is, as a URL with its scheme: a kiosk's page | `to`, `address` |
| `reachable` | The ports that answer, in a test | `exposed` |
| `size` | How much room something may take at most: the project's cache's | `max_size`, `limit` |
| `file_cache` | The share of memory the file cache may take of what is left once what the machine runs has its share: ZFS's adaptive replacement cache, on a machine with a pool | `arc`, `zfs_arc`, `cache` |
| `proprietary` | Whether the project's images take what is not free -- processor microcode, non-free firmware, codecs under patent pools -- one consent for all of it (Q-521) | `non_free`, `unfree`, `third_party`, `codecs`, `firmware` |
| `capacity` | The room a disk the installer writes offers, sparse until written: a virtual machine's pool's partition -- an extent, not a bound | `size`, `disk_size` |
| `from`, `to` | Where something starts and where it goes | `source`, `destination`, `src` |
| `reachable_from` | The networks that reach a thing | `allowed_from`, `expose` |
| `user` | An account the machine has, by name | `account`, `owner` (but a file's owner) |
| `command` | A program to run, as a list | `exec`, `cmd`, `run` |
| `timeout` | How long something may take before it is stopped | `limit`, `deadline` |
| `valid_for` | How long something stays valid at least, from the moment it is asked: a certificate's horizon in a test | `min_validity`, `expires_after`, `horizon` |
| `method`, `body` | What a request asks with, and the content it carries: a page asked in a test | `verb`, `data`, `payload`, `content` |
| `json` | A JSONPath query (RFC 9535) into an answer that is a JSON document | `path`, `jsonpath`, `query`, `select` |
| `journal` | A unit's journal since the machine started, the lines a test asks of | `log`, `logs`, `syslog` |
| `message_id` | The identifier a journal line carries, `MESSAGE_ID`: 32 hexadecimal digits in small letters | `id`, `message`, `event` |
| `severity` | How severe a journal line is, RFC 5424's term: `emerg` to `debug`, as `journalctl --priority` names them | `priority` (a way out's place, `networks.priority`), `level`, `log_level` |
| `every` | How often something is done | `interval`, `period` |
| `at` | A time of day something is done | `time`, `when` |
| `upload`, `download` | A rate held one way: what a network sends through a machine, and what comes back to it | `egress`, `ingress` |
| `keep` | How long something is kept | `max_age` |
| `retention` | The project's periods for each class of the data it keeps -- `personal_detail`, `security_evidence`, `anonymous_aggregates` (decision 0160) -- the one block every keeper reads its period from | `keep` for a class, `max_age` |
| `description` | Text for a human reader | `comment`, `summary` |
| `mail` | A person's mail address | `email`, `e-mail`, `contact` |
| `right` | One of atomos's fixed rights an administrator holds: `full`, `rollout`, `enrol`, `diagnostics`, `lock` | `role`, `permission`, `scope` |

And the values, which are words of the language as much as the keys are:

| Value | Means | Not |
| --- | --- | --- |
| `consumer`, `provider` | A machine's role on a network: it joins it, or it runs it -- addresses, names, time | `client`, `server` |
| `none`, `outbound`, `exposed` | What the internet is to a network: not there, behind it, reaching into it | `public`, `private` |
| `dhcp` | An address a network hands the machine | `auto` |
| `generate` | A key the build makes, in the field that holds its public half | `auto`, `random` |
| `installation`, `vm` | How the image reaches its machine | `pxe`, `bare_metal` |
| `backups`, `state` | What a pool holds: the copies a backup hub pulls, or the machine's own state -- its journal, its device vault, what its services keep -- where it has several pools | `data`, `persistence` |
| `tpm`, `passphrase`, `hypervisor` | How the vault opens at boot: `tpm` the one regular way (Q-405), a virtual machine's through its vTPM once M8.4 builds it, when `hypervisor` goes and `passphrase` stays the recovery path alone | `auto` |

And the words for the kinds of data and what they are about, which no key
spells and the rules use in these senses ([Three kinds of
data](#three-kinds-of-data)):

| Word | Means | Not |
| --- | --- | --- |
| configuration | The project's files and what they say, changed by `atomos publish`, built and tested (Q-356) | `desired state` |
| runtime data | Records of registered kinds -- people, groups, devices, assignments to roles -- changed through the management API, at once, and recorded in the ledger (Q-356) | `dynamic configuration`, `state` (a pool's, which holds what a machine keeps), a workload's own writes (its state, which the workload-state rule bounds) |
| observed state | What devices and services report: measured, never set (Q-356) | `actual configuration`, `state` (a pool's) |
| machine | What a machine's file describes: one computer, a pair, or a class of them (`instances`) | `host`, `node` |
| device | One computer an image runs on -- a single machine's, each of a pair's or of a class's -- or a thing atomos does not build. Its record in atomos Identity's directory is runtime data, the device's record (Q-486, Q-487) | `host` |
| device vault | The vault a device keeps for itself on its first pool: what it makes, its SSH host key first, its first line `atomos device vault`, its key derived from the vault its image carries ([decision 0033](../decisions/0033-the-runtime-vault.md)) | `runtime vault`, `machine vault` (a machine's vault is the one its image carries) |

## Where each rule is held

| Rule | Held by |
| --- | --- |
| Values' forms | The schema's types: one type and one reader for each kind of value; a yes or no by YAML 1.2's rules, `true` or `false` alone, as the project's reader reads every file and everything read with it -- the variables block, a command's structured output, the editor's check (`atomos-yaml`'s resolution, decision 0126, Q-521); where a value of any kind goes, a plain word YAML 1.1 or 1.2 reads as another kind -- `yes`, `NULL`, `0644`, `1:30`, `.inf`, `2026-12-20` -- refused, to be written in quotes (Q-525) |
| Names' grammar | One reader for every name |
| Keys in `snake_case`, the glossary's words | `atomos-config`'s tests, over every field of the schema's walk (`tests/schema_fields.rs`) |
| No former spelling read | The schema's types: every block refuses a key it does not take, naming the keys it does (`tests/spellings.rs` refuses each spelling withdrawn) |
| Every field's kind, what its absence means, and why a required one is; one kind for one word; an identity required | `atomos-config`'s tests: [`fields.md`](fields.md), a section for each file, held to the schema's walk of that file (`tests/field_kinds.rs`), which refuses the table broken each way -- in the reader's kinds as it stands. Not yet: the classes, held by M3.56's contract test over the reader's own types; the table generated from the schema, by M3.59 |
| A choice written exactly where it applies, every missing one refused at once with its recommended line (D7); the standard and a consequence refused where written; a choice refused outside its home | Not yet: the reader (M3.54, the error `choice-not-written`), and its contract (M3.56): no default in the reader for a choice, the standard read only as its deviation, each with a breaker |
| A recommended value raises no warning (D6) | Not yet: a property test over every recommendation (M3.56) |
| No second dialect | The schema's types: what a person writes is a project file and a machine's file (`project::MachineFile`); what atomos assembles of them (`schema::Config`, a machine's `Network`) has no reader from text |
| The three kinds of data, and each word of them in one sense | Review, as every word's sense is. In the manual, its terminology (`manual/terminology.yaml`): `device vault` is a term, and Vale, which the terminology generates its vocabulary for, holds every page to it |
| No file writes runtime data: a group, an assignment, a device's membership of a class | The schema's types: no block has a key for one, and `client_groups`, by which a firewall or a resolver once named devices, is refused at its line with the owner's reason (`schema::removed`, `tests/spellings.rs`). Not yet: people, whom `users` holds until M3.35 leaves it to accounts that are not persons |
| Rights arise only in configuration | The administrator list's type: a right is one of its five words, and nothing else grants one (decision 0096). A person's, through a role: M3.34's `roles`, and Identity's assignments (M6.10) |
| Runtime data change through the management API alone, at once, recorded in the ledger; observed state is never set | Not yet: the management API and its register of kinds (M9.17, M5.108), whose contract is [the API standard](../api/standard.md) (API-001, API-002) |
| A device's command line creates no persistent state outside configuration and runtime data | Not yet: the command line on a device (M9.14), the same command tree, where a verb that would make such state is refused ([the CLI standard](../cli/standard.md), CLI-092) |
| A client PC, and every device atomos does not build, is runtime data | Not yet: Identity's directory of devices (M6.10, M6.11), its enrolment through the management API (M9.17) |
| What a device makes for itself is kept on it | The keyring ([decision 0033](../decisions/0033-the-runtime-vault.md)): the device vault's file on the device's own pool, made there at its first start, its key derived on the device from the vault its image carries, and an entry kept only for a unit the build's table names (`atomos-keyring`'s `device_vault` and `keep`, and their tests). Not yet: a key of each device's own -- a class's devices derive one from the one vault their image carries until the installer makes each device's (rule 4, below) |
| The examples write every choice that applies and nothing the standard says (D7) | Not yet: until M3.57 inverts it, a test holds every example to the reader's old defaults, which it may not write (`no_example_writes_a_default`), and every one-word default the table names to the schema's own (`the_table_s_defaults_are_the_schema_s`) |
| Blocks' plurals, one word for one thing | Review: a word's sense is not a program's to judge |
| Nothing written where nothing is meant | The check, on the text, after every field's own |
| One type per field, a source per field | The schema's types |
| References resolved | The check, before anything is built |
| A domain wherever a network is served | The check, at the network's `role` |
| A network's subdomain hides no name in use | The check, at the subdomain or the network's name, on the machine and across the project (`subdomains_hide_no_name`), naming the name's line |
| Acknowledgements | The findings' catalogue: each entry's kind and subject (decision 0154), the coherence check of every `acknowledge`, and the stop in `validate`, `build` and the installer (`warnings::held`) |
| Every example follows them | Every whole configuration in the documentation is checked |
| A secret is a reference to an entry a person names | The schema's `vault:` reference, checked at every field that holds one |
| A class provides nothing, has no fixed address, ends no link | The check, as the project assembles the machine (`project::assemble`): the network's `role` and `address`, the link's `between` |
| Nothing one device makes for itself in a class's image (rule 4) | Its vault: the fields a class can write, each tested to reach only a shared entry (`a_class_s_vault_holds_only_what_every_device_shares`), and the references that cannot name atomos's own entries. What only one machine may say -- a card's address, a kept domain: the check (`nothing_of_one_in_a_class`). Its host name: the project, filled at boot by `atomos-init`; a `hostname` in its settings is refused at its line (`Settings::read_for`, `Naming::ByItsImage`). The machine ID and every host key: the image's audit, for every image. Each refusal is a test of its own (`crates/atomos-config/tests/project/classes.rs`). Not yet: the device vault's key, which the installer makes each device's |
| No class pulled by a backup hub (rule 5) | The derivation of the hub's machines (`project::backups`): a single machine alone |
