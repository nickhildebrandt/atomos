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
- **As little as can be written.** A default where one answer is right for
  nearly everyone and safe for the rest; nothing written twice; names and
  values that read without the documentation.
- **One thing, one spelling, everywhere.** The same property is written the
  same way in every block -- `reachable_from` for who may reach a thing,
  `ports` as `tcp/<n>`, a network by its name -- and a block that needs it
  takes the word that exists rather than a new one.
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
- A file is YAML, read by YAML 1.2's rules: `true` and `false` are the only
  yes and no, and `yes`, `on` or `y` are text.
- A file is rendered before it is read ([the template language](README.md#the-whole-template-language)):
  its `variables` are looked up and printed into it. What the rest of atomos
  reads is the rendered text, so nothing below meets a template.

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
  `pools`, `outputs`; **a block that is one map by a singular noun** — `ssh`,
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
| **No limit**, where one may be lifted | `unlimited` | `0`, `-1`, `none` |
| **A rate of packets or requests** | a count, `/` and a unit of time, `s`, `min`, `h`: `100/s`, `1000/min` | `100/minute`, `100 per second` |
| **A rate of bytes** | a size, `/` and a unit of time: `10MiB/s` | `10mbyte/second` |
| **A line's speed** | `kbit/s`, `Mbit/s` or `Gbit/s`, powers of ten as lines are sold: `100Mbit/s` | `100M`, `100mbps` |
| **An IPv4 address** | dotted: `192.168.10.5` | a leading zero, `localhost` |
| **An address on a network** | the address and the network's prefix length: `192.168.10.1/24` | a netmask |
| **A network's range** | its first address and prefix length: `192.168.10.0/24` | a host bit set |
| **A run of addresses** | first and last, joined by `-`: `192.168.10.100-192.168.10.200` | a count |
| **A port with its protocol** | `tcp/22`, `udp/53` | `22/tcp`, `ssh` |
| **A port whose protocol the field says** | the number: WireGuard's `port: 51820` (UDP) | `udp/51820` |
| **A path on the machine** | absolute: `/srv/backup` | relative, `~` |
| **A path on the build machine** | relative to the file that names it, or absolute | `~`, a variable of the shell |
| **A URL** | absolute, with its scheme: `https://intranet.example.com/` | a host alone |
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
  `command`; a mount's `uuid` or `label`; a test's kind. Two are refused, and so is none, naming both.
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
- **Its default is the safe answer** (D2), and its other answer, written, is
  weighed by the risk analysis (D6).
- **Where neither answer is safe for everyone, there is no default** and the
  field is required (D4): `dot_files` on a copied tree, `instances` on a
  machine.
- **An enumeration, not a yes/no**, where the two answers are not "with" and
  "without" one thing, or where a third answer is conceivable:
  `isolation: none | clients`, `tunnel: split | full`,
  `instances: one | many`.

## Defaults and absence

Every field is of exactly one kind, and its kind decides what leaving it out
means. [Every field](fields.md) is a row of one table, with its kind and
what its absence means, and the contract stage holds the table to the
schema: a field without its row, a kind the rules do not have, a required
field that does not say why, or a field whose kind always has an answer
marked required, each fails.

| Kind | Examples | Absent means |
| --- | --- | --- |
| **Identity** | `name`: a pool's, a dataset's, a test's, a service's | Never absent: required |
| **Fact of the world**, which atomos cannot know | `disks`, `range`, `vlan`, `instances`, a machine's `address`, its `site` and its `way_out`, a virtual machine's pool's `capacity`, `internet` on a network nobody of the project provides | What atomos derives of it from the rest of the project, where it can (D8: a provider's address, a single machine's from its name, its way out where it has one); else the conservative assumption, where one exists (D5); otherwise required (D4) |
| **Choice with a safe answer** | `mirrored`, `dnssec`, `tunnel`, `role` (`consumer`) | The safe answer |
| **Opening** | `reachable_from`, a service's `ports`, an account's `groups`, a kiosk's `allow` | Nothing is reached |
| **Narrowing of an opening** | a route's `ports`, an allowance's `networks` | No narrowing of what its own entry opened (D3) |
| **Derived** | the host name, a machine's clock and country from its site, a network's subdomain, the backup's hub, the machines it pulls and their keys | The derivation, printed among the decisions (D8) |
| **Tuning** | `journal.keep`, rates | atomos's measured value; never required |

A field that holds others is a *list* of one noun, a *feature* block that
turns something on, or a *settings* block whose fields all have defaults;
what atomos's own commands write and sign -- the administrators, the
recovery key -- is a *record*, never written by hand. A key the language
once had and whose function left it altogether -- `postgres`, when
PostgreSQL went to CloudNativePG in k3s (Q-362), and `client_groups`, when
atomos came to manage networks alone (the owner, 2026-12-16) -- is
*removed*: never
written, so its absence is nothing, and written it is refused at its line,
naming the decision that took it and what follows it. A key whose meaning
went to another key is no such row: it is a key nobody knows, refused with
the keys its block takes, its successor among them (Q-331).

**One word, one kind** (N1): a leaf name is of one kind wherever a file
writes it -- `reachable_from` an opening on SSH as on a service,
`address` a fact. A word that holds others in one place does so
everywhere: `users` is a list wherever it is written. An opening and its
narrowing count as one, the two sides of who reaches what (a service's
`ports` open, a route's narrow). Apart are a record, as no person writes
one; a removed key, which names nothing there is; a test's kind key, which names the property the test asks of
(`tests.dhcp`) rather than setting it (`networks.dhcp`); and a reference
named, by P3, for the list it refers to in a block that encloses it (an
allowance's `networks`, the names of the file's `networks`). An
identity is always required; an opening never is, but as its block's one
field; no field of a settings block is. A choice, a derived field, a
narrowing or a tuning is never refused where it is absent, anywhere: one
atomos cannot always answer is a fact (a machine's `site`, refused where
the project has several). The contract stage holds [the table](fields.md)
to each of these.

- **D1. Absence means the field's one default**, named in [the
  table](fields.md) and in the reference. A feature block (`ssh`, `kiosk`,
  `dyndns`, `dns`, `vault`) absent means the feature
  is off; a settings block (`journal`, `time`, `firewall`, the project's
  `backup`) absent means its
  defaults; a
  list absent means none. A block or list written empty is refused -- the
  absent field with more letters -- except where emptiness says something
  of its own: `reachable: []`, no port answers. `null` is refused. A
  default is never weaker than refusing would be (the owner, 2026-12-14):
  where every answer atomos could fill in weakens the machine without a line
  that says so, the field is required.
- **D2. Choosing a default: the ladder.** The first rung that applies:
  1. One answer safe in every context is the default.
  2. One answer safe everywhere but inconvenient for some is the default;
     those it does not suit write the other, and the risk analysis judges
     what they wrote.
  3. Where the safe answer depends on context atomos knows, the default is
     derived from it and printed (Q-344): a provider's address is its
     range's first host, a single machine's on a network its project
     provides follows from its name, the machines a backup hub pulls follow from its site, the backup's keys are atomos's own.
  4. Where the convenient answer is right for nearly everyone but unsafe in a
     context atomos *can be told*, the convenient answer is the default, and
     a fact field (D5) carries that context, so that the analysis warns
     exactly where the default is unsafe.
  5. Otherwise the field is required (D4). How the vault opens is: the
     one regular way, the TPM (Q-405), opens nothing at boot until the
     installer seals a vault to it (M8.4), and a default that opened
     nothing would make the host key anew at every boot, fall back to plain
     NTP and leave an encrypted pool shut -- without a line that says so.
- **D3. A narrowing never opens.** An absent narrowing -- a route's `ports`,
  a kiosk's `deny` -- leaves what its own entry deliberately
  opened as it is. It is the single case where absence means "more", and
  only within what that entry opened.
- **D4. A field is required only where all three hold:** atomos can neither
  know nor derive it; no answer is safe for everyone; and a wrong default
  would change what the thing *is* -- its identity, its data, its security --
  without a line that says so. `instances` is: a wrong `one` silently
  clones identities, a wrong `many` silently renames and re-addresses a
  server. So is `dot_files`, and a pool's `disks`. A field is never required
  merely to force a decision the analysis could weigh. Within a block the
  file writes, the block's one field is required to say what it was written
  for (`vault.unlock`) -- but in a settings block, whose
  absence is its defaults: `time` written without `servers` is `time` empty,
  refused as every empty block is.
- **D5. A fact of the world that is not written is assumed conservatively:**
  the assumption that makes the analysis stricter. Every warning that rests
  on such an assumption says so -- "absent, assumed …" -- and names both
  remedies: state the fact, or take the safe setting.
- **D6. Defaults and the risk analysis** (Q-338). A default never raises a
  warning by itself, but under D5. A written value that weakens the machine
  is weighed by its path's factors: it builds silently, warns, or must be
  acknowledged ([below](#acknowledging-a-deviation)). *Required* is for what
  cannot be guessed; *a default that warns* for what can be guessed
  conservatively. The analysis never turns a field into a required one.
- **D7. Writing a default is allowed** and means the same as leaving it out.
  The examples write none -- a test holds every example to [the
  table](fields.md) -- and the reference writes them only to teach.
- **D8. A derived value is its field's default.** Writing the field states
  the value; that is no override, and is accepted -- a machine's `way_out`
  on the network the project derives it for -- where writing another value
  is refused at its line. A default that rests on what the file says
  elsewhere is said where it is taken, at the line that asked for it: the
  backup's keys atomos makes are said at the hub's `holds` and at the
  pulled machine's `site`, and a refusal of them points there.

And, for every field:

- **A field that does nothing where it is written is refused** (§11b), never
  read and ignored.
- **A list names nothing twice.** The second entry is refused, naming the
  first.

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

Every machine entry of a project says how many there are — `instances: one`
or `instances: many` — and has no default
([projects](../planning/projects.md#a-single-machine-or-a-class)). Only a
single machine provides anything, is referred to by name, has a fixed
address, or has a secret made for it at build time; a class's devices are
told apart by the installer.

- **Nothing one device makes for itself is in a class's image** (rule 4). A
  class's vault holds only what every device shares: its file and the
  project's lines it takes reach the vault through the passphrase of a
  wireless network every device joins, and no other field. The entries atomos keeps itself -- the CA's key, a tunnel
  end's key, a machine vault's passphrase -- are each one machine's, and no
  reference can name them. A class provides nothing, so it ends no tunnel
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
  (Q-330). Absent, nothing reaches it -- but for one opening, whose safe
  answer atomos knows (D2, rung 3): `updates.reachable_from`, the networks
  the receiver of pushed versions answers on, absent the networks the
  project runs that the machine is on, but one the internet reaches into
  or whose clients are kept apart (decision 0098), and written empty, none
  -- versions by stick alone, a weakening acknowledged.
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
  runtime vault's key — and the build refuses to bake one into a class's
  image ([Single machine or class](#single-machine-or-class)). The runtime
  vault's key waits for the installer: until it makes each device's, a
  class's devices derive it from the one vault their image carries.
- **Across the network, a certificate, never a password** (Q-264): what is
  reached over a network proves who connects with a certificate of the
  internal CA or a key, and no field takes a password for it.

## Acknowledging a deviation

```yaml
acknowledge:
  - warning: dns-without-dnssec
    because: the plant's resolver signs nothing and is on a network of its own
```

- **A warning has an identifier and a page** in [`docs/warnings`](../warnings/README.md).
- **Whether a setting is a problem follows from the risk analysis**
  (Q-338), never a blanket rule: the same setting is harmless on one machine
  and critical on another, weighed by the machine's role and purpose, its
  services, how it is reached and the data it holds. Every warning says why
  it appears in this case. The analysis (M5.16) gives each machine a level
  -- low, elevated, high, critical, never a number that would claim a
  precision nobody has -- from three factors, each said with its reason:
  how it is reached (a service the internet reaches weighs two, WireGuard
  alone one), whether it carries other machines' traffic (a network it
  serves, a route through it), and whether it keeps data (a database, a
  pool). None makes low, one or two lesser ones elevated, a public service
  and one more high, all of them critical. It recommends -- a backup where
  data has none, a second disk where a pool has one -- and never requires;
  `atomos validate` shows it as its own section.
- **A setting that weakens security where the analysis finds it critical is
  a build error until it is acknowledged** (rule 3.1): weighed by the
  factors on its own path, never by the machine's level (M3.30) -- two or
  more is critical; each warning names the factors, and an acknowledgement
  the weighing no longer asks for is said to be no longer needed — the warning's
  identifier and `because`, a sentence. Acknowledged, it is said as a warning
  with its reason at every build.
- **What cannot work is an error and never acknowledgeable**; neither is
  what is about one build rather than the file — the archive's answer, the
  cache.
- **An acknowledgement nothing raises** is a warning of its own.
- **Each file acknowledges what is raised at its own lines**: the project's
  `acknowledge` answers a warning raised at a line of the project's file,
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
| `socket` | Where a network reaches the machine: a card's hardware address, its PCI slot, or a bond | `port`, `interface`, `nic` |
| `dataset` | A ZFS dataset of a pool, mounted at its `path` | `subvolume` (but a btrfs filesystem's, which `mounts` names) |
| `url` | Where something is, as a URL with its scheme: a kiosk's page | `to`, `address` |
| `reachable` | The ports that answer, in a test | `exposed` |
| `size` | How much room something may take at most: a journal's | `max_size`, `limit` |
| `capacity` | The room a disk the build makes offers, sparse until written: a virtual machine's pool's partition -- an extent, not a bound | `size`, `disk_size` |
| `from`, `to` | Where something starts and where it goes | `source`, `destination`, `src` |
| `reachable_from` | The networks that reach a thing | `allowed_from`, `expose` |
| `user` | An account the machine has, by name | `account`, `owner` (but a file's owner) |
| `command` | A program to run, as a list | `exec`, `cmd`, `run` |
| `timeout` | How long something may take before it is stopped | `limit`, `deadline` |
| `every` | How often something is done | `interval`, `period` |
| `at` | A time of day something is done | `time`, `when` |
| `upload`, `download` | A rate held one way: what a network sends through a machine, and what comes back to it | `egress`, `ingress` |
| `keep` | How long something is kept | `retention`, `max_age` |
| `description` | Text for a human reader | `comment`, `summary` |

And the values, which are words of the language as much as the keys are:

| Value | Means | Not |
| --- | --- | --- |
| `consumer`, `provider` | A machine's role on a network: it joins it, or it runs it -- addresses, names, time | `client`, `server` |
| `none`, `outbound`, `exposed` | What the internet is to a network: not there, behind it, reaching into it | `public`, `private` |
| `dhcp` | An address a network hands the machine | `auto` |
| `generate` | A key the build makes, in the field that holds its public half | `auto`, `random` |
| `installation`, `vm` | How the image reaches its machine | `pxe`, `bare_metal` |
| `tpm`, `passphrase`, `hypervisor` | How the vault opens at boot: `tpm` the one regular way (Q-405), a virtual machine's through its vTPM once M8.4 builds it, when `hypervisor` goes and `passphrase` stays the recovery path alone | `auto` |

## Where each rule is held

| Rule | Held by |
| --- | --- |
| Values' forms | The schema's types: one type and one reader for each kind of value |
| Names' grammar | One reader for every name |
| Keys in `snake_case`, the glossary's words | The contract stage, walking every field of the schema (`check_schema_words`) |
| No former spelling read | The schema's types: every block refuses a key it does not take, naming the keys it does (`tests/spellings.rs` refuses each spelling withdrawn) |
| Every field's kind, what its absence means, and why a required one is; one kind for one word; an identity required; no opening and no settings block's field required | The contract stage: [`fields.md`](fields.md), a section for each file, held to the schema's walk of that file (`check_field_kinds`, `ci/field-kinds.py`), which refuses a table broken each way first |
| No second dialect | The schema's types: what a person writes is a project file and a machine's file (`project::MachineFile`); what atomos assembles of them (`schema::Config`, a machine's `Network`) has no reader from text |
| The examples write no default (D7) | A test: every value an example writes is held to the default the table names for its field (`no_example_writes_a_default`), and every one-word default the table names is held to the schema's own (`the_table_s_defaults_are_the_schema_s`) |
| Blocks' plurals, one word for one thing | Review: a word's sense is not a program's to judge |
| Nothing written where nothing is meant | The check, on the text, after every field's own |
| One type per field, a source per field | The schema's types |
| References resolved | The check, before anything is built |
| A domain wherever a network is served | The check, at the network's `role` |
| A network's subdomain hides no name in use | The check, at the subdomain or the network's name, on the machine and across the project (`subdomains_hide_no_name`), naming the name's line |
| Acknowledgements | The warnings' catalogue: each warning says whether it weakens security |
| Every example follows them | Every whole configuration in the documentation is checked |
| A secret is a reference to an entry a person names | The schema's `vault:` reference, checked at every field that holds one |
| A class provides nothing, has no fixed address, ends no link | The check, as the project assembles the machine (`project::assemble`): the network's `role` and `address`, the link's `between` |
| Nothing one device makes for itself in a class's image (rule 4) | Its vault: the fields a class can write, each tested to reach only a shared entry (`a_class_s_vault_holds_only_what_every_device_shares`), and the references that cannot name atomos's own entries. What only one machine may say -- a card's address, a kept domain: the check (`nothing_of_one_in_a_class`). Its host name: the project, filled at boot by `atomos-init`; a `hostname` in its settings is refused at its line (`Settings::read_for`, `Naming::ByItsImage`). The machine ID and every host key: the image's audit, for every image. Each refusal is a test of its own (`crates/atomos-config/tests/project/classes.rs`). Not yet: the runtime vault's key, which the installer makes each device's |
| No class pulled by a backup hub (rule 5) | The derivation of the hub's machines (`project::backups`): a single machine alone |
