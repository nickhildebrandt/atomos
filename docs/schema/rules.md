# The configuration's rules

Every rule the configuration language follows, in one place, for every block
there is and every block still to come (round 15, [decided](../planning/decided.md#the-configurations-rulebook)).
A block that breaks one is wrong, and the block changes — never the rule for
one block. Where a rule can be checked by a program it is: the types the
schema is read into hold the values' rules, and a test walks the schema for
the names' ([where each rule is held](#where-each-rule-is-held)).

There is no second spelling of anything and no version of the format: a file
says what this atomos reads, or it is refused. Where a field is rebuilt for
rules that hold together, its former spelling is read once more as what it
meant, translated automatically and said as the warning
[`former-spelling`](../warnings/former-spelling.md), and refused beside its
successor; every such translation is named in [Former spellings](#former-spellings)
and nowhere else (Q-331).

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
- **Rebuilt where it must be.** Until atomos is released, a block may be
  thrown over for rules that hold together; an existing project gets an
  automatic translation or a clear refusal that says what to write instead.

## Former spellings

Each former spelling atomos still reads, what it is read as, and the
decision that changed it. Each translation is said at every `validate` and
build; written beside its successor, the former spelling is refused naming
both lines.

| Former | Read as | Since |
| --- | --- | --- |
| `networks[].public: true` | `internet: exposed` | Q-330 |
| `networks[].public: false` | `internet: none`, the default | Q-330 |
| `storage.pools[].subvolumes[].mount: <path>` | `path: <path>`, as a mount's `path` | Q-331 |
| `backup.every: daily` | `every: 1d`, the default | Q-331 |
| `backup.every: weekly` | `every: 7d` | Q-331 |
| `ssh.users[].name: <account>` | `user: <account>` | Q-331 |
| `postgres.clients[].databases[].name: <database>` | `database: <database>` | Q-331 |
| `networks[].name: <network>`, in a machine's file of a project | `network: <network>` | Q-331 |
| `tests[].from: <machine>`, in a project file, naming one of its machines | `machine: <machine>` | Q-331 |
| `postgres.connections: <count>` | `connections: {concurrent: <count>}`, as a firewall group's | Q-331 |
| `tests[].dhcp: <address>/<prefix>`, a network's range | `dhcp: <first>-<last>`, the run it spans, any host bit cleared | Q-331 |
| `tests[].not: true` | `holds: false` | Q-337 |
| `tests[].not: false` | `holds: true`, the default | Q-337 |
| `wlan: {ssid, passphrase}`, on a network | `wifi: {ssid, passphrase}`, the word `drivers` names the card with | Q-337 |
| `dyndns.protocol: dyndns2` with `server: <url>` | `dyndns2: <url>`, the kind as the field's name | Q-337 |
| `dyndns.protocol: rfc2136` with `server: <server>` | `rfc2136: <server>` | Q-337 |
| `enforce_integrity: <yes or no>`, on a pool | `mirrored: <the same>`: every block kept twice, so that an error is repaired | Q-337 |
| `files[].mode: rw-r--r--`, the symbolic form | `mode: "0644"`, the octal it means | Q-337 |
| `files[].owner: "0"`, `group: "0"` | `owner: root`, `group: root` | Q-337 |

## The files

- **A project** is a directory with one project file, `atomos.project.yaml`,
  and a file for each machine, `<name>.atomos.yaml`. Every atomos undertaking
  is one, a single machine too ([projects](../planning/projects.md)).
- **The project file** holds only what several machines share; **a machine's
  file** holds only that machine. Nothing is said in both.
- A file is YAML, read by YAML 1.2's rules: `true` and `false` are the only
  yes and no, and `yes`, `on` or `y` are text.
- A file is rendered before it is read ([the template language](README.md#the-whole-template-language)):
  its `variables` are looked up and printed into it. What the rest of atomos
  reads is the rendered text, so nothing below meets a template.

## Words

- **Keys are English words in `snake_case`**: `reachable_from`,
  `working_directory`. A key is a whole word, never an abbreviation, but for
  the abbreviations that are the thing's own name: `dns`, `dhcp`, `vlan`,
  `mac`, `ssh`, `tls`, `url`, `vm`, `nts`, `uki`, `pppoe`,
  `ssid`.
- **One word for one thing, everywhere.** An address is `address` — a
  client's in a firewall group as much as a machine's on a network; a network
  named is `network`; a port is `port`. The [glossary](#the-glossary) lists the
  words, and a new field takes one of them before it takes a new one.
- **Enumerated values are `snake_case` English words** (`consumer`,
  `together`), and a term of its owner's keeps its owner's spelling: the
  kernel's bonding modes `active-backup` and `balance-rr`.

## Blocks

- **A block that is a list is named by a plural noun** — `networks`, `users`,
  `tests`, `outputs`; **a block that is one map by a singular noun** — `ssh`,
  `storage`, `postgres`. The one block named for what the file does rather
  than what it holds is `acknowledge`.
- **Nesting only where something belongs to something**: a pool owns its
  subvolumes, a network its peers. Nothing is nested to group fields that
  merely sit well together.
- **What only one kind of thing has is said on that thing**, and what every
  kind has is said the same way on each: `reachable_from` is spelled alike on
  SSH and on a client of PostgreSQL.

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
entries carry an underscore (`ca_root`, `wireguard_<network>`), which no
name has; its subvolumes begin with `atomos-`, which no subvolume's name may;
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
time server, the dynamic DNS server, a backup target -- and where it sits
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
| **A share** | a whole number and `%`: `10%` | `0.1`, `10 %` |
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
  two ways: a machine's `backup.to` is the name of a target the project
  declares, never an address in its place (Q-271) -- an address written there
  is refused, told to declare the target in the project and name it.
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
  internet is to a network, where `public: true | false` left "behind
  somebody else's router" unsaid. A former yes/no stays readable as its old
  spelling, translated automatically, and written beside its successor it
  is refused.
- **Its default is the safe answer.** A yes/no whose other answer weakens the
  machine is written only to say that answer, and only beside an
  acknowledgement ([below](#acknowledging-a-deviation)).
- **Where neither answer is safe for everyone, there is no default** and the
  field is required: `dot_files` on a copied tree, `instances` on a machine. A thing nobody decided about is refused rather
  than guessed.
- **An enumeration, not a yes/no**, where the two answers are not "with" and
  "without" one thing, or where a third answer is conceivable:
  `clients: together | isolated`, `tunnel: split | full`,
  `access: read | write`, `instances: one | many`.

## Present, absent, empty

- **Absent means the default the documentation names**, and the default is
  printed among the build's decisions where it is a decision.
- **A field that does nothing where it is written is refused** (§11b), never
  read and ignored.
- **`null` is refused.** An empty list is refused where the field may be left
  out — it is the absent field with more letters — and written only where
  empty means something of its own: `exposed: []`, no port answers.
- **A list names nothing twice.** The second entry is refused, naming the
  first.

## References

- **A thing is declared once, in its block, and referred to by its name**
  everywhere else (§11c). A reference is the bare name; there is no path, no
  quoting, no `$`.
- **A field holding a reference is named for what it refers to** — `network`,
  `user`, `pool`, `machine` — and the plural for a list of them;
  **or for the relation, where the relation is the point**: `reachable_from`,
  `from`, `to`, `only`.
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
  wireless network every device joins and the backup's two keys, and no
  other field. The entries atomos keeps itself -- the CA's key, a tunnel
  end's key, a machine vault's passphrase -- are each one machine's, and no
  reference can name them. A class provides nothing, so it ends no tunnel
  and issues no certificate; it is at no link's end; its host name is its
  class's and its machine ID's, filled at boot; and its settings carry its
  wiring and disks but no `hostname`, which is refused there at its line.
- **A class's data is each device's** (rule 5): its backup goes to a
  repository of its own under the target's directory, named as the device
  named itself at boot.

## Reachability

- **What reaches a thing is said on the thing reached**, by
  `reachable_from: [<network>, …]`, naming networks the project declares --
  the one the internet reaches into among them, which makes the thing public
  (Q-336). On one the internet is behind and
  does not reach into, it is reached from the network's own subnet alone
  (Q-330). Absent, nothing reaches it.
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
  describe: declare once, refer by name, derive the relationships.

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
| `port` | A port, or a machine's socket where a network is bound | — |
| `from`, `to` | Where something starts and where it goes | `source`, `destination`, `src` |
| `reachable_from` | The networks that reach a thing | `allowed_from`, `expose` |
| `user` | An account the machine has, by name | `account`, `owner` (but a file's owner) |
| `command` | A program to run, as a list | `exec`, `cmd`, `run` |
| `timeout` | How long something may take before it is stopped | `limit`, `deadline` |
| `every` | How often something is done | `interval`, `period` |
| `at` | A time of day something is done | `time`, `when` |
| `upload`, `download` | A rate held one way: what a network sends through a machine, and what comes back to it | `egress`, `ingress` |
| `keep` | How long something is kept | `retention`, `max_age` |
| `size` | How much room something may take | `max_size`, `limit` |
| `description` | Text for a human reader | `comment`, `summary` |

## Where each rule is held

| Rule | Held by |
| --- | --- |
| Values' forms | The schema's types: one type and one reader for each kind of value |
| Names' grammar | One reader for every name |
| Keys in `snake_case`, the glossary's words | The contract stage, walking every field of the schema (`check_schema_words`) |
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
| Nothing one device makes for itself in a class's image (rule 4) | Its vault: the fields a class can write, each tested to reach only a shared entry (`a_class_s_vault_holds_only_what_every_device_shares`), and the references that cannot name atomos's own entries. What only one machine may say -- a card's address, a database the CA certifies, a kept domain: the check (`nothing_of_one_in_a_class`). Its host name: the project, filled at boot by `atomos-init`; a `hostname` in its settings is refused at its line (`Settings::read_for`, `Naming::ByItsImage`). The machine ID and every host key: the image's audit, for every image. Each refusal is a test of its own (`crates/atomos-config/tests/project/classes.rs`). Not yet: the runtime vault's key, which the installer makes each device's |
| A class's backup to a repository per device (rule 5) | The backup module: the repository named as the device named itself at boot |
