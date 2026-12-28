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

**Every rule has an identifier**, `S-<TOPIC>-<n>`, written before it: the
rule level of the one registry of rules ([decision
0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md) §1),
bare and unique across every book of it, never reused or renumbered; a rule
withdrawn keeps its identifier, marked withdrawn, with its reason. A rule
[decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
or an earlier record names by a short label -- P1, N3, D7 -- keeps that
label beside its identifier, and [the table of
identifiers](#identifiers) maps one to the other. A test, a check or the
registry names a rule by its identifier; a refusal's text and the table of
fields still cite a label with its book (`rules.md, D7`) until the checks of
roadmap M3.179 name the identifiers.

## The language

- **S-LANGUAGE-1. The language in one paragraph** (decision 0282 §1). A
  project is a set of **nouns** -- sites, networks, machines, links, pools,
  accounts, services, tests -- each declared once, in a list, under its
  name. A noun has **properties**, each a value of one of the language's
  value types, and **relations** to other nouns, each stated on one side by
  the other noun's bare name. What follows from the relations is derived and
  said; what is a choice is written where it applies; atomos's standard is
  never written but to depart from it, acknowledged. A reader who knows this
  predicts a field's place (S-BLOCK-1, S-FILE-2), shape (S-SHAPE-1), name
  (S-WORD-3 to S-WORD-6, S-REF-2) and what its absence means (the classes,
  [Defaults and absence](#defaults-and-absence)) without the documentation.
- **S-LANGUAGE-2. The audience: a reader of the standards.** "Anyone who
  knows the standards, protocols, references and norms -- a network
  engineer, a systems programmer -- with no atomos or even Linux background,
  can operate, configure and maintain atomos from globally existing,
  standardised terms, not atomos-specific inventions" (translated from the
  owner's German, voice, 2026-12-18). A word, a shape or a refusal that
  such a reader could not read without atomos's documentation is wrong,
  but for a word of atomos's own that S-WORD-3 admits with its reason; the
  glossary says, for every word, the standard or the tool it is read from
  ([S-WORD-3](#words)).
- **S-LANGUAGE-3. State and alternatives are written; only wiring is
  derived.** Whatever holds state or could be decided differently is
  written; only wiring without alternative is derived and printed -- the
  boundary proposed to the owner and approved by him: "that sounds better"
  (translated from the owner's German, voice, 2026-12-18). A database
  cluster has its own named entry, with its size and its instances, and
  the application refers to it by its name: the cluster holds state and
  its size is a decision, so both are written; which addresses and ports
  connect the application to it has no alternative, so it is derived and
  said ([Derived, and said](#derived-and-said)). A thing that holds state is entries with a
  `name` (S-SHAPE-2), referred to by its bare name (S-REF-1).

## Identifiers

The labels of decision 0282 and the earlier records, and the identifier
each rule has. The labels are not unique across the registry -- decision
0264's checks and the ports' records use `C1` and `D1` too -- so outside
this book a label is written with its book (`rules.md, D7`), and a check or
a test writes the identifier.

| Label | Identifier | Label | Identifier | Label | Identifier |
| --- | --- | --- | --- | --- | --- |
| P1 | S-BLOCK-1 | D1 | S-CLASS-1 | S1 | S-SHAPE-1 |
| P2 | S-FILE-2 | D2 | S-CLASS-2 | S2 | S-SHAPE-2 |
| P3 | S-REF-2 | D3 | S-CLASS-3 | S3 | S-SHAPE-3 |
| N1 | S-WORD-1 | D4 | S-CLASS-4 | S4 | S-SHAPE-4 |
| N2 | S-WORD-2 | D5 | S-CLASS-5 | S5 | S-SHAPE-5 |
| N3 | S-WORD-3 | D6 | S-CLASS-6 | Y1 | S-BOOLEAN-1, withdrawn into S-BOOLEAN-6 |
| N4 | S-WORD-4 | D7 | S-CLASS-7 | Y2 | S-BOOLEAN-2 |
| N5 | S-WORD-5 | D8 | S-CLASS-8 | Y3 | S-BOOLEAN-3 |
| N6 | S-WORD-6 | D9 | S-DOC-1 | Y4 | S-BOOLEAN-4 |
| E1 | S-ERROR-1 | rule 4 | S-INSTANCE-4 | Y5 | S-BOOLEAN-5 |
| G1 | S-EXTEND-1 | rule 5 | S-INSTANCE-5 | Y6 | S-BOOLEAN-6 |
| C1 | S-FORM-1 | rule 3.1 (round 15, refined by Q-338) | S-ACK-2 | T1 to T5 | S-SUBST-1 to S-SUBST-5 |
| N1 for "One word, one kind" | S-CLASS-13 |  |  |  |  |

T1 to T5 are [Substitution](#substitution)'s. The former book gave N1 to
two rules, "One word for one thing" (S-WORD-1) and "One word, one kind"
(S-CLASS-13); a record citing N1 for a leaf's kind means S-CLASS-13.

## The principles

The owner's standing rule (Q-331, 2026-12-09), which every block follows and
every rule below serves:

- **S-PRINCIPLE-1. Every sensible case can be said.** A LAN behind
  somebody else's router, a machine that serves an office or a person at
  its screen, one that only reports readings, a cluster, a service the
  internet reaches, several networks and several sites: where a case cannot
  be written, the language is short of a word, and the word is added.
- **S-PRINCIPLE-2. The configuration says what is meant, not how it is
  done.** A field names a property of the machine or the network, never a
  program's option or a file's line; atomos derives the how, and says what
  it derived ([Derived, and said](#derived-and-said)). **Amended
  2026-12-28** by [decision 0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
  (point 5; the owner, D-20261227-1526-26 and D-20261228-0305-9): a
  declared setting a person or a machine may change is preset or locked
  by its program's name and its own in `presets` and `locked`, and a
  foreign program's option reaches the configuration only by an atomos
  word its adapter declares, never by its own name; this rule's wording
  follows with its carrier, 03-presetsyaml.
- **S-PRINCIPLE-3. Every choice written, once, and nothing else.** What has
  a real alternative is written where it applies; what follows from the
  files, and atomos's standard, are not. Everything stands at least once
  and at most once, without boilerplate (the owner, 2026-12-17, Q-518;
  [Defaults and absence](#defaults-and-absence)). Names and values read
  without the documentation.
- **S-PRINCIPLE-4. One thing, one spelling, everywhere.** The same property
  is written the same way in every block -- `reachable_from` for who may
  reach a thing, a port as `tcp/<n>`, a network by its name -- and a block
  that needs it takes the word that exists rather than a new one.
- **S-PRINCIPLE-5. Guards stay fixed, and are checked across the project.**
  Above all for networks and the firewall: `validate` names a dangerous
  combination over every machine of the project, says why it is dangerous
  and what is right. Dynamic where it can be, never at the cost of a guard.
- **S-PRINCIPLE-6. Rebuilt where it must be.** Until atomos 1.0, a block may
  be thrown over for rules that hold together; an existing project gets a
  clear refusal that says what to write instead, and nothing reads the old
  spelling.
- **S-PRINCIPLE-7. Services, never ports** (Q-336). A configuration says
  which service is reachable, how and from where, and the firewall follows:
  a service says the application protocol it `speaks`, from
  [atomos's catalogue](protocols.md), whose standard gives its ports and
  whose judgement the risk analysis reads. A port number is written only
  where the software listens elsewhere than its protocol's standard, a
  difference of the environment, as WireGuard's `port` is.

## The files

- **S-FILE-1. A project** is one directory: one project file,
  `atomos.project.yaml`, an **image file** for each entry of its
  `machines`, `<name>.atomos.yaml` -- one file describes one image, which
  one machine or many devices install -- and the files those name. Every
  atomos undertaking is one, a single machine too
  ([projects](../planning/projects.md)). An image file stands beside the
  project file unless its entry's `file` names a path below the project's
  directory; folders order the files and mean nothing to atomos, and
  machines are grouped by `sites`, never by folders.
- **S-FILE-2 (P2). Every key has one home.** What holds for every image of
  the project stands once at the top of the project file; a fact of a
  place on its site; where an image stands and how many there are -- its
  `name`, `file`, `site`, `room` and `instances` -- on its entry; what one
  build is and does in its image file. What differs between devices
  installed from one image is an installation fact, and people and their
  membership in roles are runtime data. Nothing is said in two homes: no
  project value is a default an image file overrides (Q-518). A key
  written in a home not its own is refused at its line, naming its home.
  The table of every key and its home is [decision 0282's
  layout](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md#amended-2026-12-25-the-projects-layout)
  (L2), which a test holds to the reader's types.
- **S-FILE-3. An image file is named after its entry**,
  `<name>.atomos.yaml`, and its entry writes no `file` where it is.
- **S-FILE-4.** A file is YAML, atomos's subset of YAML 1.2 (decision 0126),
  read by atomos's own reader: one spelling for each kind of value --
  `true` and `false` the only yes and no, a number in decimal digits, `~` or
  `null` or nothing for no value -- and everything else text; `yes`, `on`,
  `0x1f` and `+5` are text, and refused where a yes or no or a number goes.
  No anchors, aliases, tags, document markers or folded text (`>`); text
  over several lines is a literal block (`|`). A refusal names its line and
  column and what to write instead.
- **S-FILE-5. A file's variables are substituted, never templated**
  ([Substitution](#substitution), S-SUBST-1 to S-SUBST-5; [the
  example](README.md#substitution-never-templating)): the file is read as
  YAML first, and what the rest of atomos reads is the file as read with
  the values in it, so nothing below meets a template.

## Three kinds of data

What a project's administrators and people decide, and what its devices
and services report, is of one of three kinds, and each is changed in its
own way and in no other (Q-356, the owner, 2026-12-12):

- **S-DATA-1. Configuration** is what this page rules: the project's files, YAML,
  changed by editing them and `atomos publish`, built and tested end to
  end before any machine runs it. A project is atomos's own project store,
  not a Git repository (Q-491).
- **S-DATA-2. Runtime data** are records of registered kinds -- people, groups,
  devices, assignments to roles, VPN profiles, print rights, and kinds to
  come -- changed online through the management API (Q-354), each change
  acting at once and recorded in the ledger. No project file writes one.
- **S-DATA-3. Observed state** is what devices and services report: measured, and
  never set.

**Amended 2026-12-28** by [decision 0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(points 2 and 4; the owner, D-20261227-1526-26 and D-20261228-0305-9): a
person's own data -- documents and preferences -- is a kind beside the
three, changed by the person alone and never read by the project, which
reaches preferences only by presets and locks; and a machine's selections
of its keyboard layout and time zone change at run time within the
bounds the configuration sets. Their rules' text follows with their
carriers, 03-presetsyaml and 03-selectionsrecord.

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

- **S-DATA-4. Rights arise only in configuration** (Q-356): an administrator's is one
  of the five the signed administrator list holds (Q-482, [decision
  0096](../decisions/0096-the-administrators-rights.md)), and a person's
  comes through a role -- roadmap M3.34's `roles`, with which role, group
  and right are told apart.
- **S-DATA-5. Runtime data change only through the management API**, at once, and
  every change is recorded in the ledger (Q-354, Q-356); no API of atomos
  changes configuration ([the API standard](../api/standard.md), API-001).
- **S-DATA-6. Observed state is reported and measured, never set**: neither a file
  nor an API writes it.
- **S-DATA-7. A device's command line creates no persistent state outside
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

- **S-WORD-1 (N1). One word for one thing, everywhere, values included.** An
  address is `address` — a WireGuard peer's as much as a machine's on a
  network; a network named is `network`; a TCP or UDP port is `port`, and a
  machine's connector for a network its `socket`. The [glossary](#the-glossary)
  lists the words and the values, and a new field takes one of them before
  it takes a new one.
- **S-WORD-2 (N2). Values name properties, never programs**: a kiosk's
  `display: graphical` or `text`, not the name of the compositor. A
  program's name is written only where a package is meant, `package: nginx`.
  A person choosing which apps a desktop has names the app, since the app is
  the thing chosen (`applications: [text_editor]`); a service is still
  named by its property, never by its program.
- **S-WORD-3 (N3). General words first.** Every key is a row of the
  glossary, and each row names its source: a standard (an RFC, IEEE, ISO,
  BSI), an established tool's term (Linux, systemd, Debian, OpenSSH,
  Kubernetes, WireGuard), or plain English. A word of atomos's own coining
  is admitted only where no general word names exactly the thing, and its
  row says why. Enumerated values are rows too, except where a catalogue
  owns them -- the findings, the threat feeds, the rights, the hardware
  families, an owner's spelling (`active-backup`) -- whose row names the
  catalogue. *Why:* a reader who knows the standards reads the file
  (S-LANGUAGE-2; the owner, 2026-12-22 and 2026-12-18; Kubernetes' API
  conventions and Google's API review hold the same).
- **S-WORD-4 (N4). One word, one sense, one shape, one type** across the
  project file, the image file and the settings file. Four variations
  are stated, and nothing else:
  - a *relation word* (`from`, `to`, `by`, `of`, `between`) refers to what
    its entry relates (S-REF-2) -- a path or a network, never a value of
    another kind;
  - a *test's kind* names the thing it asks about, the same noun as where
    that thing is set (`tests.dhcp`, `networks.dhcp`), and holds the asked
    thing's identifier;
  - a *term of its owner* keeps its owner's spelling in each owner's domain
    (a file's `mode`, POSIX's; a bond's `mode`, the kernel's);
  - a *reference named for its list* holds, as references (S-REF-2), names
    of the entries of the list whose word it is, declared in a block that
    encloses it or at the file's top -- an allowance's `networks`, a
    right's `machines` and `sites` -- where the list itself holds entries.

  Shape and type are checked; sense is review. *Why:* S-WORD-1, with its
  exemptions written as rules rather than left unbounded -- unbounded, they
  hid `holds` (a pool's contents and a test's polarity) and `link` (a
  WireGuard link and a test of a symbolic link). The fourth: the list's
  word read where its names are listed is the reading S-REF-2 gives a list
  of references, and the shape the kinds check of the table of fields
  already treated as one word (the coordinator, 2026-12-23).
- **S-WORD-5 (N5). Portable words.** No key and no enumerated value is a
  word another common reader of YAML types as other than text: `y`, `n`,
  `yes`, `no`, `on`, `off`, `true`, `false`, `null`, in any case. *Why:*
  `on:` is read as `True` by PyYAML and flagged by yamllint (measured, the
  research of decision 0282); people's CI, editors and scripts read these
  files too.
- **S-WORD-6 (N6). One word at both levels names one noun**: declared in
  the project (`networks: - name:`), attached or used in an image file
  (`networks: - network:`). The glossary row of each such word names both
  sides. *Why:* Docker Compose's top-level and
  service-level `networks` and `volumes`, the established reading.
- **S-WORD-7. Keys are English words in `snake_case`**: `reachable_from`,
  `working_directory`. A key is a whole word, never an abbreviation, but for
  the abbreviations that are the thing's own name, such as `dns`, `dhcp`,
  `vlan`, `ssh`, `tls`, `url`, `vm`, `nts`, `uki`, `pppoe`, `ssid`.
- **S-WORD-8. Enumerated values are `snake_case` English words**
  (`consumer`, `outbound`), and a term of its owner's keeps its owner's
  spelling: the kernel's bonding modes `active-backup` and `balance-rr`.

## Blocks

- **S-BLOCK-1 (P1). A field sits on the noun whose property it is.**
  Nesting only where something belongs to something: a pool owns its
  datasets and its size, a network its peers. A block that wraps a single
  list, or groups fields only because they sit well together, owns nothing
  and is not written: the machine's `keyboard` and `locale` are its own
  fields, its `pools` a list of the file's.
- **S-BLOCK-2. Entries are named by a plural noun** — `networks`,
  `users`, `pools`, `datasets`; **a block by a singular noun** — `ssh`,
  `kiosk`, the project's `backup`. The one block
  named for what the file does rather than what it holds is `acknowledge`.
- **S-BLOCK-3. What only one kind of thing has is said on that thing**, and
  what every kind has is said the same way on each: `reachable_from` is
  spelled alike on SSH and on a service.

## Names

What the operator names — a machine, a network, a pool, a peer, a
vault entry, a test, a variable — is one grammar:

- **S-NAME-1.**
  - **lowercase letters `a`–`z`, digits and hyphens**, beginning with a
    letter and not ending with a hyphen;
  - **at most 63 characters**, which is one DNS label: machines become host
    names, `<name>.<domain>`;
  - **at most 15 for a network**, which is what an interface name holds;
    and a network's, a bond's or a link's name is never `all` or
    `default`, which the kernel keeps for the settings of every interface
    and of a new one (M3.388).

  No underscore anywhere: a name that becomes a host name cannot carry one,
  and a grammar that held for some names and not others would be one more
  thing to remember. An account's name follows the same grammar, which is
  Debian's own with the underscore left out.
- **S-NAME-2. What atomos names itself is told apart by its spelling**: its
  vault entries carry an underscore (`ca_issuing_<machine>`, `wireguard_<network>`,
  `backup_host_<machine>`), which no name has; its datasets begin with
  `atomos-`, which no dataset's name may; a network's WireGuard interface
  ends in `-wg`, which no network's name may; a cluster member's pods'
  interfaces begin with `veth`, as flannel names them, which no network's,
  bond's or link's name may (decision 0309, amended 2026-12-24). So nothing
  the operator names is ever one of atomos's own.
- **S-NAME-3. A name is unique among the things of its kind** — machines,
  networks and sites in a project; pools, users and tests on a machine --
  and a machine and a network of a project never share one.
- **S-NAME-4. A machine that serves a network has the instance's domain**
  (Q-278): the names it hands out there -- its own, its clients', and the
  certificates the internal CA issues for them -- are under it, and a name
  made up beside it would be one nobody owns. So `domain` is required
  wherever a network is served, and a file that says `role: provider`
  without it is refused at that `role`. A home takes `home.arpa` (RFC 8375),
  an office a subdomain of the company's own; a machine that only joins
  networks needs none.
- **S-NAME-5. A network's subdomain hides no name in use** (decision 0076).
  Its resolver holds the subdomain -- the one it declares, or its name where
  it hands addresses out -- as a zone of its own, answering in it its
  clients' leases and nothing else. So a subdomain is refused where it is a
  name the configuration uses -- a machine's, or one a machine serves or
  reaches by name: its tests' sites, pages, audits and asked names, the
  kiosk's page, a time server, the dynamic DNS server -- and where it sits
  above a name a machine serves other than its own name there. Every field
  that names a host is collected in one place, `Config::names_in_use`, as
  every secret is in `Config::references`: a field added that names one is
  added there.

## Values

- **S-VALUE-1. A value is written in the one form of its type:**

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
| **A file of the project** | its path from the file that names it, no `..`, no link on its way leading out: a configuration takes no file from the build machine (D-20261224-1424-2) | an absolute path, `~`, a variable of the shell; a secret file, which is the vault's |
| **A URL** | absolute, with its scheme: `https://intranet.example.com/`; read as written and shown by every refusal without its user, password, query and fragment, and without any text where it holds an `@` (value `url`, REQ-CONFIG-727) | a host alone |
| **A mail address** | RFC 5322's plain form: a dot-atom local part, `@`, a domain of two labels or more in lower-case letters, digits and hyphens -- `ada@example.org`, 254 characters at most | a display name, a quoted local part, an address literal, a capital in the domain |
| **A program to run** | a list: the program by its absolute path, then each argument — `[/usr/bin/git, rev-parse, HEAD]` | a string, a name looked up on `PATH` |
| **A secret** | a reference, `vault:<entry>` | the secret itself |
| **A time of day** | `HH:MM`, 24 hours, in the machine's timezone: `03:30` | `3:30am` |
| **A span of the day** | two times of day joined by `-`, from the first minute up to the second: `03:00-05:00`; across midnight where it ends before it begins, `23:00-01:00` | `3:00-5:00`, `03:00 - 05:00`, a span that begins where it ends |
| **A weekly time** | windows joined by `, `, each days and a span -- a day's whole English name or a range of two with `-`, then `HH:MM-HH:MM`, `24:00` the day's end: `monday-friday 07:00-19:00, saturday 08:00-12:00`; or `always` | `Mo-Fr 07:00-19:00`, `weekdays`, `24/7`, windows that share a minute, the whole week in windows |

- **S-VALUE-2. Every one of these is a type of its own in the schema, with
  one reader**, so that a size is a size wherever it is written and one parser
  says what is wrong with one. A time of day and a span of the day are read
  by the network plan's reader (`atomos_network_plan::minute_of_day` and
  `Span`), the one a weekly time's spans are read by too and the Network
  Manager reads a session's renewal by. A port whose protocol the field
  says is the one form with two types for one word; S-WORD-4 ends it
  (roadmap M3.177: `port: udp/51820`).

## Shapes

- **S-SHAPE-1 (S1). The shapes are closed**: a *value* of a value type; a
  *reference* (a bare name); *references* (a list of bare names); *values*
  (a list of values); *entries* (a list of maps for one noun); a *block* (a
  map for one noun: a part, a feature or a record); a *variant*
  (S-SHAPE-3). A variable's `value`, which is data, is the one field of any
  shape. No field of two shapes, no map keyed by data. *Why:* Kubernetes'
  API conventions ("all YAML keys are fields"; a value of an integer or a
  string an anti-pattern); Compose's short and long syntaxes, two to learn.
- **S-SHAPE-2 (S2). A named collection is entries, its identity key
  first**: `name` where the entry declares the thing, the referred kind's
  word where it attaches to one (S-REF-2). *Why:* uniqueness checked,
  an editor's support, no interpolation into a key. `variables` is such a list (roadmap M3.1).
- **S-SHAPE-3 (S3). One of several kinds: the kind is the key.** Exactly
  one of the sibling keys naming the kinds is written, and the fields of
  that kind alone stand beside it: a variable's `value`, `file` or
  `command`; a kiosk's `url` or `command`;
  `dyndns2` or `rfc2136`; a test's kind; a threat entry's `feed` or
  `collection`. Two, or none, are refused, naming
  both. *Why:* each source a field of its own, made the one pattern, as
  serde's external tagging writes an enumeration.
- **S-SHAPE-4 (S4). A list is a set unless its row says it is ordered, and
  why.** The pools, partitioned in the order they are declared (Q-070), are
  the one ordered list a person writes; a way out's order is its
  `priority`. A program to run is one value (S-VALUE-1), its arguments in
  their order, and a record's history, which atomos's commands write, runs
  oldest first. A set is read
  into a sorted set, so that its written order cannot reach the image.
  *Why:* order reaches the image today where nothing says it should -- the
  `authorized_keys` lines, the forwarding rules' order, the tests' report.
- **S-SHAPE-5 (S5). A block is written for a real noun**: a part every
  machine has (the journal, the firewall, the project's time), a feature
  its presence turns on (SSH, a kiosk), or a record. Such a block may hold
  a single field. A block that only groups fields, or wraps one list of
  something else's, is not written (S-BLOCK-1). Depth is at most four
  levels. *Why:* it reconciles S-BLOCK-1's wording with the parts and
  features of decision 0100; the deepest configuration measured is four.
- **S-SHAPE-6. A field has one type, and a text is read one way.** Never a
  text or a list, a number or a map: two shapes are two syntaxes to learn
  and two paths to test. Nor one text read two ways: a link's `between`
  names machines of the project, never an address in their place (Q-271).
- **S-SHAPE-7. A rate held each way alike is `rate`; held apart, `upload`
  and `download`** — each a field of its own, never `rate` as a map.
- **S-SHAPE-8. A reserved word inside a field's own domain** stays where it
  names a source or an act the field's value type can never spell, and its
  glossary row says so: a network's `address` is an address or `dhcp` -- no
  address is `dhcp` --, a WireGuard peer's `key` a public key or `generate`
  -- no key is `generate`. Such a word is no second type: the value is text
  either way, and the word cannot be mistaken for a value. A reserved word
  that switches something off fails the test -- `tls_name: none`, a name
  field whose word turns encryption off -- and becomes a yes/no beside it,
  `tls: false` (decision 0282 §3, roadmap M3.178).

## Yes, no, or one of several

- **S-BOOLEAN-1 (Y1). Withdrawn into S-BOOLEAN-6** (2026-12-23): it said
  that a yes/no names the property positively, never `enable_…`,
  `disable_…`, `no_…` or `use_…`, which S-BOOLEAN-6, decision 0282's Y6,
  says sharpened; one rule under two identifiers would be held twice.
- **S-BOOLEAN-2 (Y2). Where a yes/no would hide a third answer, the field
  names the values** (Q-330, Q-331): `internet: none | outbound | exposed`
  says what the internet is to a network, where a yes/no left "behind
  somebody else's router" unsaid.
- **S-BOOLEAN-3 (Y3). Where one answer protects, that answer is atomos's
  standard** and is never written; the other answer, written, is a
  weakening that holds the build until it is acknowledged (S-CLASS-6):
  `dnssec: false`, `encrypted: false`.
- **S-BOOLEAN-4 (Y4). Where neither answer protects more**, the field is a
  choice or a fact, and written where it applies: `sleep` on a machine that
  provides nothing, `service` on an account, `dot_files` on a copied tree,
  `instances` on a machine.
- **S-BOOLEAN-5 (Y5). An enumeration, not a yes/no**, where the two answers
  are not "with" and "without" one thing, or where a third answer is
  conceivable: `isolation: none | clients`, `tunnel: split | full`,
  `instances: one | many | pair` (a pair refused where it would be built
  until roadmap M21.11, decision 0128).
- **S-BOOLEAN-6 (Y6). A yes/no is named for the property as an adjective or
  a participle** (`tagged`, `mirrored`, `encrypted`, `external`), never
  `is_`, `enable_`, `disable_`, `no_` or `use_`; what its absence means is
  its field's class (S-CLASS-9), like any field's. One exception is stated,
  and nothing else: a test's `holds`, whether the asserted property holds
  or is asked not to, the owner's word (Q-337 d). *Why:* Google's AIP-140
  and Kubernetes' conventions; a noun (`dot_files`, `service`) reads as the
  thing, not as whether it is so. The owner's decision on `holds` stands
  above decision 0282's rule.

## Defaults and absence

**Absence means nothing, never something** (the owner, 2026-12-17; Q-518,
[decision 0100](../decisions/0100-no-implicit-choices.md)). What makes a
machine do something is written in its files, follows from what is
written, or is atomos's standard. A default -- a value filled in where
nothing is written -- does not exist: what was one is now the
*recommendation*, which `atomos init` and the assistant write and
`validate`'s refusal proposes, and which nothing fills in.

- **S-CLASS-9. Every field is of exactly one class**, and its class decides
  what writing it and leaving it out mean:

| Class | The test | Absent | Written |
| --- | --- | --- | --- |
| **Choice** | Two competent operators who know the same facts would rightly write different values, because their purposes or priorities differ: retention, trust, licences, exposure, delivery, how memory is split, a person's preference | Refused wherever the choice applies (D7), with the recommended line to copy | Required exactly where it applies; refused where it does not (§11b) |
| **Fact** | A property of the world atomos cannot know: wiring, an address, a disk count, how the switch is set | Derived from the project where it can be, and said (D8); else assumed conservatively where one assumption is (D5); else refused (D4) | States the fact; refused where it contradicts what is derived |
| **Standard** | The best answer does not depend on purpose: a norm, an RFC, the cryptography standard or a measurement fixes it -- DNSSEC, NTS, clients kept apart, encrypted pools, the connection limits | The standard, documented once, on its module's page and in [what every image has](../build/what-every-image-has.md); where it applies is printed among the decisions | Only as a deviation, a weakening that holds the build until an acknowledgement answers it ([below](#acknowledging-a-deviation)). The standard itself written is refused: it states nothing |
| **Consequence** | Follows from what the files say; another value would contradict them | Derived, and printed among the decisions with the line it follows from ([Derived, and said](#derived-and-said)) | Refused: it follows from a line that is there |
| **Nothing** | The thing does not happen: a feature not turned on, a list with no entries, an opening not made, a narrowing not applied, nothing replaced, nothing shaped | Nothing happens, and the file says so by being silent | Turns the thing on. A protection whose absence would be weaker is never of this class; it is the standard |

- **S-CLASS-10. Outside the classes is the tool's own behaviour**: how long a
  test or a variable's command may take, the status a test expects, where a
  command runs. It shapes no machine, only atomos's verdict, so it is no
  machine's choice: absent, it is atomos's own limit, said wherever it acts
  ("timed out after 10 s, the test's limit").

### The kinds

- **S-CLASS-11.** [Every field](fields.md) is a row of one table, with its
  kind, and the contract stage holds the table to the schema. The kinds are
  the classes named for what a field does:

| Kind | Class | Examples |
| --- | --- | --- |
| **identity** | -- | `name`: a pool's, a dataset's, a test's, a service's. Never absent: required |
| **fact** | Fact | `disks`, `range`, `vlan`, `instances`, a bond's `mode`, an account's `service`, a machine's `address`, `site` and `way_out`, the project's `organisation` and `title` |
| **choice** | Choice | `target`, `keyboard`, `locale`, `sleep`, `file_cache`, `updates.reachable_from`, `vault.unlock`; the project's `language`, `sites`, `retention`'s periods, `time.servers`, `threats`, `backup.every`, `retention.backups`, `plane` and, with a desktop, `location.lookup` |
| **standard** | Standard | `dnssec`, `isolation`, a pool's `encrypted`, a network's `connections`, the project's `brake` limits |
| **consequence** | Consequence | a machine's `file` in the project's entry; the half of a field that does not apply (below) |
| **opening** | Nothing | `reachable_from`, a service's `speaks`, an account's `groups`, a kiosk's `allow` |
| **narrowing** | Nothing | a route's `ports`, an allowance's `networks` (D3) |
| **tool** | the tool's own | a test's `timeout`, `status`, `method` and `network`, a variable's `timeout` and `working_directory` |

- **S-CLASS-12.** A field that holds others is a *list* of one noun, absent
  none; a *feature* block that turns something on, absent off; or a *part*, a
  block for what every machine has whether it is written or not -- the
  `firewall`, the project's `time`, `backup` and `retention` -- which holds
  that part's own fields and is written where one of them is. What atomos's
  own commands write and sign -- the administrators, the recovery key -- is a
  *record*, never written by hand. A key the language once had and whose
  function left it altogether -- `postgres`, when PostgreSQL went to
  CloudNativePG in k3s (Q-362); `client_groups`, when atomos came to manage
  networks alone (the owner, 2026-12-16); `use`, `feeds_key` and the
  project's `firewall` block, which held a `threat_protection` switch alone,
  when every free feed became recommended and the project's `threats` the
  one list (Q-496, Q-518); `dyndns.every`, when it
  became a bound of the standard (Q-518); a machine's `journal`, when its days
  became the security evidence's in the project's `retention` and its size a
  bound of the standard (decision 0160); a test's `logged_by`, when a command
  and the line a unit logs after it became a test's steps (decision 0277) --
  is *removed*: never written, so its absence is nothing,
  and written it is refused at its line, naming the decision that took it
  and what follows it. A key whose meaning went to another key is no such
  row: it is a key nobody knows, refused with the keys its block takes, its
  successor among them (Q-331). A key whose successor says something of
  another kind, which no renaming carries over, is a removal again: a
  service's `ports`, numbers, where `speaks` names the protocol (Q-336).

- **S-CLASS-13. One word, one kind**: a leaf name is of one kind wherever a
  file writes it -- `reachable_from` an opening on SSH as on a service,
  `address` a fact. A word that holds others in one place does so
  everywhere: `users` is a list wherever it is written. An opening and its
  narrowing count as one, the two sides of who reaches what. A field that is
  a choice or a fact where it applies and a consequence elsewhere is of the
  first kind, and where it
  applies is part of its row: `sleep`, free on a machine that provides
  nothing and following from `role: provider` on one that does, is a choice.
  Apart are a record and a removed key, which no person writes, and the
  words of two of [S-WORD-4](#words)'s stated variations, a test's kind and
  a reference named for its list. An identity is always required; a choice
  exactly where it applies; a fact where atomos can neither derive nor
  conservatively assume it (a machine's `site`, refused where the project
  has several); an opening never, but as its block's one field; a standard,
  a consequence, a narrowing and the tool's own never.

### The rules

- **S-CLASS-1 (D1). Absence means nothing, never something.** A feature
  absent is off; a list absent has no entries; an opening absent opens
  nothing; a narrowing absent narrows nothing within what its entry opened
  (D3); a part absent holds the standard and what follows from the files. A
  block or list written empty is refused -- the absent field with more
  letters -- except where emptiness says something of its own: a test's
  `reachable: []`, no port answers; `updates.reachable_from: []`, versions
  by stick alone; the project's `threats: []`, no threat feed taken, a
  weakening acknowledged; `desktop.applications: []`, the desktop's
  session with no application. `null` is refused. Nothing that makes a machine
  do something is filled in where it is not written: a choice is written
  where it applies (D7), a fact where atomos can neither derive nor assume
  it (D4), and the standard only to depart from it (D6).
- **S-CLASS-2 (D2). Choosing the recommendation: the ladder.** What was a
  default is now the recommendation: the best answer, chosen by the first
  rung that applies:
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
- **S-CLASS-3 (D3). A narrowing never opens.** An absent narrowing -- a
  route's `ports`, a kiosk's `deny`, a desktop's `applications` and
  `without` -- leaves what its own entry deliberately opened as it is. It is the single case where absence means
  "more", and only within what that entry opened.
- **S-CLASS-4 (D4). A fact is required where atomos can neither know nor
  derive it, and no assumption about it is conservative**: where a wrong
  guess would change what the thing *is* -- its identity, its data, its
  security -- or leave it not working, without a line that says so.
  `instances` is: a wrong `one` silently clones identities, a wrong `many`
  silently renames and re-addresses a server. So are `dot_files`, a pool's
  `disks`, a bond's `mode` (a wrong guess of LACP leaves a bond that never
  comes up), an account's `service` (person or program), a kiosk's
  `display` beside a `command`, and the name upstream resolvers prove over
  TLS beside `dns.upstream` where atomos does not know the resolvers --
  plain DNS is the deviation `tls_name: none`, acknowledged. Within a block
  the file writes, the block's one field is required to say what it was
  written for (`vault.unlock`).
- **S-CLASS-5 (D5). A fact of the world that is not written is assumed
  conservatively:** the assumption that makes the analysis stricter. Every
  warning that rests on such an assumption says so -- "absent, assumed …"
  -- and names both remedies: state the fact, or take the safe setting.
  A workload's objectives of time -- `tolerable_downtime`, `recovery_time`,
  `recovery_point` -- are facts of which no assumption is conservative and
  none required: absent, none is stated, it is said so, and nothing is
  judged against it (decision 0084; the replication review's D11). Its
  minimum level is assumed by this rule, and its protection needs read
  BSI 200-2's baseline, `normal`.
- **S-CLASS-6 (D6). The recommendation and the risk analysis** (Q-338,
  decision 0154). A recommended value never raises a finding by itself, but
  under D5. A written value that weakens the machine -- a choice away from
  its recommendation, a deviation from the standard -- is a finding that
  holds the build until it is acknowledged
  ([below](#acknowledging-a-deviation)); one that strengthens it is never
  said. The risk analysis decides only whether a finding exists and how it
  is worded -- a pool without a mirror is one only on a machine others
  depend on -- never that one which exists stops holding the build.
  *Written* is for what is somebody's to decide or to know; the analysis
  judges what was written, and never turns a field into a required one.
- **S-CLASS-7 (D7). A choice is written exactly where it applies.** Where it
  applies is itself a consequence of the files: `file_cache` on a machine
  with a pool, `sleep` on one that provides nothing, `holds: [state]` on one
  with several pools, `updates.reachable_from` on a single machine of a
  project that admits an administrator, the backup's `every` and the
  backups' period in `retention` where a pool of the project holds backups.
  Where a choice applies and is not written, `validate` refuses the file
  with the error `choice-not-written` -- every missing choice at once, never
  only the first -- which no acknowledgement answers. Each refusal shows the
  line to copy, with the recommended value and why, and the command that
  writes it (the assistant's, M3.61):

  ```text
  error[choice-not-written]: gw01.atomos.yaml: `keyboard` is not written
   --> gw01.atomos.yaml, after line 14
    |
    | keyboard: us  # the console's layout, for a passphrase typed at boot
    |
    = every choice is written where it applies (rules.md, D7); us is recommended
    = or run, once the assistant is built (M3.61):
        atomos machine set gw01 keyboard=us
  ```

  `atomos init` and the assistant write each choice's recommendation with
  its one-line reason as a comment, beside a line they make and never over
  a person's. Where a choice applies is never weakened to save a line:
  a class (`instances: many`) writes its choices once for every device of
  it, so the lines grow with the variety of a project, not its size.
  The examples write every choice that applies and nothing the standard
  says, and the reference writes the same; a test holds each example to
  it.
- **S-CLASS-8 (D8). A derived fact is said where it is taken.** Writing a
  fact atomos derives states the value; that is no override, and is
  accepted -- a machine's `way_out` on the network the project derives it
  for -- where writing another value is refused at its line. A value that
  rests on what the file says elsewhere is said where it is taken, at the
  line that asked for it: the backup's keys atomos makes are said at the
  hub's `holds` and at the pulled machine's `site`, and a refusal of them
  points there.

And, for every field:

- **S-CLASS-14. A field that does nothing where it is written is refused**
  (§11b), never read and ignored.
- **S-CLASS-15. Nothing is said twice.** A list names nothing twice: the
  second entry is refused, naming the first. A consequence written, the
  standard written, or a choice written outside its home is refused, naming
  where it is said.
- **S-CLASS-16. Every choice has one home, the noun it belongs to**
  (S-BLOCK-1). What is the project's -- whose clocks it trusts
  (`time.servers`), which threat feeds it takes under whose terms
  (`threats`), how often its backups run and how long they are kept
  (`backup`), its sites and their timezones, which machine its Management
  Plane runs on (`plane`), how long each class of its data is kept
  (`retention`, decision 0160), the language its release document is
  written in (`language`, Q-504) -- is the project file's; what is one
  build's -- how its image reaches it, its console's layout, its file
  cache, where its versions arrive -- is its image file's. Nothing is
  inherited or overridden: a choice whose home is the project is refused in
  an image file, naming its home (S-FILE-2, whose table of homes is
  decision 0282's layout).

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

- **S-REF-1. A thing is declared once, in its block, and referred to by its
  name** everywhere else (§11c). A reference is the bare name; there is no
  path, no quoting, no `$`.
- **S-REF-2 (P3). A field holding a reference is named for what it refers
  to** — `network`, `user`, `pool`, `machine` — and the plural for a list
  of them. **It is named for the relation only where one entry refers to
  two things of one kind**: a route's `from` and `to`, a test's `on` and its
  machine; and `reachable_from`, which is the relation every opening has.
- **S-REF-3. Across files, a reference names a machine or a project's
  thing** — a network, a site — by its name, and nothing of another
  machine's but the machine itself. What one machine needs of another's
  services is derived, not referred to
  ([projects](../planning/projects.md#derivation)).
- **S-REF-4. A reference only reads.** Nothing a file writes changes what
  another file says.
- **S-REF-5. Every reference is resolved before anything is built**, and
  one that does not resolve is an error with its file, line and column,
  naming what it could have meant.
- **S-REF-6. A place one program fills and another reads is the filler's**,
  said where it lives -- a dataset of a pool at its `path` -- and never on
  the reader, which names it among what it `reads`, the one form of
  reading. Who may write the place, and with what owner and mode, is a fact
  of the place, written on it by a reference to its owner; never a second
  form of `reads`, nor a key of the reader's that makes the place ("serves
  directory X, created empty" was weighed and not adopted: roadmap M3.128,
  2026-12-25). Of the three ways a place can be said, one is the model: a
  place another program fills is its filler's, a dataset of a pool, and the
  reader's entry only reads it. What a service keeps is no such place: its
  own alone to enter (`0700`), it is read by no other service, and a
  `reads` inside it is refused at its line, naming whose it is.

## Single machine or class

- **S-INSTANCE-1. Every machine entry of a project says how many there
  are** — `instances: one`, `instances: many` or `instances: pair` — and has
  no default
  ([projects](../planning/projects.md#a-single-machine-a-class-or-a-router-pair)).
- **S-INSTANCE-2. Only a single machine, or a router pair, provides
  anything**, is referred to by name, has a fixed address, or has a secret
  made for it at build time; a class's devices are told apart by the
  installer.
- **S-INSTANCE-3. A pair is read as two single machines**, `<name>-a` and
  `<name>-b`, and every rule of a single machine holds for each member; it
  is referred to by the pair's name, never a member's, and it is refused
  where it would be built until roadmap M21.11 and M5.5
  ([decision 0128](../decisions/0128-a-router-pair-shares-its-leases-through-kea.md)).
- **S-INSTANCE-4 (rule 4). Nothing one device makes for itself is in a
  class's image.** A class's vault holds only what every device shares: its
  file and the project's lines it takes reach the vault through the
  passphrase of a wireless network every device joins, and no other field.
  The entries atomos keeps itself -- the CA's key, a tunnel end's key, a
  machine vault's passphrase -- are each one machine's -- a router pair's
  authority, `pair_<name>`, its two members' and no other machine's -- and
  no reference can name them. A class provides nothing, so it ends no
  tunnel and issues no certificate; it is at no link's end; its host name
  is its class's and its machine ID's, filled at boot; and its settings
  carry its wiring and disks but no `hostname`, which is refused there at
  its line.
- **S-INSTANCE-5 (rule 5). A class's data is each device's**: no hub pulls
  a class, whose devices have no fixed address to be reached at (Q-454), and
  nothing else copies a device's pools, so a device lost takes their data
  with it -- [`data-without-backup`](../warnings/data-without-backup.md)
  says so.

## Reachability

- **S-REACH-1. What reaches a thing is said on the thing reached**, by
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
- **S-REACH-2. The internet reaches what is named for it** (Q-336), service
  by service, and the build lists it; where that has no business on the
  internet, the build warns with the reason.
- **S-REACH-3. What one network may reach of another through a machine** is
  that machine's `firewall.routes`, never from a network the internet
  reaches into.
- **S-REACH-4. There is no other way to open anything**: no port field that
  opens, no "everywhere", no flag.

## Secrets

- **S-SECRET-1. A secret is a reference, `vault:<entry>`**, and the field's
  type admits nothing else: a literal password in a file is refused by the
  type, not by a check that can be forgotten on the next field.
- **S-SECRET-2. A key the build may make** is the word `generate` in the
  field that holds the public half.
- **S-SECRET-3. What must differ between devices is never made at build
  time for a class** — machine id, host keys, client certificates,
  WireGuard keys, the device vault's key — and the build refuses to bake
  one into a class's image ([Single machine or
  class](#single-machine-or-class)). The device vault's key waits for the
  installer: until it makes each device's, a class's devices derive it from
  the one vault their image carries.
- **S-SECRET-4. Across the network, a certificate, never a password**
  (Q-264): what is reached over a network proves who connects with a
  certificate of the internal CA or a key, and no field takes a password
  for it.

## Roles and groups

```yaml
# atomos.project.yaml
roles:
  - name: household
    description: The people who run the house's automation
```

Four words are easily taken for one another; each has one sense:

- **S-ROLE-1. A role is configuration** (Q-356): what people may use, declared once
  in the project's file, `roles`, by its name. Permissions arise only in
  configuration ("rights arise only in configuration", in Q-356's words).
  The organisation's people and their groups are runtime data, never
  written in a project's file (Q-356, Q-392); what a role permits is
  written with it, each kind of thing a person may use by the block that
  builds that thing.
- **S-ROLE-2. An Identity group is runtime data**: atomos Identity's people, changed
  online through the management API, acting at once and recorded in the
  ledger (Q-354, Q-356). It permits nothing until it is assigned a role,
  and the assignment is runtime data too, which is to name a role of the
  project's catalogue or be refused (roadmap M6.10).
- **S-ROLE-3. A right is an administrator's**: one of the rights of atomos's
  fixed catalogue, `Right::ALL`, in the signed administrator list (Q-482,
  [decision 0096](../decisions/0096-the-administrators-rights.md), amended
  2026-12-31 by [decision
  0456](../decisions/0456-who-may-do-what-on-a-device-as-one-model.md),
  D-20261229-2236 and D-20261229-2312), the control plane's, which knows
  nothing of Identity (Q-392). A role is never a right: no role is named
  with a right's word, and Identity never grants one.
- **S-ROLE-4. An account's `groups`** are the Unix supplementary groups of an
  account a machine's file declares: the machine's own, never an Identity
  group.

The kinds of thing a role may permit, as their blocks are built: the
dashboards and an application's data, metrics and logs (the owner,
2026-12-22, Q-475 as changed; roadmap M7.6, M6.15), printing (M12.2), and
a person's SSH access to a machine with the key Identity holds for them
(decision 0096, its item 5). What no role ever permits:

- **S-ROLE-5. Root.** Elevation and every action that grants root come from the
  administrator list alone (Q-364 as changed 2026-12-22): a role feeds
  atomos's authority only where nothing it allows grants root.
- **S-ROLE-6. A network.** A device's network follows from its certificate or its
  port, as administrators assign it, and no Identity group maps to one
  (Q-487): neither an opening of the firewall nor a WireGuard profile into
  a network is a role's. What a port or a RADIUS answer gives a device is
  its class (Q-487), in that vocabulary of its own, never a role.

How what roles permit is to be decided, for every kind from the first one
built -- Cedar's semantics, the domain enumerated rather than solved:

- **S-ROLE-7. Nothing without a role.** A person holds what the roles assigned to
  their Identity groups permit, and nothing else; a role absent permits
  nothing (D1).
- **S-ROLE-8. A forbid overrides every permit**, from whichever role, and nothing
  depends on the order roles are written or assigned in -- the rule Q-486
  set for the device policies, deny over allow.
- **S-ROLE-9. Every reference resolved.** A thing a role names that the project does
  not declare is to be refused at its line, naming what it could have
  meant.
- **S-ROLE-10. Derived whole, and every change shown.** The things a role can name
  are finite -- the project's roles, its things, the kinds of access -- so
  `validate` is to derive every role's effective permissions by
  enumeration and print them, and a change to them is to be a finding to
  acknowledge that names its difference: what a role may now reach, and
  what no longer.
- **S-ROLE-11. Held on the data, and recorded there.** A permission is to be enforced
  where the data is served, never only in what a screen shows, and every
  access it allows recorded where it is enforced.

Until a kind is built and Identity assigns roles, a role is its name alone
and nothing holds it: a project that writes `roles` is the held finding
[`unbuilt-roles`](../warnings/unbuilt-roles.md), acknowledged once in the
project's file.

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

- **S-ACK-1. A finding has an identifier, a kind and a page** in
  [`docs/warnings`](../warnings/README.md) (decision 0154). Four kinds:
  *held until acknowledged* -- about the configuration's described
  state --, *operational* -- what an operation met --, *information* and
  *refused*.
- **S-ACK-2. Every finding about the configuration holds the build until
  it is acknowledged** with a reason (the owner's "rule 3.1", 2026-10-25,
  made whole by decision 0154): `atomos validate` and `atomos build` stop at
  it, and the installer at one about the hardware. There is no tier that
  lets one pass; only pure information -- no bearing on security,
  reliability or correctness -- is said as a note and builds.
- **S-ACK-3. The risk analysis decides whether a finding exists, never
  whether it holds** (Q-338). The same setting is harmless on one machine
  and matters on another, by the services it runs, the networks it serves,
  how it is reached, who may log in and the data it holds; how physically
  a machine is protected is no fact of it, as no field says it
  ([decision 0080](../decisions/0080-physical-access-and-the-pin.md),
  amended 2026-12-30: `physical_access` went with the start PIN,
  D-20261230-0026). The analysis (M5.16) gives each machine a
  level -- low, elevated, high, critical, never a number that would claim a
  precision nobody has -- from three factors, each said with its reason:
  how it is reached (a service the internet reaches weighs two, WireGuard
  alone one), whether it carries other machines' traffic (a network it
  serves, a route through it), and whether it keeps data (a database, a
  pool); `atomos validate` shows it as its own section. Redundancy and a
  backup are findings only where it requires them: a pool without a mirror
  Every written weakening is a finding on every machine. The analysis also
  gives every held finding its severity -- low, medium, high or critical,
  from its own impact, the machine's exposure and the project's scale --
  which changes neither its kind nor whether it holds, and one root cause
  is one finding (decision 0154, amended 2026-12-23; roadmap M4.83;
  [severity](../findings.md#severity)).
- **S-ACK-4. An acknowledgement answers one finding**: its identifier and,
  where the entry raises more than one -- one for each pool, network,
  account or port --, its `subject`, which is required there and refused
  elsewhere; and the `digest` of the facts it answers, as the refusal of
  the finding says it to copy, which every finding of the configuration
  requires and one of the hardware refuses: changed facts are a finding
  the acknowledgement does not answer. Written with `expires`, it answers
  until that day. Acknowledged, it is said as acknowledged, with its
  reason, at every build
  ([acknowledging a finding](../findings.md#acknowledging-a-finding)).
- **S-ACK-5. What cannot work is an error and never acknowledgeable**;
  neither is what is about the operation rather than the file -- the
  archive's answer, the cache, a recovery key's use, a test that did not
  run: it is recorded, signed with the run's record, and shown. What
  closes an operational event is the signed word of one administrator who
  holds `full`, in the event's own record, never an acknowledgement
  ([decision 0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md)).
- **S-ACK-6. An acknowledgement nothing raises is refused**, an error at
  its line.
- **S-ACK-7. Each file acknowledges what is raised at its own lines**: the
  project's `acknowledge` answers a finding raised at a line of the
  project's file, for every machine of it, and an image file what its
  build raises.
  on a machine others depend on (Q-337), data no hub of the site pulls; a
  test of an application's behaviour only where the machine is rated
  elevated (said `medium`) or above -- a service of the project's own that
  no test of the machine's asks anything of (`application-without-tests`,
  decision 0277 §9). A single power feed and a single switch are findings
  of the place whose machines share them -- a room, or a site's machines
  that name no room -- one for each place, naming every machine others
  depend on there, where the project's scale makes it severe (Q-613,
  Q-617): `single-power-feed` and `single-switch`, each resting on a fact
  of the building, the machine or the wiring that is assumed one where it
  is not written (D5) -- a place's `power_feeds`, a machine's
  `power_supplies`, read together, and a bond's `switches`; a network
  whose socket is bound at installation has switches nobody can know
  before, and holds no build. Every written weakening is a finding on
  every machine.
  the entry raises more than one -- one for each pool, network, account,
  port or service --, its `subject`, which is required there and refused
  elsewhere.

## Derived, and said

- **S-DERIVE-1. What the whole says, nobody writes**: a value that follows
  from the rest of the project is derived, never asked for — a provider
  used by all where the project has one, the other half of a relationship,
  an address from a name.
- **S-DERIVE-2. Every derivation is printed** among the build's decisions,
  with what it was derived from. Nothing is decided in the shadow (§6a).
- **S-DERIVE-3. No loops, no conditions, no inheritance, no overrides** in
  what the files describe: declare once, refer by name, derive the
  relationships. "No overrides" means that nothing in one file changes what
  another file says; a derived value written states it (D8).

## Errors

- **S-ERROR-1 (E1). A refusal is one of a fixed set of kinds**: an unknown
  key (with the keys the block takes, nearest first), a missing one
  (`choice-not-written`, a required fact), a refused value (with the forms
  the type takes), a duplicate (naming the first), an unresolved reference
  (naming the nearest names), a contradiction (naming every line it
  involves) -- each with its identifier of the catalogue, the file, the
  line and the column, what was expected, what was found, and the line to
  write. A finding held until acknowledged is decision 0154's own kind
  (S-ACK-1), never one of these. *Why:* Kubernetes' field errors and
  rustc's diagnostics; the owner's rule of 2026-09-20 that an error says
  where, what and what to do.

## Substitution

- **S-SUBST-1 (T1). A file is read as YAML first**, by atomos's reader,
  so that it is YAML as written -- for the editor, the assistant and a
  JSON Schema. Substitution happens on the parsed tree, never on text:
  nothing a value holds can make indentation, a key or a line.
- **S-SUBST-2 (T2). A value that is exactly `${name}` takes the
  variable's value with its type** -- text, a number, `true` or `false`, a
  list or a table. Inside a longer text a variable is spliced as text, and
  must be text, a number or a yes/no; a list or a table there is refused at
  the `${`. A key is never substituted (S-SHAPE-2), and `$${` writes a
  literal `${`. Inside `[ ]` or `{ }` a reference is quoted
  (`["${name}"]`), since there `{` and `}` end a plain value; quoted, a
  whole value keeps its type.
- **S-SUBST-3 (T3). What a file or a command gives is data**: it is never
  substituted again, at any depth, and the `variables` list refers to no
  variable. *Why:* the trust rule Ansible 2.19 adopted after its
  template-injection defects.
- **S-SUBST-4 (T4). `variables` is a list of entries** (S-SHAPE-2):
  `name`, one of `value`, `file` and `command` (S-SHAPE-3), and beside them
  `parse`, `timeout` and `working_directory`, the tool's own. A project's
  variables are known in the project's file and in every image file of
  it; an image file's in that file alone; a name in both is refused (no
  shadowing, no override). A variable used nowhere is refused.
- **S-SUBST-5 (T5). An unknown `${name}` is refused at its span**, naming
  the nearest names; every later error about a substituted value names the
  line and column of its `${`. `validate` names each variable and where
  its value came from, never the value (REQ-BUILD-717; decision 0282, T5
  as amended 2026-12-26); no `render` command returns. *Why:* Q-270, "no Jinja in the
  YAML, a `${name}` substitution that stays valid YAML", made precise by
  decision 0282 §4; Helm's, Salt's and Ansible's failures with templated
  YAML.

## The canonical form

- **S-FORM-1 (C1). One canonical form**: keys in the schema's order, a list
  of single words or names in flow style, entries in block style, a scalar
  quoted only where Q-525 requires it, comments kept. A formatter of atomos's,
  planned (M3.183), writes it, and the examples, fixtures and listings are held to it.
  *Why:* every file reads alike, as `terraform fmt`, `gofmt` and `cue fmt`
  make theirs.

## Extending the language

- **S-EXTEND-1 (G1). A new block passes the language before it lands**:
  its words from the glossary or added to it with their source (S-WORD-3),
  its shapes from S-SHAPE-1, its absence from the classes (S-CLASS-9), its
  checks green. *Why:* the owner, "uniform paradigms everywhere". Decision
  0282 named the blocks in design then that it holds to it first: people's
  resources (decision 0275), people's test steps and kinds (decision 0277),
  the host keys of SSH certificates, the password policy's `passwords`, a
  service's health endpoint, the continuity fields (decision 0084), the
  retention classes (decision 0160) and the roles of people (M3.34);
  `physical_access` and `vault.pin`, which it named beside them (Q-585),
  went with the start PIN and are refused as removed fields
  ([decision 0080](../decisions/0080-physical-access-and-the-pin.md),
  amended 2026-12-30; D-20261230-0009, D-20261230-0026).

## The documentation

- **S-DOC-1 (D9). Stated once in the documentation too.** This book is the
  one rulebook; the glossary below is generated from its data,
  [`glossary.yaml`](glossary.yaml); the table of fields, the reference's
  field tables and the JSON Schema are generated from the schema (M3.59);
  [the schema's guide](README.md) teaches by example and links here,
  restating no rule. The manual's page on the language explains these
  rules to a person who uses atomos, and points here; it says nothing this
  book does not, and where the two disagree, this book and the code are
  right. *Why:* four restatements -- this book, the table of fields, the
  schema's guide and the manual's page on the language -- already disagreed
  (decision 0282, the research of 2026-12-22).
- **S-DOC-2. Every whole configuration the documentation shows is one atomos
  reads**, and follows the rules above.
- **S-DOC-3. One vocabulary of the configuration's words**:
  [`glossary.yaml`](glossary.yaml). The manual's terminology
  (`manual/terminology.yaml`) holds the manual's terms of prose -- *uplink*,
  *project file*, *vault* -- and where a term is written in a file, its
  `code` is a key word of the glossary. The words of the command line, the
  code and the interfaces join the same file, never a second one.

## The glossary

The words of the language and what each means, generated from
[`glossary.yaml`](glossary.yaml): a row for every key word of the schema
-- the project's file, an image file and the settings file -- and for
every enumerated value no catalogue owns, each with its source
(S-WORD-3); the values a catalogue owns are its row. A word is one of the
glossary's before a new field takes a word of its own (S-WORD-1,
S-EXTEND-1). The column *Form, shape* gives the word's grammatical form and
its shape (S-SHAPE-1), and, where it has any, its stated variations
(S-WORD-4, S-WORD-6); *departs* marks a word that departs from a rule
today, with what ends it.

<!-- The glossary's tables are generated from glossary.yaml: `ATOMOS_BLESS=1 cargo test -p atomos-config --test glossary` writes them again. -->

### Keys

| Word | Means | Form, shape | Source | Not |
| --- | --- | --- | --- | --- |
| `accelerate` | Which of a pool's work its machine's faster disks take, its `metadata`, its synchronous writes `sync` and a cache of what it `reads`, each required where written `true` and never where `false`. | verb; block | English | `special`, `slog`, `l2arc`, `cache_devices` |
| `acknowledge` | The warnings a file's lines raise that it knows of, each by its identifier and the digest of the facts it answers, with why the configuration is right anyway, in the project's file for the project's lines and in a machine's file for the machine's. | verb; entries | English | `exceptions`, `waivers`, `suppress`, `ignore` |
| `address` | An IPv4 address a machine, a client, a peer or a service has on a network, `192.168.10.5` or with its prefix length `192.168.10.1/24`, or in a test an address a name is to resolve to; a machine's address on a network may be `dhcp`, a word no address spells. *Departs:* Two value types under one word, an address and an address with its prefix length (S-VALUE-1 keeps them apart); roadmap M3.247 decides it. | singular; value | standard: RFC 791 | `ip`, `host` |
| `address_from` | Where a machine behind somebody else's NAT asks what its public address is, an HTTPS URL that answers with the address alone. | singular; value | atomos: No general word names the place a dynamic DNS client asks for its own public address; the clients each coin one (ddclient's `web`, inadyn's `checkip-server`), and the compound says what is asked and that it comes from there. | `checkip`, `web`, `ip_url` |
| `administrator_grants` | The brake's limits, rates such as `2/h` or `10/d`, on administrators added, given another key or more days, or the recovery key replaced, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `administrator_key` | The one key chord that leads out of a graphical kiosk to the second console, two or more of `Ctrl`, `Alt`, `Shift` and `Super` and a function key, joined by `+`. | singular; value | English | `escape_key`, `exit_key`, `hotkey`, `shortcut` |
| `administrator_removals` | The brake's limits, rates such as `2/h` or `10/d`, on administrators taken away or their days cut, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `administrators` | The project's administrators, each with their mail address, their public key, its days, the rights they hold and who admitted them, the one list of who is one. | plural; entries | English | `admins`, `operators`, `owners` |
| `admission` | The digest of the signature over the admission a use of the recovery key made, `SHA256:...`, naming that admission and no other. | singular; value | English |  |
| `admitted` | Who admitted an administrator to their rights, with their signature over the entry, and in a use of the recovery key the administrator that use admitted, by name. *Departs:* An administrator's `admitted` is a block and a use of the recovery key's a reference, two shapes; both records leave the file for the signed ledger (M9.43). | participle; block | English |  |
| `adopt` | Whether the installer takes a pool already on the disks as it is rather than creating it anew, in the settings file. *Departs:* A yes/no named by a verb where S-BOOLEAN-6 asks for an adjective or a participle; roadmap M3.247 decides it. | verb; value | English | `import`, `reuse`, `existing` |
| `advertised_on` | The network the members of a site's cluster know each other by, where they share several at fixed addresses -- the address etcd and the API servers advertise. | participle; reference | tool: Kubernetes | `network`, `cluster_network`, `node_ip` |
| `allow` | The URL prefixes a kiosk's page may go to besides its own origin, `https://*.example.com` for a domain and every name below it, `https://example.com/docs/` for the addresses whose path begins so. | verb; values | English | `allowlist`, `whitelist` |
| `allowances` | The project's names the threat feeds never block, each with why it is safe and for which networks' clients -- every client where it names none -- on the resolver of every machine of the project. | plural; entries | English | `allowlist`, `whitelist`, `exceptions` |
| `allows` | What a declared cryptographic exception lets its server or served name in with, below atomos's cryptography -- `classical_key_agreement` or `tls_1_2`. | verb; value | English | `permits`, `level`, `weak` |
| `anonymous_aggregates` | In the project's `retention`, how long counters and trends with no person in them are kept, a duration in whole days, `397d`. | plural; value | English | `aggregates`, `statistics`, `metrics` |
| `applications` | The applications of the atomos Desktop a desktop session takes, these alone, each by its program's one word in atomos's one table of programs, written in `snake_case` as every value is -- `files`, `text_editor`. | plural; values | English | `apps`, `software` |
| `at_start` | Whether a workload's application migrates its database itself when it starts, rather than by the migrator's `command`. *Departs:* A yes/no named by a prepositional phrase where S-BOOLEAN-6 asks for an adjective or a participle; roadmap M3.247 decides it. | preposition; value | English | `auto_migrate`, `migrate_on_start` |
| `audit` | What a test has an auditor find nothing weak in, asked from `from` at `network`, `ssh` for the machine's SSH server or a TLS server by its name, on port 443 or the port after a colon. | singular; value | English | `scan`, `check` |
| `authenticated` | Whether the answer to a test's `resolves` is to come with the resolver's statement that it checked the answer's DNSSEC signatures, the AD bit. | participle; value | standard: RFC 4035 | `validated`, `secure` |
| `authentication` | The method by which a PPPoE session proves who it is to the provider, `pap`, `chap` or `ms_chap_v2`, negotiated strongest first where it is not written. | singular; value | standard: RFC 1661 | `auth`, `method` |
| `authorities` | The certificates of the organisation's own authorities, each in PEM, which every machine of the project trusts for the project's domain and every name below it alone -- its people's programs and browser, never atomos's own fetches. | plural; values | English | `cas`, `roots`, `trusted_roots`, `certificates`, `trust`, `anchors` |
| `authority` | The certificate of the authority that certifies the telemetry receiver outside the project's domain, in PEM, the one authority its certificate is checked against. | singular; value | English | `ca`, `ca_certificate`, `trust`, `root` |
| `availability` | The protection need of a workload's availability, derived from `tolerable_downtime` by the bounds atomos fixes after the example of BSI 200-2's categories, printed and never written. | mass; value | standard: BSI 200-2 | `uptime`, `sla` |
| `backed_up` | Whether what an entry that keeps data holds is backed up, the standard, written only `false`. | participle; value | English | `no_backup`, `ephemeral`, `skip_backup` |
| `backup` | How often the project's machines are backed up, written where a pool of the project holds backups; how long their hub keeps a backup is `retention`'s `backups`. | singular; block | English | `backups`, `schedule`, `retention` |
| `backup_reductions` | The brake's limits, rates such as `2/h` or `10/d`, on backups deleted, retention cut, a backup destination taken away or a deletion lock lifted, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `backups` | In the project's `retention`, how long a hub keeps a backup -- how far back a restore reaches -- a duration in whole days from the backup's `every` to `3650d`, `90d`, written where a pool of the project holds backups; no class of data, but the backups' period beside them. | plural; value | English | `keep`, `max_age`, `backup_retention` |
| `because` | Why something is right anyway, a sentence on one line, for an acknowledged warning, a name the threat feeds let through, or a confirmed use of the recovery key. | conjunction; value | English | `reason`, `comment`, `justification` |
| `between` | The two machines of the project a link joins, by their names. | preposition; references; a relation word | English |  |
| `blank_after` | How long a kiosk's screen stays lit with nobody touching the machine before the compositor turns its output off. | participle; value | English | `screen_timeout`, `idle_timeout`, `dpms`, `blank` |
| `body` | The content a request carries in a test, a file of the project by its path from the file that names it, read by `atomos test` and never put into the image. | singular; value | standard: RFC 9110 | `data`, `payload`, `content` |
| `bonds` | Network adapters bundled into one link by the Linux kernel's bonding driver, each bond by its name for a network's `socket` to name, in a machine's file and, by the adapters' hardware addresses, in its settings file. | plural; entries | tool: the Linux kernel's bonding driver | `teams`, `lags`, `aggregates` |
| `brake` | The velocity brake, for each class of security-critical acts how many one administrator, and all administrators together, may make in an hour and in a day before the next waits for an approval. | singular; block | atomos: The owner's word for the mechanism (Q-481, one global velocity brake); "rate limit" already names a service's limits per client. | `rate_limit`, `throttle`, `quota` |
| `buckets` | The project's buckets, each declared once under its name, its name in the S3 API too, and named by the workloads whose objects they keep. | plural; entries; a reference named for its list | tool: Amazon S3 API | `object_stores`, `storage` |
| `by` | The machine of the project a project's test is asked by, or the administrator who admitted, vouched for, confirmed or replaced something, by name. | preposition; reference; a relation word | English |  |
| `cache` | How much of the build machine's disk the project's builds may keep in the build cache, kept to what an image or a record still uses where it is not written. | singular; block | English | `build_cache`, `store` |
| `capabilities` | The capabilities a service of the project's is granted beyond the baseline, each by the kernel's name, `CAP_NET_ADMIN`, each a held finding. | plural; values | standard: capabilities(7) | `privileges`, `permissions`, `rights` |
| `capacity` | The room a virtual machine's pool's partition offers on the disk the build makes, sparse until written, an extent and not a bound. | singular; value | English | `size`, `disk_size` |
| `certificate_revocations` | The brake's limits, rates such as `2/h` or `10/d`, on certificates revoked, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `collection` | The organisation's own TAXII 2.1 collection a threat entry takes instead of a feed, by its URL. | singular; value | standard: TAXII 2.1 (OASIS) | `feed_url`, `taxii`, `source` |
| `command` | A program to run with no shell, as a list of its absolute path and its arguments, for a variable's value on the build machine, a service, a kiosk's application, a workload's container or its migrator, or a test that holds where the program ends with 0. | singular; values; a test's kind | English | `exec`, `cmd`, `run` |
| `concurrent` | How many forwarded connections each client of a network may have at once. | adjective; value | English | `max_connections`, `limit`, `at_once` |
| `confidentiality` | The protection need of a workload's data against disclosure, `normal`, `high` or `very_high`, BSI 200-2's three categories. | mass; value | standard: BSI 200-2 | `secrecy`, `classification`, `sensitivity` |
| `confirmed` | An administrator's confirmation that a use of the recovery key is known, with why it is right and their signature over both. | participle; block | English |  |
| `connection_limit` | How many of its cluster's connections a database may hold at most. | singular; value | tool: PostgreSQL (CREATE DATABASE ... CONNECTION LIMIT) | `max_connections`, `connections` |
| `connections` | What each client of a network may have forwarded through its provider, connections at once and new ones a second, where it differs from what every client may. *Departs:* A block named by a plural noun where S-BLOCK-2 asks for a singular one; roadmap M3.247 decides it. | plural; block | English | `conntrack`, `limits` |
| `containment` | The brake's limits, rates such as `2/h` or `10/d`, on machines contained, by one administrator or under `project` by all together. | mass; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. | `quarantine`, `isolation` |
| `contains` | What a test's `file`, page or a unit's `journal` is to hold, a line or a part of one. | verb; value | English | `matches`, `includes`, `pattern` |
| `countries` | The countries the internet may reach a service's ports from, each by its ISO 3166-1 alpha-2 code in capitals, narrowing a network in `reachable_from` that the internet reaches into. | plural; values | standard: ISO 3166-1 alpha-2 | `geoip`, `regions` |
| `country` | The country a site is in, by its ISO 3166-1 alpha-2 code, written where its time zone is several countries' and a radio is at it, and the regulatory domain its radios obey. | singular; value | standard: ISO 3166-1 alpha-2 | `regdomain`, `region` |
| `created` | The day a key was made, `YYYY-MM-DD`, an administrator's key, a key it renewed, the recovery key or one the recovery key replaced. | participle; value | English | `issued`, `since`, `date` |
| `credentials` | The secrets a service is handed as it starts, each by the name its program reads it under and the vault's entry it is, into its own credentials directory. | plural; entries | tool: systemd.exec(5), credentials | `secrets`, `environment`, `tokens` |
| `cryptographic_exceptions` | The servers the project's machines ask, and the names they serve, each named alone and let in with what it allows below atomos's cryptography -- a key agreed without a post-quantum exchange, or TLS 1.2 -- every one acknowledged. | plural; entries | English | `exceptions`, `weak_ciphers`, `legacy_tls`, `insecure` |
| `database` | The database a workload keeps its data in, by its name, one database serving one workload. | singular; reference | English | `db`, `datasource` |
| `database_clusters` | The project's database clusters, each a set of PostgreSQL instances under its name that holds its databases. | plural; entries | tool: PostgreSQL (database cluster) | `postgres`, `postgresql`, `databases` |
| `databases` | The databases a database cluster holds, each under its name. | plural; entries | English | `schemas`, `dbs` |
| `datasets` | The ZFS datasets of a pool, each by its name inside the pool and the absolute path it is mounted at. | plural; entries | tool: ZFS | `subvolumes`, `volumes`, `filesystems` |
| `debug` | The components of a machine whose programs say their debug entries into the diagnostic record, each by the section that configures it and `system`, or `everything`. | verb; values | standard: RFC 5424 (syslog's level debug); systemd.exec(5) (DEBUG_INVOCATION) | `verbose`, `verbosity`, `log_level`, `trace`, `detail` |
| `deletions` | The brake's limits, rates such as `2/h` or `10/d`, on data deleted, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `deny` | The URL prefixes a kiosk's page may not go to though `allow` or its own origin would let it, written as `allow`'s are, the entry that says most of an address deciding and a tie denied. | verb; values | English | `blocklist`, `blacklist`, `block` |
| `description` | Free text for a human reader about the project or a machine; a machine's is one line and becomes `PRETTY_NAME` in its `os-release`. | singular; value | English | `comment`, `summary` |
| `desktop` | A graphical desktop session on the machine, for the people it names. | singular; block | English | `gui`, `session` |
| `device_admissions` | The brake's limits, rates such as `2/h` or `10/d`, on devices admitted to the project, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `device_locks` | The brake's limits, rates such as `2/h` or `10/d`, on devices locked out of the project, by one administrator or under `project` by all together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `dhcp` | The run of addresses a network's provider hands out by DHCP, `192.168.10.100-192.168.10.200`, and in a test the run an address the machine hands a client on `from` is to fall in, or `any`. | singular; value; a test's kind | standard: RFC 2131 | `pool`, `range`, `lease_range` |
| `diagnostics` | The one switch for a machine's diagnostic detail, the image file's, raising the debug detail of the components it names until the day it expires. | plural; block | English | `debugging`, `logging`, `log_level`, `verbosity` |
| `digest` | The SHA-256 digest of the facts an acknowledgement answers, as the refusal of its finding says it to copy, so that the acknowledgement answers those facts alone. | singular; value | English | `hash`, `checksum`, `fingerprint` |
| `directory` | In a test, an absolute path on the machine that is to be a directory; in a service's `state`, a directory its program makes there. | singular; value | English | `dir`, `folder` |
| `disk` | In a test, a path on the machine whose filesystem is to have at least `free` space. | singular; value | English | `filesystem`, `volume` |
| `disks` | How many disks a pool needs, and in the settings file the disks a pool is made of, by serial number. *Departs:* The machine file's `disks` is a count and the settings file's a list of serial numbers; M3.178 renames the settings file's `serials`, and `disks` keeps the count. | plural; value | English | `devices`, `drives`, `vdevs` |
| `display` | What a kiosk's application is shown on, `graphical` for a graphical screen or `text` for the first console with no display server, written beside `command` and never beside `url`. | singular; value | English | `compositor`, `screen`, `output` |
| `disturb` | Among a test's steps, a disturbance done once, by the word `atomos test --leave-out` takes. | verb; value | English | `fault`, `chaos`, `inject` |
| `dns` | The settings of a machine's DNS resolver, in its image file -- where it forwards the names it does not serve, whether it checks DNSSEC, and the name its resolvers prove over TLS. | singular; block | standard: RFC 1034 | `resolver`, `nameservers` |
| `dnssec` | Whether the machine's resolver checks every answer's DNSSEC signatures against the root's keys before passing it on, written only as `false`, which the build warns of. *Departs:* A yes/no named by a noun where S-BOOLEAN-6 asks for an adjective or a participle; roadmap M3.247 decides it. | singular; value | standard: RFC 4033 | `validate`, `validation` |
| `domain` | The one domain name the project's instance answers to, inside its networks and from the internet, `home.arpa` for a home. | singular; value | standard: RFC 1034 | `fqdn`, `zone`, `hostname` |
| `dot_files` | Whether a recursive copy takes along the names beginning with a dot, required beside `recursive` and meaningless without it. *Departs:* A yes/no named by a noun where S-BOOLEAN-6 asks for an adjective or a participle; roadmap M3.247 decides it. | plural; value | English | `hidden`, `include_hidden` |
| `download` | A rate held apart for what comes back through a machine, to a network's clients through every route from it or through one forwarding rule. | mass; value | English | `ingress`, `downstream` |
| `duty` | The duty whoever an emergency contact reaches holds, `IT service desk`, on one line and never a person's name. | singular; value | English | `role`, `person`, `name` |
| `dyndns` | The machine's dynamic DNS, the project's domain kept pointing at the machine's public address by one of two update protocols, written as `dyndns2` or `rfc2136`. | singular; variant | English | `ddns`, `dynamic_dns` |
| `dyndns2` | The update URL of a provider that speaks the dyndns2 protocol, `https://.../nic/update`, written in place of `rfc2136` as the kind of a machine's `dyndns`. | singular; value | tool: ddclient | `url`, `server` |
| `embedding` | What a document made on the machine may do with one of the project's fonts, as the font's maker states it in the font, `installable`, `editable`, `preview_and_print` or `restricted`, which every face of the font is held to. | singular; value | standard: OpenType 1.9.1, the OS/2 table's fsType (embedding licensing rights) | `fs_type`, `permission`, `embedding_rights` |
| `emergency_contacts` | Whom to reach in an emergency, each by the duty they hold with a telephone number, a mailbox or both, which the project's release document names. | plural; entries | English | `contacts`, `emergency`, `on_call` |
| `encrypted` | Whether a pool is encrypted by ZFS's own encryption with a key derived from the vault, and in a test a TCP port, `tcp/443`, that is to speak TLS. | participle; value; a test's kind | English | `encryption`, `tls` |
| `environment` | The variables a workload's program is started with that take a secret of the project's vault, each by its name with one source -- the path of the secret's file under `/run/secrets`, or the value itself. *Departs:* Entries named by a mass noun where S-BLOCK-2 asks for a plural one -- the word of Compose, which a workload's maker writes, of the OCI image configuration's `Env` and of roadmap M5.89; the owner decides it (product question of 47-vaultsecrets). | mass; entries | tool: Compose Specification (environment) | `env`, `env_vars`, `environment_variables` |
| `every` | How often something is done, a duration, the project's backups in whole days. | determiner; value | English | `interval`, `period`, `frequency` |
| `evicting` | Whether a key-value store drops the least recently used key when it is full, a cache, or keeps every key and persists. | participle; value | English | `persistent`, `eviction`, `mode` |
| `expires` | The day something stops counting, `YYYY-MM-DD`, an administrator's key signing until the day before, the day a key it renewed expired, the last day an acknowledgement answers, or the day a machine's raised diagnostic detail ends. | verb; value | English | `expiry`, `valid_until`, `not_after` |
| `extensions` | The PostgreSQL extensions a database is created with, from the reviewed list. | plural; values | tool: PostgreSQL (CREATE EXTENSION) | `plugins`, `modules` |
| `external` | Whether something lies outside the organisation's own reach, an administrator who is none of its staff or a pool whose members may be on a disk anybody can take out, USB, an SD card, Thunderbolt or IEEE 1394. | adjective; value | English | `contractor`, `removable` |
| `families` | The address families a service of the project's opens beside its network's, each by the kernel's name, `AF_NETLINK`, each a held finding. | plural; values | standard: address_families(7) | `protocols`, `sockets` |
| `feed` | A threat feed, by the catalogue's word, `feodo`, `urlhaus`, `threatfox` or `drop`; a threat entry writes it or a `collection`. | singular; value | English | `list`, `blocklist`, `source` |
| `file` | A file by its path, a variable's value read and trimmed from a file of the project, a machine's configuration file beside the project's, one of the project's fonts by its path on the build machine, in a test an absolute path on the machine that is to be a file, or in a service's `state` a file its program makes there. | singular; value; a test's kind | English | `path`, `filename` |
| `file_cache` | The share of the memory left once what the machine runs has its share that its file cache, ZFS's adaptive replacement cache, may take, on a machine with a pool. | singular; value | English | `arc`, `zfs_arc`, `cache` |
| `files` | Files copied into the image at build time, each from a file of the project to an absolute path in the image, and in a test the files it places on the machine just before it is asked and removes after. | plural; entries | English | `copies`, `assets` |
| `fingerprint` | The fingerprint of the key of the administrator a use of the recovery key admitted, `SHA256:...` as OpenSSH prints it. | singular; value | tool: OpenSSH | `hash`, `digest` |
| `firewall` | What the machine lets one network reach of another through it, and at what rates. | singular; block | English | `filter`, `nftables`, `acl` |
| `fonts` | The project's own fonts a desktop or a graphical kiosk carries beside the image's own, each a font file of the project with its licence and its embedding right. | plural; entries | English | `typefaces`, `faces`, `font_files` |
| `free` | How much space a test's `disk` is to have free at least, a size, `1GiB`. | adjective; value | English | `available`, `min_free` |
| `from` | Where something starts, the network a forwarding rule lets through or a test is asked from, or the file of the project a copied file comes from. | preposition; reference; a relation word | English | `source`, `src` |
| `gateway` | The IPv4 address of the next-hop router, beside a machine's fixed address on a network the internet is behind. | singular; value | standard: RFC 1122 | `router`, `via`, `next_hop` |
| `generated` | The entries of the project's vault the build makes for a workload, each 256 random bits no person chose, and changes by overlapping generations when an operator asks. | participle; values | English | `random`, `managed`, `auto` |
| `group` | A group of accounts by its name, the group owning a copied file, `root` where it is not written, or in a test a group the machine is to know. | singular; value; a test's kind | standard: POSIX.1-2024 | `gid` |
| `groups` | The supplementary groups an account is a member of, by their names, on its machine alone -- never a person's, and never an Identity group, which no file writes; its own group is made regardless. | plural; values | standard: POSIX.1-2024 | `gids`, `memberships`, `roles`, `teams` |
| `hardware` | The coarse categories of hardware the machine has to work with, which bring their drivers and firmware, `amd_graphics`, `intel_graphics`, `audio` or `wifi`. | mass; values | English | `devices`, `drivers`, `firmware` |
| `holds` | What a pool holds, a set of `backups`, `state`, `builds` and `tests`, what a dataset holds, the workload its properties follow, and in a test whether the asserted property holds or is asked not to. *Departs:* A pool's `holds` and a test's `holds` are two senses of one word; M3.178 renames the pool's `purpose`. The test's stays, the owner's word (Q-337 d) and S-BOOLEAN-6's one stated exception. | verb; value | English |  |
| `host_keys` | Each single machine's SSH host key as an administrator vouched for it, by the machine's name, which the project's SSH host authority certifies. | plural; entries | tool: OpenSSH | `known_hosts`, `fingerprints` |
| `hostname` | What the machine is called, in its settings file where the file names it, left out for a class's device. | singular; value | standard: RFC 1123 | `name`, `host` |
| `hours` | When a site's people work, a weekly time such as `monday-friday 07:00-19:00`, or `always`, within which the continuity model counts an outage's hours. | plural; value | English | `opening_hours`, `business_hours`, `schedule` |
| `http` | In a test, a page by its URL that the machine answers with `status`, asked with `method` and `body`, holding `contains` or what `json` selects where the test says so, asked from `from` at the machine's address on `network`. | singular; value | standard: RFC 9110 | `url`, `web`, `page` |
| `identity_changes` | The brake's limits on changes to persons' identities, a list of rates per hour or per day, for one administrator or, under `project`, for every administrator together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `image` | The container image a workload runs, pinned by its digest. | singular; value | standard: OCI Image Format Specification | `container`, `docker_image`, `tag` |
| `instances` | How many machines one entry of the project is, `one` for a single machine with an identity of its own, `many` for a class of any number told apart by the installer, or `pair` for a router pair built from one file. | plural; value | English | `replicas`, `count`, `kind` |
| `integrity` | The protection need of a workload's data against unnoticed change, `normal`, `high` or `very_high`, BSI 200-2's three categories. | mass; value | standard: BSI 200-2 | `consistency`, `tamper_proofing` |
| `internet` | What the internet is to a network, for every machine on it, `none` where it is not behind the network, `outbound` where it is reached through somebody else's address translation, or `exposed` where it reaches into the network. | mass; value | English | `wan`, `public` |
| `isolation` | What a network keeps apart, its clients unless written `none`, where they reach each other as hosts on one wire do. | mass; value | English | `isolate`, `client_isolation`, `ap_isolation` |
| `journal` | In a test, a unit's journal since the machine started -- a step's after an act, since the act -- the lines the test asks of. | singular; block; a test's kind | tool: systemd | `log`, `logs`, `logging`, `syslog` |
| `json` | In a test, a JSONPath query into an answer that is a JSON document, selecting the node the test asks of. | singular; value | standard: RFC 9535 | `path`, `jsonpath`, `query`, `select` |
| `kernel` | In a test, a loaded kernel module, by its name. | singular; value | atomos: The general word is the Linux kernel's `module` (lsmod, modprobe), which the owner keeps for atomos's own modules, so the test is named for the kernel the module is loaded into. | `module`, `kmod` |
| `key` | A cryptographic key a field names, either a secret one a service is asked with, as a `vault:` reference, or the public half of a key pair as OpenSSH or WireGuard writes it. *Departs:* A public key (an administrator's, the recovery key's and the keys it replaced, a WireGuard peer's, a machine's SSH host key) and a secret by vault reference (a threat feed account's, a threat collection's credentials, the location service's, an RFC 2136 update's) are two types under one word; the word keeps the vault sense, the administrators' and recovery keys leave the project's file with the signed ledger (M9.43), foreign peers become runtime data (Q-487), and a new field holding a public key is `public_key`. | singular; value | English | `secret`, `token`, `api_key` |
| `key_name` | The name of the shared TSIG key an RFC 2136 dynamic update is signed with, as the DNS server knows it. | singular; value | standard: RFC 8945 |  |
| `key_value_stores` | The project's key-value stores, each under its name, a cache that evicts or a store that keeps every key, and named by the workloads that use them. | plural; entries; a reference named for its list | English | `redis`, `valkey`, `caches` |
| `keyboard` | The keyboard layout of the machine's console and graphical session, by its XKB layout name, `de`. | singular; value | English | `keymap`, `xkb_layout` |
| `keys` | The public keys an SSH account logs in with, each as an OpenSSH `.pub` file holds it, or `generate` for a pair the build makes. | plural; values | tool: OpenSSH | `authorized_keys`, `public_keys` |
| `kiosk` | One page, by its URL, or one program, shown full-screen on the machine's display as one user and nothing else. | singular; variant | English | `appliance`, `signage` |
| `language` | The organisation's language, a tag of BCP 47 such as `en`, `de-DE` or `sr-Latn-RS`, which the first page of the project's release document is written in; not a machine's `locale`, a POSIX locale. | singular; value | standard: BCP 47 (RFC 5646) | `locale`, `lang` |
| `latency` | In a test, a TCP port of the machine's whose connection set-up time, the median of five tries asked from `from` at its address on `network`, is to be at most `within`. | mass; value | English | `delay`, `rtt` |
| `latitude` | A position's angle north of the equator in decimal degrees, from -90 to 90, on the WGS 84 datum a map shows. | singular; value | standard: WGS 84 (NGA.STND.0036) | `lat` |
| `layout` | The checksum of the storage layout a machine was installed against, which the settings file records so that no update changes the layout unnoticed. | singular; value | English | `storage`, `partitioning` |
| `licence` | The licence the project has one of its fonts under, an SPDX licence expression, which the image's bill of materials names. | singular; value | English | `license`, `licensing`, `terms` |
| `link` | In a test, a path on the machine that is a symbolic link, pointing where `to` says. *Departs:* A test's `link` (a symbolic link) and the project's `links` (WireGuard links between sites) are two senses of one word; M3.178 renames the test's `symlink`. | singular; value | English |  |
| `links` | The project's WireGuard tunnels between sites, each joining two single machines that provide their sites' networks, declared once and carried by both ends, and carrying the networks it names and no other. | plural; entries | English | `tunnels`, `vpns`, `site_to_site` |
| `listening` | In a test, a port, `tcp/22`, that something on the machine listens on, asked of the machine itself whatever its firewall lets through. | participle; value | tool: iproute2 | `open`, `bound` |
| `locale` | The machine's locale, a POSIX locale name with its character set, `de_DE.UTF-8`. | singular; value | standard: POSIX.1-2024 | `language`, `lang` |
| `location` | How the project's desktops find out where they are, the service they ask and the key it needs, written where a machine of the project has a desktop session. | singular; block | tool: GeoClue | `geolocation`, `position` |
| `longitude` | A position's angle east of the prime meridian in decimal degrees, from -180 to 180, on the WGS 84 datum a map shows. | singular; value | standard: WGS 84 (NGA.STND.0036) | `lon`, `lng` |
| `lookup` | The service a desktop asks for its position from the access points around it and its public address, `beacondb` or `google`. | singular; value | English | `provider`, `service`, `geolocation` |
| `machine` | The machine an entry is about, by its name in the project, a single machine or a member of a router pair by its own name. | singular; reference | English | `host`, `node` |
| `machines` | The machines of the project, each declared once with its name, file, site and instances, and named elsewhere by those names, as the machines an administrator's right is held on, those that hold an entry of workloads' data, and those a DNS allowance holds on. | plural; entries; a reference named for its list | English | `hosts`, `nodes` |
| `made` | The record of the recovery key's making, the administrator who vouched for it, by name, and their signature over it. | participle; block | English |  |
| `mail` | A person's mail address, or the mailbox an emergency contact reaches, a plain address as RFC 5322 writes one, where they are told what needs them. | mass; value | standard: RFC 5322 | `email`, `e-mail`, `contact` |
| `maximum_replicas` | The most identical copies of a workload that run, however busy it is, between which and the fewest its load decides. | plural; value | tool: Kubernetes | `max_replicas`, `copies`, `scale`, `count` |
| `memory` | The memory a thing has or is granted, as a size, `256MiB` -- in a test, what the machine has available at least; a database cluster's instance's, a key-value store's most, and one copy of a workload's. | mass; value | English | `ram`, `max_memory`, `resources` |
| `message_id` | The identifier of the message a journal line is an instance of, 32 hexadecimal digits in small letters, which a test's line is to be -- its `MESSAGE_ID`, or, for a message of atomos's catalogue, the name a program of atomos's wrote at the head of its text. | singular; value | tool: systemd (journal field MESSAGE_ID) | `id`, `message`, `event` |
| `method` | What a request in a test asks with, `GET` unless written. | singular; value | standard: RFC 9110 | `verb`, `request` |
| `migrations` | How a workload's database schema changes, by the migrator's `command` or by the application itself `at_start`. | plural; block | English | `migrate`, `schema_changes` |
| `minimum_access` | What a workload's minimum business continuity objective asks back first after a disruption, `read` or `write`. | singular; value | standard: ISO 22300 | `degraded_mode`, `mbco` |
| `minimum_capacity` | The share of a workload's capacity its minimum business continuity objective asks back first after a disruption, `50%`. | singular; value | standard: ISO 22300 | `degraded_capacity`, `mbco` |
| `minimum_length` | The fewest characters a password a person of the project chooses may have, 15 unless written. | singular; value | standard: NIST SP 800-63B-4 | `min_length`, `min_chars` |
| `minimum_replicas` | The fewest identical copies of a workload that run, however idle it is. | plural; value | tool: Kubernetes | `min_replicas`, `replicas`, `copies`, `count` |
| `mode` | A file's permission bits in octal, quoted, `0644`, as POSIX writes them, or a bond's mode, one of the bonding modes the Linux kernel's driver names. | singular; value; its owner's term | tool: the Linux kernel's bonding driver and POSIX chmod | `permissions`, `policy` |
| `mount` | In a test, a path on the machine that something is mounted on. | singular; value | English | `mountpoint`, `mount_point` |
| `mounts` | The volumes a workload mounts, each by its name at the `path` the image expects. | plural; entries | English | `fstab`, `filesystems`, `volume_mounts` |
| `name` | What a thing is called where an entry declares it (the project, a site, a room, a network, a machine, a WireGuard peer, a link, a test, an administrator, an account, a bond, a service, a pool, a dataset, a workload, a database cluster, a database, a key-value store, a bucket, a volume) by the grammar of names, and in a DNS allowance the domain name let through. *Departs:* In a DNS allowance the word holds a domain name, a type of its own beside the grammar of names (S-NAME-1); roadmap M3.247 decides it. | singular; value | English | `id`, `label` |
| `network` | A network the project declares, by its name, the one a machine's attachment or the settings file's wiring is to, or the one a test is asked at. | singular; reference | English | `net`, `lan` |
| `networks` | The networks of the project, each declared once in the project's file under its name, attached in a machine's file, wired to an adapter in the settings file, and listed by name where a DNS allowance holds for their clients and where a link between sites names those that cross it. | plural; entries; one noun at both levels; a reference named for its list | English |  |
| `new` | How many new forwarded connections each client of a network may start a second, a rate, `256/s`, with four seconds' worth allowed at once. | adjective; value | tool: nftables | `rate`, `per_second` |
| `ntp` | In a test, the network at whose address of the machine its clock answers an NTP time request sent from `from`. | singular; reference | standard: RFC 5905 | `time`, `clock` |
| `on` | In a project's test, the machine of the project the test is of, and in a recorded use of the recovery key, the day it was used. *Departs:* `on` is a word YAML 1.1 reads as true (S-WORD-5), and names two things, a test's machine and the day of a use of the recovery key; M3.178 renames the test's `of`, and the recovery's leaves the file for the signed ledger (M9.43). | preposition; reference | English |  |
| `organisation` | The organisation the project is of, as it names itself, the first line of the project's release document. | singular; value | English | `company`, `tenant`, `customer`, `owner` |
| `own_access` | Whether a workload keeps access rules of its own inside its application; refused wherever it is written until the per-service restore reads it (roadmap M10.30, M10.31). *Departs:* A yes/no named by a noun where S-BOOLEAN-6 asks for an adjective or a participle; roadmap M3.247 decides it. | singular; value | English | `authorization`, `rbac` |
| `owner` | The user who owns a file the build or a test places, by name, `root` unless written. | singular; reference | standard: POSIX.1-2024 | `user`, `uid` |
| `package` | A Debian package by its name, the one a service's program comes in, or one a test asks to be installed. | singular; value; a test's kind | tool: Debian | `pkg` |
| `packages` | Debian packages to install on the machine, by their names, without the packages they recommend. | plural; values | tool: Debian | `pkgs`, `software` |
| `parse` | How a variable's command output or file contents is read where it is not text, `yaml`, which takes JSON too. | verb; value | English | `format`, `decode`, `as` |
| `passphrase` | A Wi-Fi network's WPA passphrase, as a `vault:` reference, never the passphrase itself. | singular; value | standard: IEEE 802.11 | `psk`, `password`, `key` |
| `password` | A password an account logs in with, a PPPoE session's or a dynamic DNS account's, as a `vault:` reference, never the password itself. | singular; value | English | `secret`, `pass` |
| `password_authentication` | How an outside system that cannot present a certificate proves itself to a database, by a password inside TLS. | mass; value | tool: PostgreSQL (pg_hba.conf authentication methods) | `password`, `auth_method`, `md5` |
| `passwords` | The project's one policy for every password a person of it chooses, written only where it departs from the standard. *Departs:* A block named by a plural noun where S-BLOCK-2 asks for a singular one; roadmap M3.247 decides it. | plural; block | English | `password_policy`, `policy` |
| `path` | The absolute path a filesystem, a dataset or a workload's volume is mounted at, on the machine or in the workload's container. | singular; value | English | `mountpoint`, `mount_point`, `where` |
| `peers` | The devices that may join a network through WireGuard, each with its name, its address on the network and its public key. | plural; entries | tool: WireGuard | `clients`, `devices` |
| `people` | How many people work from a site, its headcount, which the continuity analysis weighs an outage by. | plural; value | English | `headcount`, `staff`, `users` |
| `personal_detail` | In the project's `retention`, how long what names a person or a client -- flow records, DNS queries, an application's own logs -- is kept, a duration in whole days, `7d`. | mass; value | English | `personal_data`, `pii` |
| `phone` | A telephone number that reaches whoever holds an emergency contact's duty, as ITU-T E.164 writes it, `+` and 8 to 15 digits, a space allowed between groups. | singular; value | standard: ITU-T E.164 | `telephone`, `tel`, `phone_number` |
| `ping` | In a test, a network on which a host answers an ICMP echo request sent from `from` through the machine. | singular; reference | tool: iputils ping | `echo`, `icmp` |
| `plane` | The one machine the project's atomos Management Plane runs on, whole, by its name -- a single machine or one member of a router pair -- written in a managed project and in no other. | singular; reference | standard: RFC 7426 | `management`, `controller`, `server` |
| `pool` | A ZFS pool of the machine, by its name, whose disks an entry of the settings file binds. | singular; reference | tool: ZFS | `zpool` |
| `pools` | The machine's ZFS pools, each declared with its name in the machine's file and bound to its disks in the settings file, an ordered list because pools are partitioned in the order written. | plural; entries; one noun at both levels | tool: ZFS | `zpools`, `volumes` |
| `port` | A TCP or UDP port, `tcp/22`, that a test asks to answer or a forwarding is asked on, or the UDP port a WireGuard network's provider or a link's ends answer on. *Departs:* A WireGuard network's and a link's `port` is a bare number, `51820`, where every other port is written with its protocol, `tcp/22`; M3.177 makes it `udp/51820`. | singular; value; a test's kind | standard: RFC 9293 and RFC 768 | `socket`, `adapter` |
| `ports` | TCP or UDP ports, each `tcp/80` or `udp/53`, that a forwarding permission is narrowed to. | plural; values | standard: RFC 9293 and RFC 768 |  |
| `position` | Where a site or a room is, by latitude and longitude, and the radius its machines are within, the project's own record and never told to an application. | singular; block | English | `location`, `coordinates`, `geo` |
| `power_feeds` | How many independent power feeds supply the machines of a place -- a room, or a site's machines that name no room -- as a data centre's A and B feeds, each machine drawing from as many of them as it has `power_supplies`. | plural; value | English | `power`, `feeds` |
| `power_supplies` | How many power supplies of its own a machine draws through, each on another of its place's feeds, as a server with one supply on each of a room's A and B feeds; one supply, or two on one feed, is a single power feed. | plural; value | English | `psus`, `supplies`, `power` |
| `pppoe` | A PPPoE session a machine's network is reached through, with the account it logs in with, in place of a fixed or DHCP address. | singular; block | standard: RFC 2516 |  |
| `priority` | A default route's place among the machine's several, `1` for the one it goes out by first. | singular; value | English | `metric`, `order`, `weight` |
| `process` | In a test, a process running on the machine, by the command name the kernel gives it (`comm`). | singular; value | standard: POSIX.1-2024 | `pid`, `program` |
| `project` | The brake's limits on every administrator's acts taken together, a field for each class of acts as for one administrator. *Departs:* Under `brake` the word means every administrator together, not the project; M3.178 makes it `together`. | singular; block | English | `all`, `global` |
| `publications` | The brake's limits on versions published for machines, a list of rates per hour or per day, for one administrator or, under `project`, for every administrator together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. | `releases`, `rollouts` |
| `radius` | How far from a position's point its machines may be, a distance, `100m`. | singular; value | English | `accuracy`, `tolerance` |
| `range` | A project network's addresses as an IPv4 prefix, `192.168.10.0/24`, absent where somebody else hands out the addresses on it. | singular; value | atomos: Coined before the general word was chosen; RFC 4632's `subnet` (Kea, Docker's IPAM) names an address prefix, while a range is a run of addresses, as the language's own `dhcp` is; M3.177 renames it `subnet`. | `cidr`, `prefix`, `network` |
| `rate` | A limit on traffic held each way alike, a count or a size per unit of time, on what a network's clients start through its provider or on one forwarding permission as a whole. | singular; value | English | `limit`, `bandwidth`, `throughput` |
| `reachable` | In a test, the ports that answer at the machine's address on `network` asked from `from`, and no others, `[tcp/443]`, or `[]` for none. | adjective; values | English | `exposed`, `open` |
| `reachable_from` | The networks, by their names, that reach a thing (the SSH server, a service's ports, the update receiver), none where the list is empty. | adjective; references | English | `allowed_from`, `expose` |
| `reads` | The paths on the machine a service reads beyond the system's own files, each read-only to it and required to be there before it starts. | verb; values | English | `read_only_paths`, `volumes`, `binds` |
| `recovery` | The project's one recovery key, its public half, the administrator who vouched for it, every use of it and the keys it replaced. | mass; block | English | `break_glass`, `emergency_key` |
| `recovery_point` | A workload's recovery point objective, how much of its data, as a duration, a recovery may lose. | singular; value | standard: ISO 22300 | `rpo`, `data_loss` |
| `recovery_time` | A workload's recovery time objective, within how long it is to serve again at its minimum level, less than its tolerable downtime, derived from it where not written. | singular; value | standard: ISO 22300 | `rto`, `restore_time` |
| `recursive` | Whether a file entry copies a whole directory tree rather than one file. | adjective; value | tool: GNU coreutils | `tree`, `directory` |
| `renewal` | When a PPPoE session is ended and dialled again before its provider's deadline, `never` or a span of the day. | singular; value | English | `reconnect`, `redial`, `window` |
| `renewed` | The keys an administrator held before the current one, oldest first, each with the days it was valid and its signature renewing it to the next. *Departs:* Entries named by a participle where S-BLOCK-2 asks for a plural noun; the records leave the file for the signed ledger (M9.43). | participle; entries | English | `previous_keys`, `history` |
| `replaced` | The day a recovery key was replaced, which is the day its successor was made, written `YYYY-MM-DD`. | participle; value | English | `retired` |
| `replaces_atomos` | Whether a copied file is meant to take the place of a file atomos writes itself; such a copy is refused unless this says so. *Departs:* A yes/no named by a verb phrase where S-BOOLEAN-6 asks for an adjective or a participle; the field is decision 0276's declared stand-down of atomos's file, held until acknowledged. | verb; value | atomos: No general word says that an operator's file overrides one atomos owns; the field is the person's declared stand-down of atomos's file, which the build holds as the conflict finding conflict-displacement until acknowledged (decision 0276, CD-F1 (a)). | `force`, `override` |
| `resolves` | In a test, a name the machine's resolver is asked to answer with an address, asked from the network `from` at the machine's address on `network`. | verb; value | standard: RFC 1034 | `dns`, `query` |
| `restart` | Among a test's steps, a unit stopped and started again, as `systemctl restart` does it. | verb; value | tool: systemd | `reload`, `bounce`, `cycle` |
| `restore` | Whether two workloads that keep data come back to one instant when one is restored, `together` or `apart`. | verb; value | English | `consistency`, `group` |
| `retention` | The project's periods for each class of the data it keeps, `personal_detail`, `security_evidence` and `anonymous_aggregates` (decision 0160), and how long a hub keeps a backup, `backups`, the one block every keeper reads its period from. | mass; block | English | `keep`, `max_age`, `retention_policy` |
| `revoked_host_keys` | The SSH host keys the project has revoked, as OpenSSH public key lines, which every machine and every administrator's client refuses, certified or not. | plural; values | tool: OpenSSH |  |
| `rfc2136` | The server a dynamic DNS record is kept at by DNS UPDATE, the zone's primary, as a name or an address with a port after a colon where it is not 53. | singular; value | standard: RFC 2136 | `nsupdate` |
| `right` | One right of the fixed catalogue an administrator holds, `full`, `rollout`, `enrol`, `diagnostics` or `lock`. | singular; value | English | `role`, `permission`, `scope` |
| `rights` | The rights an administrator holds from their admission on, each held on every machine of the project or on the machines or at the sites it names. | plural; entries | English | `roles`, `permissions`, `grants` |
| `role` | The part a machine plays on a network it is attached to, `provider` where it runs the network -- its addresses, names and time -- or `consumer` where it only joins it. | singular; value | atomos: Words such as 'router', 'server' and 'laptop' are never written in a project, `gateway` is the next hop's address and `client` and `server` name programs, so the two parts a machine plays on a network take atomos's own words; when people's roles are designed (M3.34), this field yields the word to them. | `client`, `server`, `router` |
| `roles` | What the project's people may use, each role declared once in the project's file by its name and held by a person through an Identity group at run time (rules.md, Roles and groups); a network's `role` is the word's other sense until it yields the word (decision 0282, section 3). | plural; entries | English | `rights`, `groups`, `teams` |
| `room` | The room of its site a machine is in, by the room's name, where the site has rooms. | singular; reference | English | `rack`, `location` |
| `rooms` | The parts of a site -- server rooms, floors, buildings -- each a failure domain a machine's entry may name as its `room`, with its position where the project writes one. | plural; entries | English | `zones`, `areas`, `locations` |
| `root` | Whether a service of the project's runs as root, written only as `true` -- the critical held finding `service-as-root`. | singular; value | English | `privileged`, `superuser`, `admin` |
| `rotated` | The recovery keys the current one replaced, oldest first, each with the day it was replaced, how many uses it had signed and the signature that links it to its successor. *Departs:* Entries named by a participle where S-BLOCK-2 asks for a plural noun; the records leave the file for the signed ledger (M9.43). | participle; entries | English | `previous_keys`, `history` |
| `route` | In a test, a network that traffic sent from the network `from` is asked to reach through the machine, by its name. | singular; reference | atomos: A route is an entry of a routing table, while the test asks that traffic is forwarded through the machine; M3.177 renames it `forwarding`, as the firewall's `routes` becomes `forwarding`. | `reach`, `path` |
| `routes` | The firewall's permissions to forward traffic through the machine, each from one network to another, narrowed to ports and held to rates where it says so; everything else is denied. | plural; entries | atomos: Each entry permits forwarding from one network to another, which a route, an entry of a routing table, is not; M3.177 renames it `forwarding`, the kernel's forward path and OpenWrt's word, freeing 'route' for routes. | `rules`, `policies` |
| `secret` | The vault's entry, `vault:<entry>`, whose value is given -- as a credential a service is handed, or as a workload's variable's value itself, the held finding `secret-in-environment`. | singular; value | English | `value_from`, `secret_value`, `password`, `token`, `key`, `value` |
| `secret_changes` | The brake's limits on secrets changed, as counts per hour or per day (`[2/h, 10/d]`), for one administrator or, under `project`, for every administrator together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `secret_file` | A workload's variable's source that gives it the absolute path of a file under `/run/secrets`, named by the variable, that holds a secret of the project's vault -- the `_FILE` convention of images. | singular; value | tool: Docker secrets (the `_FILE` convention) | `secret_path`, `path_to_secret` |
| `secret_files` | The secrets of the project's vault a workload reads as files under `/run/secrets` with no variable, each named by its entry. | plural; values | tool: Docker secrets | `mounted_secrets`, `secret_mounts` |
| `secret_reads` | The brake's limits on secrets read, as counts per hour or per day (`[20/h, 100/d]`), for one administrator or, under `project`, for every administrator together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `security_documents` | What the supplier of what a copied file or a workload's image brings in says of it, its bill of materials and its statements on vulnerabilities, each a path read by its content. | plural; values | English | `sbom`, `vex`, `attestations`, `advisories` |
| `security_evidence` | In the project's `retention`, how long the journal, incidents, containment acts and the audit trail are kept, a duration in whole days, `90d`. | mass; value | English | `logs`, `audit_log` |
| `served` | In a declared cryptographic exception, the one name a machine of the project serves that it is for, as its visitors ask for it. | participle; value | English | `site`, `vhost`, `host` |
| `server` | In a declared cryptographic exception, the one server the project's machines ask that it is for, by its host name. | singular; value | English | `host`, `peer`, `endpoint` |
| `servers` | The time servers the project's machines keep their clocks by, as names or IPv4 addresses, each asked over NTS (RFC 8915). | plural; values | standard: RFC 5905 | `ntp`, `pool`, `sources` |
| `service` | Whether an account exists for a service rather than for a person, which gives it a system identifier, a group of its own, no password, no login shell and no home. *Departs:* A yes/no named by a noun where S-BOOLEAN-6 asks for an adjective or a participle; roadmap M3.247 decides it. | singular; value | English | `system`, `daemon` |
| `services` | Programs the operator runs on the machine as services of their own, each with its command, the protocols it speaks and the networks that reach them. | plural; entries | English | `daemons`, `apps`, `units` |
| `severity` | How severe a journal line a test asks of is at least, `emerg` to `debug`, as `journalctl --priority` names them. | singular; value | standard: RFC 5424 | `priority`, `level`, `log_level` |
| `shell` | The absolute path of a person's login shell, written for every person and never for a service account, which has none. | singular; value | tool: shadow (useradd --shell, chsh) | `login_shell`, `interpreter` |
| `shell_access` | The brake's limits on shells opened on machines, as counts per hour or per day (`[10/h, 50/d]`), for one administrator or, under `project`, for every administrator together. | mass; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `signature` | A signature over an entry of the administrators' or the recovery key's records, armoured as OpenSSH's `ssh-keygen -Y sign` writes it. | singular; value | tool: OpenSSH |  |
| `site` | The site a machine of the project is at, by its name, derived where the project has a single site. | singular; reference | English | `location`, `place` |
| `sites` | The places the project's machines are at, each declared once with its timezone, and named in a right as the sites at whose machines it is held. | plural; entries; a reference named for its list | English | `locations`, `places`, `datacenters` |
| `size` | How much room something may take at most, a size with its binary unit such as `80GiB`, today the room the project's own builds may keep in the build cache. | singular; value | English | `max_size`, `limit`, `capacity` |
| `sleep` | Whether the machine may enter a sleep state such as suspend or hibernation, `allowed` or `never`. | mass; value | tool: systemd | `suspend`, `hibernate`, `power` |
| `socket` | Where a network reaches the machine, in its file and in the settings file: a network card's hardware address, its PCI slot, or a bond. | singular; value | atomos: Coined before the general word was chosen; "network adapter" (IEEE 802, every operating system's own word for the card) names it, and M3.177 renames it `adapter`. | `port`, `interface`, `nic` |
| `sockets` | The network cards a bond joins, each by its hardware address or its PCI slot, in a machine's file and in the settings file. | plural; values | atomos: Coined beside `socket`; "network adapter" (IEEE 802, every operating system's own word for the card) names each, and M3.177 renames it `adapters`. | `ports`, `interfaces`, `nics`, `slaves` |
| `speaks` | The application protocols a service answers in, each by the catalogue's name, `https`, its ports following from the protocol's standard, or with the port the software listens on elsewhere, `postgresql/15432`. | verb; values | English | `ports`, `protocols`, `listens` |
| `ssh` | Remote access to the machine by SSH, the networks the service answers on and the accounts it lets in with their keys. | singular; block | standard: RFC 4251 | `sshd`, `remote_access` |
| `ssid` | The name a wireless network is broadcast under, its service set identifier. | singular; value | standard: IEEE 802.11 | `network_name`, `essid` |
| `state` | The paths a service's program makes at its first start outside its state directory, each a `file` or a `directory`, kept in the state directory through a link the image lays. | mass; entries | English | `data`, `persistent`, `keep` |
| `status` | In a test, the HTTP status code a page is asked to be answered with, 200 unless written. | singular; value | standard: RFC 9110 | `code`, `status_code` |
| `steps` | In a test, its checks and acts, one after the other, taken in a world of the test's own (decision 0277 §3). | plural; entries | English | `scenario`, `sequence`, `actions`, `script` |
| `subdomain` | The subdomain of the project's domain a network's own names are under, written as its labels below the domain (`office` for `office.example.com`). | singular; value | standard: RFC 1034 | `zone`, `prefix` |
| `subject` | Which of an acknowledged finding's subjects -- a pool, a network, an account or an administrator -- the acknowledgement answers, by its name, where the finding has one. | singular; reference | English | `object`, `target`, `scope` |
| `survives` | How many of a pool's disks may fail with nothing lost, written only below the number the decision table gives for its count of disks and their medium, and then acknowledged. | verb; value | English | `mirrored`, `redundancy`, `parity`, `raidz` |
| `switches` | How many independent switches a bond's sockets reach, switches as IEEE 802.1Q names its bridges, the devices a socket is plugged into. | plural; value | standard: IEEE 802.1Q | `uplinks`, `bridges` |
| `sysctl` | In a test, a kernel parameter asked to hold `value`, by its sysctl name (`net.ipv4.ip_forward`). | singular; value | tool: the Linux kernel's sysctl interface | `kernel_parameter`, `tunable` |
| `tagged` | Whether a network arrives with IEEE 802.1Q VLAN tags on the card or bond that carries it, in a machine's file and in the settings file. | participle; value | standard: IEEE 802.1Q |  |
| `target` | How the image reaches the machine it runs on, `installation` by the installer or `vm` as a virtual machine's disk. | singular; value | atomos: To every reader a target is a systemd target or a build target, while how the image reaches its machine is its delivery, the code's own word; M3.178 renames it `delivery`. | `deployment`, `platform` |
| `telemetry` | Where the project's machines ship their journals, an OpenTelemetry receiver reached over OTLP/HTTP, without which nothing leaves a machine. | mass; block | tool: OpenTelemetry | `monitoring`, `logging`, `observability` |
| `tests` | The operator's own tests, each a claim of one kind the image carries and its test daemon asks, in a machine's file of that machine and in the project's file of the machine it names. | plural; entries | English | `checks`, `assertions`, `probes` |
| `threats` | The threat feeds the project takes, each a feed by the feed catalogue's word (`feodo`, `drop`) or the organisation's own `collection`, for the resolver and the firewall alike. | plural; entries | English | `feeds`, `blocklists` |
| `time` | Where the project's machines take their time from, the servers every machine that takes time from the internet keeps its clock by, over NTS. | mass; block | English | `ntp`, `clock` |
| `timeout` | How long a command or a page may take before it is stopped, a duration (`30s`), which for a variable's command may also be `unlimited`. | singular; value | English | `limit`, `deadline` |
| `timezone` | The time zone of a site, the clock every machine at it keeps, by its name in the IANA time zone database (`Europe/Berlin`, `UTC`). | singular; value | tool: the IANA time zone database | `tz`, `zone` |
| `title` | The project's title for a human reader, the title of its release document, on one line. | singular; value | English | `display_name`, `heading`, `label` |
| `tls` | In a test, a name the machine is asked to serve a TLS certificate for that the world or the instance trusts, on port 443 or on the port after a colon. | singular; value; a test's kind | standard: RFC 9846 | `https`, `ssl`, `certificate` |
| `tls_name` | The name the DNS resolvers a machine forwards to prove with their certificates when asked over TLS (`dns.quad9.net`), or today `none` for resolvers asked in the clear. | singular; value | atomos: RFC 8310 calls this name the authentication domain name, and the field also holds the sentinel `none`, which switches encryption off; M3.178 moves that switch to the yes/no `dns.tls` beside it, so that `tls_name` holds a name alone. | `auth_name`, `server_name`, `sni` |
| `to` | Where something goes, the end its entry relates, the absolute path a copied file is placed at, where a symbolic link points, the network a forwarding permission reaches, or the URL telemetry is sent to. *Departs:* Today `to` is a path (a copied file's or a test's file's place, a symbolic link's target), a network (a forwarding permission's destination) and a URL (`telemetry.to`); M3.178 renames the last `url`. | preposition; value; a relation word | English | `destination`, `dest`, `target` |
| `tolerable_downtime` | A workload's maximum tolerable period of disruption, how long it may be down before the harm is unacceptable. | singular; value | standard: ISO 22301 | `mtpd`, `max_downtime`, `sla` |
| `tunnel` | What a WireGuard peer sends through its tunnel, `split` for the network it joins alone or `full` for everything. | singular; value | English | `allowed_ips`, `route_all` |
| `uid` | The id an account has, POSIX's user ID -- the number the files it owns on a pool or a mount keep -- which may be written on any account and is needed where the one its name leads to would be another account's. | singular; value | standard: POSIX.1-2024 | `id`, `user_id`, `number` |
| `unit` | In a test, a systemd unit asked to be active, by its name (`wiki.service`). | singular; value | tool: systemd | `service`, `daemon` |
| `unlock` | How the machine's vault opens at boot, `tpm` by a key the TPM releases, `passphrase` typed at the console, or `hypervisor` as a passphrase a virtual machine's hypervisor hands it. | verb; value | English | `open`, `decrypt`, `unseal` |
| `updates` | How new versions reach the machine, the networks on which its receiver takes the versions an administrator publishes. *Departs:* A block named by a plural noun where S-BLOCK-2 asks for a singular one; roadmap M3.247 decides it. | plural; block | English | `upgrades`, `rollout` |
| `upgrade` | Among a test's steps, a machine or a workload moved to its next version, as atomos Migrations rehearses it. | verb; reference | English | `update`, `migrate` |
| `upload` | A rate held one way, apart from the other, for what a network's clients send out through the machine, for the network as a whole or for one forwarding permission. | singular; value | English | `egress`, `outbound` |
| `upstream` | The DNS resolvers a machine forwards the queries it cannot answer itself to, by address, each asked by how fast it answers, never by the order written. | adjective; values | English | `forwarders`, `resolvers`, `nameservers` |
| `url` | Where something is, as an absolute URL with its scheme, the page a kiosk shows (`https://intranet.example.com`). | singular; value | standard: RFC 3986 | `to`, `address`, `link` |
| `used` | Every use of the project's recovery key, oldest first, each the signed record of the administrator it admitted and, once given, an administrator's confirmation of it. *Departs:* Entries named by a participle where S-BLOCK-2 asks for a plural noun; the records leave the file for the signed ledger (M9.43). | participle; entries | English | `uses`, `history` |
| `user` | An account the machine has, by its name, the one a kiosk runs as or one SSH lets in, and in a test one the machine is asked to know. | singular; reference; a test's kind | English | `account`, `owner`, `login` |
| `username` | The name of an account a provider issued, which the machine logs in with, a PPPoE session's or a dyndns2 update service's. | singular; value | English | `user`, `login`, `account` |
| `users` | The accounts of a machine, declared in its file with their groups, and named under `ssh` with the keys each logs in with and under `desktop` as the people who sit at it. *Departs:* The machine's `users` declares accounts as entries, `ssh.users` lists entries keyed by `user`, and `desktop.users` lists names, three shapes in one file; they end with people as runtime data in Identity (M3.34), not with a rename. | plural; entries | English | `accounts`, `people` |
| `uses` | The recovery key's recorded uses a replaced key had made, counted from the first, and a workload's calls of other workloads, each with how they are restored. *Departs:* A count of the recovery key's uses and a workload's entries of the workloads it calls are two senses and two shapes under one word against S-WORD-4; the recovery key's records leave the project's file with the signed ledger (M9.43). | plural; value | English | `count`, `used` |
| `valid_for` | How long a certificate a test asks of stays valid at least, from the moment it is asked. | participle; value | English | `min_validity`, `expires_after`, `horizon` |
| `value` | What a variable is set to, written in the file as any YAML value, and in a test what a `sysctl` is asked to be set to. *Departs:* A variable's `value` is the one field of any shape (S-SHAPE-1); a test's `value` is text, a second type under the word; roadmap M3.247 decides it. | singular; value | English | `data`, `setting` |
| `variables` | Named values a file's `${name}` takes, each written in it, read from a file of the project or printed by a command on the build machine, a project's known in every file of it and a machine file's in that file alone. | plural; entries | English | `vars`, `params`, `parameters` |
| `vault` | The machine's vault, the encrypted store of its secrets, and how it opens at boot. | singular; block | English | `keyring`, `keystore`, `secrets` |
| `version` | In a test, what the installed version of a Debian `package` is asked to begin with. | singular; value | tool: Debian | `release` |
| `vlan` | A network's VLAN identifier, the IEEE 802.1Q VID its frames are tagged with. | singular; value | standard: IEEE 802.1Q | `vid`, `vlan_id`, `tag` |
| `volume` | The volume a workload mounts, by its name. | singular; reference | English | `disk`, `claim` |
| `volumes` | The project's volumes, each under its name, a filesystem a workload mounts and keeps its state in. | plural; entries | English | `persistent_volumes`, `disks`, `storage` |
| `warning` | The identifier of the finding an acknowledgement answers, as the finding's page is named (`dns-without-dnssec`). | singular; value | English | `finding`, `id`, `code` |
| `way_out` | Whether a network is the one the machine's traffic to everywhere else leaves by, where it is on several networks a provider routes out. *Departs:* A yes/no named by a noun where S-BOOLEAN-6 asks for an adjective or a participle; `default_route`, the word M3.177 gives it, is a noun too; roadmap M3.247 decides it. | singular; value | atomos: Coined for the default route; iproute2's `default`, netplan's `to: default` and NetworkManager's `never-default` name it, and M3.177 renames it `default_route`. | `wan`, `primary` |
| `weakenings` | The brake's limits on settings weakened, as counts per hour or per day (`[1/h, 5/d]`), for one administrator or, under `project`, for every administrator together. | plural; values | atomos: A class of the velocity brake's catalogue of security-critical acts (decision 0097), which no standard names; M3.178 makes the classes values of one field `act`, and this key goes. |  |
| `wifi` | A wireless network the project's machines join, by its SSID and the vault entry of its passphrase. *Departs:* The owner's word is `wlan` (Q-337 c, again 2026-12-22); M3.177 renames the key and the hardware family alike. | mass; block | English | `wireless` |
| `wireguard` | A network's WireGuard tunnel, the devices that reach the network through it and the UDP port its provider answers on. | singular; block | tool: WireGuard | `vpn`, `wg` |
| `within` | In a test, the longest a `latency` may take, a duration (`5ms`). | preposition; value | English | `max`, `limit` |
| `without` | What a block leaves out of what it takes whole, as in "every application without the Console": the applications a desktop session leaves out, every other one coming, an application atomos adds later too. | preposition; values | English | `except`, `exclude`, `skip` |
| `working_directory` | The directory a variable's command runs in, the configuration's own directory unless written, which may lie outside it. | singular; value | tool: systemd | `cwd`, `dir`, `chdir` |
| `workload` | In a workload's `uses`, the other workload it calls, by its name. | singular; reference | English | `service`, `target` |
| `workloads` | The project's applications, each a container image run in copies under its name, the data it keeps in entries of their own. | plural; entries | English | `apps`, `services`, `deployments`, `containers` |
| `zfs` | A dataset's ZFS properties from atomos's allow-list, each by the name ZFS gives it, `recordsize` or `compression` among them; deduplication is refused. | singular; block; its owner's term | tool: ZFS | `properties`, `options`, `tuning` |

### Values

| Value | Means | Of | Form | Source | Not |
| --- | --- | --- | --- | --- | --- |
| `allowed` | A machine may be put to sleep when it is idle. | `sleep` | participle | English | `enabled`, `yes` |
| `always` | A site's people may work at every hour of the week, the conservative assumption where `hours` is not written. | `hours` | adverb | English | `anytime`, `round_the_clock` |
| `any` | In a test of DHCP, an address from any run the provider hands out, where no run is named. | `dhcp` | determiner | English | `all`, `*` |
| `apart` | Two workloads restored each to its own latest instant. | `restore` | adverb | English |  |
| `backups` | A pool holds the copies a backup hub pulls of other machines. | `holds` | plural | English | `data`, `archive` |
| `beacondb` | Positions are looked up with BeaconDB, the free service that answers from the networks a device sees. | `lookup` | singular | tool: BeaconDB | `mozilla`, `ichnaea` |
| `builds` | A pool holds a managed project's builds, the cache its images are built from. | `holds` | plural | English | `ci` |
| `chap` | A PPP link authenticates by the Challenge Handshake Authentication Protocol. | `authentication` | singular | standard: RFC 1994 |  |
| `classical_key_agreement` | A declared cryptographic exception's server or served name may agree its key in a classical group -- X25519, P-384 or P-256 -- after the post-quantum ones, under TLS 1.3 and its 256-bit suites. | `allows` | singular | English | `classical`, `legacy`, `weak` |
| `consumer` | A machine joins a network that another machine, of the project or not, runs. | `role` | singular | atomos: No general word names a machine's part on one network both ways without naming what the machine is; "client" and "server" name programs, "router" and "host" what a machine is (Q-465), and the attachment's field yields the word "role" to people's roles when M3.34 is designed. | `client`, `host` |
| `dhcp` | A machine's address on a network is the one the network's DHCP server hands it, a word no address can spell. | `address` | singular | standard: RFC 2131 | `auto`, `dynamic` |
| `editable` | A font may be embedded in a document that is opened to be edited and its text changed (OpenType's editable embedding). | `embedding` | adjective | standard: OpenType 1.9.1, the OS/2 table's fsType | `edit`, `modifiable` |
| `everything` | Every component of a machine says its debug entries, `system` among them. | `debug` | determiner | English | `all`, `*` |
| `exposed` | The internet reaches into a network, by a public address or a dialled line. | `internet` | participle | English | `public`, `wan` |
| `full` | A tunnel's device sends all its traffic through the tunnel. | `tunnel` | adjective | English | `all`, `default_route` |
| `generate` | The build makes the key, in the field that holds its public half, a word no key can spell. | `key`, `keys` | verb | English | `auto`, `random` |
| `google` | Positions are looked up with Google's geolocation service, under the project's key. | `lookup` | singular | tool: the Google Geolocation API |  |
| `graphical` | A kiosk shows its page or application on a graphical display. | `display` | adjective | English | `wayland`, `gui` |
| `high` | The protection need whose loss can do considerable harm, BSI 200-2's middle category; for availability, a tolerable downtime of one hour to 24, by atomos's bound after 200-2's example. | `availability`, `confidentiality`, `integrity` | adjective | standard: BSI 200-2 | `elevated`, `important` |
| `hypervisor` | A virtual machine's vault opens at boot by a passphrase the hypervisor passes to it. | `unlock` | singular | English | `vm`, `host` |
| `installable` | A font may be embedded in a document and installed from it on the machine that receives it, no bit of its fsType's usage permission set (OpenType's installable embedding). | `embedding` | adjective | standard: OpenType 1.9.1, the OS/2 table's fsType | `unrestricted`, `embeddable` |
| `installation` | The image reaches its machine by the installer, written to the machine's disks. | `target` | singular | English | `bare_metal`, `pxe`, `disk` |
| `many` | A machine entry is a class, as many devices from one file as are installed. | `instances` | determiner | English | `class`, `fleet` |
| `ms_chap_v2` | A PPP link authenticates by Microsoft's Challenge Handshake Authentication Protocol, version 2. | `authentication` | singular | standard: RFC 2759 | `mschap`, `mschapv2` |
| `never` | A machine is never put to sleep, for it must stay reachable. | `sleep` | adverb | English | `disabled`, `no` |
| `none` | Nothing of what the field names -- no internet on a network, nothing kept apart, and in `tls_name` no name, so plain DNS. *Departs:* In `tls_name` the word switches encryption off, which S-SHAPE-8 admits for no reserved word; M3.178 makes it `tls: false`. | `internet`, `isolation`, `tls_name` | determiner | English | `False`, `disabled` |
| `normal` | The protection need whose loss does limited and manageable harm, BSI 200-2's baseline the standard protection is built for; for availability, a tolerable downtime of more than 24 hours, by atomos's bound after 200-2's example. | `availability`, `confidentiality`, `integrity` | adjective | standard: BSI 200-2 | `low`, `standard`, `default` |
| `one` | A machine entry is a single machine, with its own name and addresses. | `instances` | determiner | English | `single` |
| `outbound` | A network is behind the internet without being reached from it, a router of somebody else's translating its addresses. | `internet` | adjective | English | `nat`, `private` |
| `pair` | A machine entry is a router pair, two machines from one file, `<name>-a` and `<name>-b`. | `instances` | singular | English | `cluster`, `ha` |
| `pap` | A PPP link authenticates by the Password Authentication Protocol. | `authentication` | singular | standard: RFC 1334 |  |
| `passphrase` | The vault opens at boot by a passphrase a person types at the console. | `unlock` | singular | English | `password`, `pin` |
| `preview_and_print` | A font may be embedded in a document that is opened read-only, to be viewed or printed (OpenType's preview and print embedding). | `embedding` | adjective | standard: OpenType 1.9.1, the OS/2 table's fsType | `print`, `preview`, `read_only` |
| `provider` | A machine runs a network -- its addresses, its names, its time -- for the machines on it. | `role` | singular | atomos: As `consumer`, its counterpart; "router" and "server" are never written in a project (Q-465), and `gateway` is the next hop's address. | `server`, `router`, `gateway` |
| `read` | A workload's minimum level asks its data back to be read, with nothing written yet. | `minimum_access` | verb | English | `read_only`, `ro` |
| `restricted` | A font may not be embedded in a document at all (OpenType's restricted license embedding). | `embedding` | adjective | standard: OpenType 1.9.1, the OS/2 table's fsType | `forbidden`, `no_embedding` |
| `split` | A tunnel's device sends through the tunnel only what is for the network it joins. | `tunnel` | participle | English | `partial` |
| `ssh` | In a test of an audit, the machine's SSH server is audited, a word no TLS server name of the test can spell. | `audit` | singular | tool: OpenSSH |  |
| `state` | A pool holds the machine's own state -- its journal, its device vault, what its services keep -- where it has several pools. | `holds` | mass | English | `data`, `persistence` |
| `tests` | A pool holds a managed project's tests, the simulation and the newest backups restored into it. | `holds` | plural | English | `runner` |
| `text` | A kiosk shows its application on the text console. | `display` | mass | English | `console`, `tty` |
| `tls_1_2` | A declared cryptographic exception's server may speak TLS 1.2 as well, its key agreed by ECDHE in a classical group under a 256-bit AEAD suite, where it speaks nothing newer. | `allows` | singular | standard: RFC 5246 | `tls12`, `legacy_tls`, `old_tls` |
| `together` | Two workloads restored to one instant, the one their data was taken at together. | `restore` | adverb | English |  |
| `tpm` | The vault opens at boot by the machine's Trusted Platform Module, the one regular way (Q-405). | `unlock` | singular | standard: ISO/IEC 11889 | `auto` |
| `unlimited` | A limit that may be lifted is lifted, written where a duration goes. | `timeout` | adjective | English | `none`, `0`, `-1`, `forever` |
| `very_high` | The protection need whose loss can do existentially threatening, catastrophic harm, BSI 200-2's highest category; for availability, a tolerable downtime of less than one hour, by atomos's bound after 200-2's example. | `availability`, `confidentiality`, `integrity` | adjective | standard: BSI 200-2 | `critical`, `maximum` |
| `vm` | The image reaches its machine as the disk of a virtual machine. | `target` | singular | English | `virtual_machine`, `guest` |
| `write` | A workload's minimum level asks its whole service back, writes too, the conservative assumption where `minimum_access` is not written. | `minimum_access` | verb | English | `read_write`, `rw`, `full` |
| `yaml` | A variable's file or command output is read as YAML, and JSON with it, as JSON is YAML's subset. | `parse` | singular | standard: YAML 1.2.2 | `json`, `structured` |

### Catalogues

| Catalogue | Means | Owns the values of | Source |
| --- | --- | --- | --- |
| address families | The address families a service of the project's may open beside its network's, each by the Linux kernel's name, `AF_NETLINK`, `AF_PACKET`, `AF_PPPOX`, `AF_BLUETOOTH` or `AF_ALG`. | `families` | standard: address_families(7), the Linux kernel's linux/socket.h |
| bonding modes | How a bond's adapters share the traffic, each mode spelt as the Linux kernel's bonding driver spells it, but for `lacp`, the protocol of IEEE 802.1AX. | `mode` | tool: the Linux kernel's bonding driver (Documentation/networking/bonding.rst) |
| capabilities | The capabilities a service of the project's may be granted, each by the Linux kernel's name, `CAP_NET_ADMIN`, the program manifest's closed list but the one that binds a port below 1024 and the pair that changes users. | `capabilities` | standard: capabilities(7) |
| countries | A country, by its two-letter code. | `country`, `countries` | standard: ISO 3166-1 alpha-2 |
| database extensions | The PostgreSQL extensions a database may be created with, the reviewed list. | `extensions` | tool: PostgreSQL (contrib and the reviewed extensions) |
| findings | The findings atomos raises, each by its identifier, with its kind and its page under docs/warnings. | `warning` | atomos: The catalogue is atomos's own (decision 0154); each identifier names what it finds in general words. |
| hardware families | The families of hardware a machine's image carries drivers and firmware for: `amd_graphics`, `intel_graphics`, `audio` and `wifi`. | `hardware` | atomos: Each family is a set of drivers and firmware of Debian's archive that atomos ships together; no general catalogue groups them so. |
| journal severities | How severe a journal line is: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info` and `debug`, as `journalctl --priority` names them. | `severity` | standard: RFC 5424 |
| kernel modules | A loaded kernel module, by the name the kernel gives it. | `kernel` | tool: the Linux kernel (modules.dep, /sys/module) |
| kernel parameters | A kernel parameter, by its sysctl name. | `sysctl` | tool: the Linux kernel's sysctl (procps sysctl.conf) |
| keyboard layouts | A console keyboard layout, by its name. | `keyboard` | tool: xkeyboard-config |
| locales | A locale, by its name. | `locale` | tool: the GNU C Library's supported locales |
| packages | A package of Debian's archive, by its name. | `package`, `packages` | tool: Debian |
| password mechanisms | The mechanism an outside system proves its password by, `scram-sha-256`, as PostgreSQL spells it. | `password_authentication` | standard: RFC 7677 (SCRAM-SHA-256) |
| protocols | The application protocols a service speaks, each with the ports a server of it opens and the judgement the risk analysis reads (docs/schema/protocols.md). | `speaks` | atomos: The catalogue is atomos's own (Q-336); each protocol is named as its standard names it, and its ports are the IANA port registry's. |
| request methods | A request method, as HTTP spells it, `GET` or another. | `method` | standard: RFC 9110 |
| rights | The fixed rights an administrator holds -- `full`, `rollout`, `enrol`, `diagnostics`, `lock`. | `right`, `rights` | atomos: The catalogue of acts an administrator signs is atomos's own (decision 0096); each right is named for the act it allows. |
| systemd units | A unit of systemd, by its name with its suffix. | `unit` | tool: systemd |
| threat feeds | The feeds of names and addresses known to be malicious that a project may take, each by its word. | `feed` | atomos: The catalogue is atomos's own (decision 0089), each word its publisher's own name for the feed (`feodo`, `urlhaus`, `threatfox`, `drop`). |
| time zones | A time zone, by its name in the IANA time zone database. | `timezone` | tool: the IANA time zone database |

<!-- The end of the generated glossary. -->

And the words for the kinds of data and what they are about, which no key
spells and the rules use in these senses ([Three kinds of
data](#three-kinds-of-data)):

| Word | Means | Not |
| --- | --- | --- |
| configuration | The project's files and what they say, changed by `atomos publish`, built and tested (Q-356) | `desired state` |
| runtime data | Records of registered kinds -- people, groups, devices, assignments to roles -- changed through the management API, at once, and recorded in the ledger (Q-356) | `dynamic configuration`, `state` (a pool's, which holds what a machine keeps), a workload's own writes (its state, which the workload-state rule bounds) |
| observed state | What devices and services report: measured, never set (Q-356) | `actual configuration`, `state` (a pool's) |
| machine | What an entry of the project's `machines` stands for, built from its image file: one computer, a pair, or a class of them (`instances`) | `host`, `node` |
| image file | The file `<name>.atomos.yaml` that describes one image, which one machine or many devices install: what one build is and does (decision 0282's layout) | `machine file`, `host file` |
| device | One computer an image runs on -- a single machine's, each of a pair's or of a class's -- or a thing atomos does not build. Its record in atomos Identity's directory is runtime data, the device's record (Q-486, Q-487) | `host` |
| device vault | The vault a device keeps for itself on its first pool: what it makes, its SSH host key first, its first line `"atomos device vault"`, its key derived from the vault its image carries ([decision 0033](../decisions/0033-the-runtime-vault.md)) | `runtime vault`, `machine vault` (a machine's vault is the one its image carries) |

## Where each rule is held

Each row names the rules it holds by their identifiers.

| Rules | Held by |
| --- | --- |
| S-LANGUAGE-1 | Review: the paragraph is what the other rules hold together |
| S-LANGUAGE-2 | The glossary's sources (S-WORD-3); not yet: the check that every key and value is a row with a source (M3.179). Review where no word is involved: a refusal's or a page's wording |
| S-LANGUAGE-3 | The classes (S-CLASS-1 to S-CLASS-9) and S-SHAPE-2 in the reader; review where a block is designed (S-EXTEND-1) |
| S-PRINCIPLE-1, S-PRINCIPLE-2, S-PRINCIPLE-3, S-PRINCIPLE-4, S-PRINCIPLE-5 | The rules that serve each; review of every block that touches the schema (S-EXTEND-1) |
| S-PRINCIPLE-6 | The schema's types: every block refuses a key it does not take, naming the keys it does (`tests/spellings.rs` refuses each spelling withdrawn) |
| S-PRINCIPLE-7 | The schema's types: a service's `speaks` read against the catalogue (`atomos_config::protocols::CATALOGUE`), and its `ports` refused as a removed key (`schema::removed::ServicePorts`) |
| S-FILE-1 | The schema's types: what a person writes is a project file and an image file (`project::ImageFile`); what atomos assembles of them (`schema::Config`, a machine's `Network`) has no reader from text |
| S-FILE-2 | The schema's types: each home's type -- `Project`, `Site`, `Entry`, `ImageFile` -- takes only its own keys, and a key of another home is refused naming that home (`atomos_config::layout`); the table of decision 0282's layout held to the types by `tests/layout.rs` |
| S-FILE-3 | The reader of a machine's entry's `file`. Not yet: the `file` that names the file named after the machine refused, a consequence written (M3.56) |
| S-FILE-4, S-VALUE-1, S-VALUE-2 | The schema's types: one type and one reader for each kind of value; a yes or no by YAML 1.2's rules, `true` or `false` alone, as the project's reader reads every file and everything read with it -- a variable's `value`, a command's structured output, the editor's check (`atomos-yaml`'s resolution, decision 0126, Q-521); where a value of any kind goes, a plain word YAML 1.1 or 1.2 reads as another kind -- `yes`, `NULL`, `0644`, `1:30`, `.inf`, `2026-12-20` -- refused, to be written in quotes (Q-525) |
| S-FILE-5 | The project's reader: every file read through `atomos_yaml::Document` and its variables substituted on the tree (`atomos_config::substitution`) before its type reads it, as S-SUBST-1 to S-SUBST-5 hold it |
| S-DATA-1, S-DATA-3 | Review, as every word's sense is. In the manual, its terminology (`manual/terminology.yaml`): `device vault` is a term, and Vale, which the terminology generates its vocabulary for, holds every page to it |
| S-DATA-2 | The schema's types: no block has a key for one, and `client_groups`, by which a firewall or a resolver once named devices, is refused at its line with the owner's reason (`schema::removed`, `tests/spellings.rs`). Not yet: people, whom `users` holds until M3.35 leaves it to accounts that are not persons. Client PCs, and every device atomos does not build, as runtime data -- not yet: Identity's directory of devices (M6.10, M6.11), its enrolment through the management API (M9.17) |
| S-DATA-4 | The administrator list's type: a right is one of its five words, and nothing else grants one (decision 0096). A person's, through a role: M3.34's `roles`, and Identity's assignments (M6.10) |
| S-DATA-5, S-DATA-6 | Not yet: the management API and its register of kinds (M9.17, M5.108), whose contract is [the API standard](../api/standard.md) (API-001, API-002) |
| S-DATA-7 | Not yet: the command line on a device (M9.14), the same command tree, where a verb that would make such state is refused ([the CLI standard](../cli/standard.md), CLI-092). What a device makes for itself, outside the three kinds, is kept on it: the keyring ([decision 0033](../decisions/0033-the-runtime-vault.md)): the device vault's file on the device's own pool, made there at its first start, its key derived on the device from the vault its image carries, and an entry kept only for a unit the build's table names (`atomos-keyring`'s `device_vault` and `keep`, and their tests). Not yet: a key of each device's own -- a class's devices derive one from the one vault their image carries until the installer makes each device's (rule 4, below) |
| S-WORD-1, S-BLOCK-2 | Review: a word's sense is not a program's to judge |
| S-WORD-2 | Review |
| S-WORD-3 | The glossary as data, [`glossary.yaml`](glossary.yaml), each row with its source, read by `atomos-config`'s test `tests/glossary.rs`, which generates the glossary above. Not yet: every key and value of the schema's walk resolved to a row or a catalogue (M3.179) |
| S-WORD-4, S-WORD-6 | Not yet: the schema's walk, grouping the leaves by word across the three files, each variation declared in the word's glossary row (M3.179), each departure the glossary names listed with the row that ends it; a test's `holds` is no departure but S-BOOLEAN-6's one stated exception. Sense is review |
| S-WORD-5 | Not yet: the schema's walk (M3.179) |
| S-WORD-7 | `atomos-config`'s tests, over every field of the schema registry's walk (`tests/registry`) |
| S-WORD-8 | The schema's types: each enumeration's words are its `rename_all`, a term of its owner's its own spelling |
| S-BLOCK-1, S-BLOCK-3 | Review |
| S-NAME-1 | One reader for every name; a network's, bond's or link's name also the one reader of a network card's name (`atomos-interface-name`, M3.388) |
| S-NAME-2 | The reader of each name the operator writes, which takes no underscore, no `atomos-` dataset, no `-wg` network and no network, bond or link beginning `veth` |
| S-NAME-3 | The check, as the project assembles its machines |
| S-NAME-4 | The check, at the network's `role` |
| S-NAME-5 | The check, at the subdomain or the network's name, on the machine and across the project (`subdomains_hide_no_name`), naming the name's line |
| S-SHAPE-1, S-SHAPE-2, S-SHAPE-3, S-SHAPE-5 | Not yet: the schema's walk (M3.179). Today the schema's types hold S-SHAPE-3's one source per field |
| S-SHAPE-4 | Not yet: by construction in the reader's types, every set read into a sorted set, and a metamorphic property -- a set's entries permuted, the same plan -- as its test (M3.179) |
| S-SHAPE-6, S-SHAPE-7, S-SHAPE-8 | The schema's types |
| S-BOOLEAN-1 | Withdrawn into S-BOOLEAN-6 |
| S-BOOLEAN-2, S-BOOLEAN-4, S-BOOLEAN-5 | Review |
| S-BOOLEAN-3, S-CLASS-6 | The findings' catalogue and the stop in `validate` and `build`. Not yet: a property test that a recommended value raises no warning (M3.56) |
| S-BOOLEAN-6 | `atomos-config`'s tests refuse `enable_`, `disable_`, `no_` and `use_` in a key (`tests/registry`). Not yet: `is_` and the rest, the schema's walk with the glossary's form of each word, a test's `holds` its stated exception (M3.179) |
| S-CLASS-1 | The check, on the text, after every field's own (`nothing_written`, its three fields where emptiness says something) |
| S-CLASS-2 | Review, where a recommendation is chosen |
| S-CLASS-3, S-CLASS-4, S-CLASS-5, S-CLASS-8 | The reader and the configuration's checks, field by field. Not yet: the contract of the classes over the reader's own types (M3.56) |
| S-CLASS-15 | A list's second entry refused, naming the first (`schema::once`); a consequence, the standard or a choice written outside its home: as S-CLASS-7 |
| S-CLASS-7, S-CLASS-16 | The reader (`choices.rs`, M3.54): every choice required where it applies, all missing ones refused at once as `choice-not-written`, each with its recommended line. Not yet: its contract (M3.56) -- no default in the reader for a choice, the standard read only as its deviation, each with a breaker. The examples: `tests/defaults.rs` holds every example to write every choice that applies (`every_example_writes_every_choice_that_applies`, its oracle `atomos_config::choices`) and none to write the standard (`no_example_writes_the_standard`), and every one-word standard the table names to the schema's own (`the_table_s_defaults_are_the_schema_s`) |
| S-CLASS-9, S-CLASS-10, S-CLASS-11, S-CLASS-12, S-CLASS-13 | `atomos-config`'s tests: [`fields.md`](fields.md), a section for each file, generated from the schema registry's descriptions and held to them byte for byte (`tests/registry`, decision 0320), each field's absence held to what its kind explains, the reader's departures listed by name, and one kind for one leaf word across both files. Not yet: the reader's defaults held to the classes, M3.56 |
| S-CLASS-14 | The configuration's checks, block by block (§11b) |
| S-REF-1, S-REF-5 | The check, before anything is built |
| S-REF-2 | Review; not yet: the schema's walk, a reference's word against the kind it refers to (M3.179) |
| S-REF-3, S-REF-4 | The schema's types: an image file (`project::ImageFile`) has no field for a noun of the project's but its name |
| S-REF-6 | The check of a service's `reads`, at its line (`coherence::services`, `it_reads_no_other_service_s_data`) |
| S-INSTANCE-1, S-INSTANCE-3 | The schema's types: `instances` required; a pair read as its two members |
| S-INSTANCE-2 | The check, as the project assembles the machine (`project::assemble_one`): the network's `role` and `address`, the link's `between` |
| S-INSTANCE-4 | Its vault: the fields a class can write, each tested to reach only a shared entry (`a_class_s_vault_holds_only_what_every_device_shares`), and the references that cannot name atomos's own entries. What only one machine may say -- a card's address, a kept domain: the check (`nothing_of_one_in_a_class`). Its host name: the project, filled at boot by `atomos-init`; a `hostname` in its settings is refused at its line (`Settings::read_for`, `Naming::ByItsImage`). The machine ID and every host key: the image's audit, for every image. Each refusal is a test of its own (`crates/atomos-config/tests/project/classes.rs`). Not yet: the device vault's key, which the installer makes each device's |
| S-INSTANCE-5 | The derivation of the hub's machines (`project::backups`): a single machine alone |
| S-REACH-1, S-REACH-2, S-REACH-3, S-REACH-4 | The schema's types: `reachable_from` the one field that opens, each opening's networks resolved; the firewall's derivation |
| S-SECRET-1 | The schema's type for it, `VaultRef`: a field that holds a reference is of that type, which takes `vault:<entry>` and refuses any other text as the file is read -- at the value's line and column, never with the value or its length (`schema::vault_ref`) |
| S-SECRET-2 | The reader of each field that holds a public key |
| S-SECRET-3 | The check of a class's image (S-INSTANCE-4) |
| S-SECRET-4 | The schema's types: no field of a remote login or service takes a password |
| S-ROLE-1, S-ROLE-3 | The reader, at the field (`schema::roles::validate`; `crates/atomos-config/tests/roles.rs`): each role named by the grammar of names and by no word of a right, once, its description on one line; the schema's types: a machine's file has no `roles`, and a role holds its name and description alone |
| S-ROLE-2, S-ROLE-4 | The schema's types: no file has a key for an Identity group, and an account's `groups` are its machine's. Not yet: Identity's assignments, each naming a role of the catalogue (M6.10) |
| S-ROLE-5, S-ROLE-6 | Not yet: by construction, the type of the kinds a role permits, which comes with its first kind (M7.6, the observers' block) and has no kind that grants root or a network; until then no kind exists, and a role permits nothing (`unbuilt-roles`) |
| S-ROLE-7, S-ROLE-8, S-ROLE-9, S-ROLE-10, S-ROLE-11 | Not yet: the first kind a role permits, with its block (M7.6's dashboards and data, M12.2's printing); until it is built and Identity assigns roles, a written `roles` is the held finding `unbuilt-roles` (`unbuilt::derive`) |
| S-ACK-1, S-ACK-2, S-ACK-3, S-ACK-4, S-ACK-5, S-ACK-6, S-ACK-7 | The findings' catalogue: each entry's kind and subject (decision 0154), the coherence check of every `acknowledge`, and the stop in `validate`, `build` and the installer (`warnings::held`) |
| S-DERIVE-1, S-DERIVE-2, S-DERIVE-3 | The decisions `validate` prints (`decisions.rs`); the schema's types, which hold no loop, condition or override |
| S-ERROR-1 | The reader's error types (`error::Error`), each with its file, line and column. Not yet: the fixed set of kinds with their identifiers of the catalogue, and the nearest keys of an unknown one (`near::nearest`, M3.179) |
| S-FORM-1 | Not yet: the formatter's check in the contract stage (M3.183) |
| S-EXTEND-1 | The checks of every rule above; review, for a word's meaning |
| S-DOC-1 | The glossary above: generated from [`glossary.yaml`](glossary.yaml) and compared by `tests/glossary.rs` (`ATOMOS_BLESS=1` writes it). The table of fields ([`fields.md`](fields.md)) and each file's JSON Schema (`image.schema.json`, `project.schema.json`): generated from the schema registry, the descriptions beside the reader's types, and compared by `atomos-config`'s `tests/registry` (`ATOMOS_BLESS=1` writes them; decision 0320); every field's absence says what leaving its key out means, never a bare `none` (`Field::of` refuses one). The manual's page: review. Not yet: the reference's tables and the module pages' generated from the schema (M3.59) |
| S-DOC-2 | Every whole configuration in the documentation is checked |
| S-DOC-3 | `tests/glossary.rs`: every `code` of the manual's terminology a key word of the glossary |
| S-SUBST-1, S-SUBST-2, S-SUBST-3, S-SUBST-4, S-SUBST-5 | The reader's types: `atomos_yaml::Document`, whose replaced scalar is data and never offered again, and `atomos_config::substitution`, each refusal at its span; a property test that no substituted value changes the tree's shape, the variables' state tests, and the fuzz target `substitute_variables` |
