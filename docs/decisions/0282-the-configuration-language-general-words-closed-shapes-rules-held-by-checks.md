# 0282 -- The configuration language: general words, closed shapes, and rules held by checks

**Date:** 2026-12-22 · **Status:** proposed (research round yamllanguage;
the syntax and the semantics of the language are the coordinator's by the
owner's word of 2026-12-06, "100 % dein Business"; the two questions of
section 9 are the owner's) · **Amends, once built:** the rulebook
(`docs/schema/rules.md`: rule identifiers; rules N3-N6, S1-S5, Y6, T1-T5,
E1, G1, C1, D9; the glossary's rows for `socket`, `way_out`, `range`,
`routes`, `target`), Q-270's `${name}` (made precise, roadmap M3.1),
[decision 0017](0017-the-whole-template-language.md) (marked reversed for
the YAML by Q-270) · **Rows:** M3.176-M3.180, M3.183, M3.1 amended ·
**Paragraphs:** §5b, §5d, §6a, §11b, §11c, §14b

## Context

The owner, by voice on 2026-12-22 at about 07:40:

> The YAML must not be overloaded. Syntax and semantics top, really simple
> and easy to understand, without atomos-specific terms, always general
> terms. Uniform paradigms and behaviour everywhere, nothing described
> twice, self-explanatory and self-documenting. Build up and extend the
> rules, and have checks for them.

The same standard runs through his earlier words: "einheitlichen Regeln
und Paradigmen" and "professionell ... dass jeder das machen kann, ohne ein
Programmierer zu sein" (2026-12-06), "mindestens einmal und maximal
einmal" (2026-12-17, Q-518), standard terms from the norms (2026-12-18),
and the configuration naming services and protocols, never programs
(round 16).

The language is a strong base. The audit of 2026-12-14 (research
`config-language-audit.md`) and its renames (M3.49) gave it one value
grammar, one name grammar, references by bare name, secrets only as
`vault:` references, one way to open anything (`reachable_from`), unknown
keys refused at their line, and no defaults (decision 0100). Prior art
confirms most of it (section 10).

A second audit on develop `0349a0d18`, by five strands -- a code-derived
inventory of all 377 key paths, the decisions with their amendments and
the owner's own words, a usage census of every YAML a person writes, prior
art with sources, and the existing checks -- found:

1. **Coinages where a general word exists**: `socket` for a network
   adapter (47 uses), `way_out` for the default route, `range` for the
   subnet (beside `dhcp`, which dnsmasq calls a range), `firewall.routes`
   for forwarding permissions (beside real routing words, `gateway` and
   `priority`), `target` for how the image reaches its machine (a systemd
   target and a build target to every reader).
2. **One word, two senses or two types**, against N1: `holds` (a pool's
   contents, a test's polarity), `link` (a WireGuard link of the project,
   a test of a symbolic link), `to` (a path and a network, and a URL in
   `telemetry.to` against the glossary), `disks` (a count, a list of serials
   in the settings file), `port` (`tcp/22` and WireGuard's bare `51820`),
   `key` (a public key, a secret by vault reference), `users` (three shapes
   in one machine file).
3. **A word other YAML readers misread**: a test's `on:` is `True` to
   PyYAML and flagged by yamllint (measured).
4. **Repetition.** The always-required choices are 16 % of the examples'
   machine YAML and 63 % of the tutorial listings: `journal: { keep: 90d }`
   46 times, `keyboard: us` and `locale` 40 times each, `sleep: allowed` 29
   times, the same comment each time; the studio's file server writes
   `sleep: allowed  # ... never for one that must stay up`.
5. **A second language inside the YAML.** Full Jinja renders the file
   before it is read (decision 0017), although Q-270 (2026-12-05/06) took
   Jinja out of the YAML. No example, fixture or listing uses a loop; the
   one demonstrated need is a value printed into a text. A file with a
   template statement is no YAML as written, so the editor (M3.58), the
   assistant (M3.61) and a JSON Schema in an editor cannot read it.
6. **Overload.** `brake` is 30 keys (14 classes twice, in two structs that
   repeat them), written in no example; `variables` is the one map keyed by
   data where every other named collection is a list; 168 lines of signed
   administrator records sit in the file a person edits.
7. **Rules said four times and diverging.** `rules.md`, `fields.md`,
   `docs/schema/README.md` and the manual's concept page restate the rules
   and disagree (empty `threats`, unquoted modes, defaults); the README
   documents removed keys as live; decisions contradict one another on the
   language (0100's `journal.keep` against 0160's `retention` block among
   them).
8. **Checks.** `check_schema_words` is a regular expression over the Rust
   source with 18 forbidden words; no program reads the glossary; "one word,
   one thing" and the plural rule are review only; the schema is walked
   twice, by a regex walk in `ci/legacy.sh` and by serde in
   `tests/reference.rs`; no schema registry exists yet (M3.59, 0 %).

## Decision

### 1. The language in one paragraph

A project is a set of **nouns** -- sites, networks, machines, links,
pools, accounts, services, tests -- each declared once, in a list, under
its name. A noun has **properties**, each a value of one of the language's
value types, and **relations** to other nouns, each stated on one side by
the other noun's bare name. What follows from the relations is derived and
said; what is a choice is written where it applies; atomos's standard is
never written but to depart from it, acknowledged. A reader who knows this
predicts a field's place (P1, P2), shape (S1), name (N3-N6, P3) and what
its absence means (the classes of 0100) without the documentation.

### 2. The rules, each with an identifier and a check

Every rule of `rules.md` gets a stable identifier: the existing P1-P3,
N1-N2 and D1-D8 keep theirs, the class rules "rule 4" and "rule 5" keep
their numbers under the section's letter, and the bullets of "Yes, no, or
one of several" become Y1-Y5. The identifiers are the *rule* level of the
registry of decision 0279 (standardsgate): its STD-YAML standards are the
level above, each mapped to the rules that serve it, so nothing is
numbered twice. "Where each rule is held" is generated from that registry.
The new rules:

| Id | Rule | Reason | Held by |
| --- | --- | --- | --- |
| **N3** | **General words first.** Every key is a row of the glossary, and each row names its source: a standard (RFC, IEEE, ISO, BSI), an established tool's term (Linux, systemd, Debian, OpenSSH, Kubernetes, WireGuard), or plain English. A word of atomos's own coining is admitted only where no general word names exactly the thing, and its row says why. Enumerated values are rows too, except where a catalogue owns them -- the findings, the threat feeds, the rights, the hardware families, an owner's spelling (`active-backup`) -- whose row names the catalogue. | The owner, 2026-12-22 and 2026-12-18; Kubernetes and Google API review: a reader who knows the standards reads the file | The glossary as data (`docs/schema/glossary.yaml`), every key and value of the schema walk resolved to a row or a catalogue (M3.179) |
| **N4** | **One word, one sense, one shape, one type** across the project file, the machine file and the settings file. Three variations are stated and nothing else: a *relation word* (`from`, `to`, `by`, `of`, `between`) refers to what its entry relates (P3) -- a path or a network, never a value of another kind; a *test's kind* names the thing it asks about, the same noun as where that thing is set (`tests.dhcp`, `networks.dhcp`), and holds the asked thing's identifier; a *term of its owner* keeps its owner's spelling in each owner's domain (a file's `mode`, POSIX's; a bond's `mode`, the kernel's). Shape and type are checked; sense is review. | N1, with the exemptions written as rules rather than left unbounded; they hid `holds` and `link` | The walk, grouping leaves by word, the three variations declared per field (M3.179) |
| **N5** | **Portable words.** No key and no enumerated value is a word another common YAML reader types as other than text: `y`, `n`, `yes`, `no`, `on`, `off`, `true`, `false`, `null` in any case. | `on:` is read as `True` by PyYAML and flagged by yamllint (measured); people's CI, editors and scripts read these files too | The walk (M3.179) |
| **N6** | **One word at both levels names one noun**: declared in the project (`networks: - name:`), attached or used in a machine's file (`networks: - network:`). | Docker Compose's top-level and service-level `networks` and `volumes`, the established reading | The glossary row of each such word names both sides |
| **S1** | **The shapes are closed**: a *value* of a value type; a *reference* (a bare name); *references* (a list of bare names); *values* (a list of values); *entries* (a list of maps for one noun); a *block* (a map for one noun: a part, a feature or a record); a *variant* (S3). A variable's `value`, which is data, is the one field of any shape. No field of two shapes, no map keyed by data. | Kubernetes API conventions ("all YAML keys are fields"; int-or-string an anti-pattern); Compose's short and long syntaxes | The walk (M3.179) |
| **S2** | **A named collection is entries, its identity key first**: `name` where the entry declares the thing, the referred kind's word where it attaches to one (P3). `variables` becomes such a list. | Uniqueness checked, editor support, no interpolation into a key (prior art) | The walk; `variables` reshaped by M3.1 |
| **S3** | **One of several kinds: the kind is the key.** Exactly one of the sibling keys naming the kinds is written, and the fields of that kind alone stand beside it: a variable's `value`, `file` or `command`; a mount's `uuid` or `label`; a kiosk's `url` or `command`; `dyndns2` or `rfc2136`; a test's kind. Two, or none, are refused naming both. | The rulebook's "each source a field of its own", made the one pattern; serde's external tagging | The walk: a variant is a closed set of keys of one entry |
| **S4** | **A list is a set unless its row says it is ordered, and why** -- the pools (partitioned in declaration order, Q-070) are the one ordered list today; a way out's order is its `priority`. A set is read into a sorted set, so its written order cannot reach the image. | Order reaches bytes today where nothing says it should: `authorized_keys` lines, the forwarding rules' order, the tests' report | By construction in the reader's types; a metamorphic property (a set's entries permuted, the same plan digest) as its test (M3.179) |
| **S5** | **A block is written for a real noun**: a part every machine has (the journal, the firewall, the project's time), a feature its presence turns on (SSH, a kiosk), or a record. Such a block may hold a single field. A block that only groups fields, or wraps one list of something else's, is not written (P1). Depth is at most four levels. | Reconciles P1's wording with the parts and features of 0100; the measured depth is four | The walk (M3.179) |
| **Y6** | **A yes/no is named for the property, positively**, as an adjective or a participle (`tagged`, `mirrored`, `encrypted`), never `is_`, `enable_`, `disable_`, `no_`, `use_`; what its absence means is its field's class (0100), like any field's. | Google AIP-140, Kubernetes conventions | The walk with the glossary's word class (M3.179) |
| **T1-T5** | **Substitution, never templating** (section 4). | Q-270; the Helm, Salt and Ansible failures | The reader's types; fuzz and property tests (M3.1) |
| **E1** | **A refusal is one of a fixed set of kinds**: unknown key (with the keys the block takes, nearest first), missing (`choice-not-written`, a required fact), refused value (with the forms the type takes), duplicate (naming the first), unresolved reference (naming the nearest names), contradiction (naming every line) -- each with its identifier of the catalogue, file, line, column, what was expected, what was found and the line to write. A finding held until acknowledged is decision 0154's own kind, never one of these. | Kubernetes' field errors, rustc's diagnostics, the owner's rule of 2026-09-20 | The reader's error types (STD-YAML-04, standardsgate); `near::nearest` for unknown keys (M3.179) |
| **G1** | **A new block passes the language before it lands**: its words from the glossary or added with their source, its shapes from S1, its absence from the classes, its checks green. Held to it now: people's resources (0275), people's test steps and kinds (0277: `json`, `method`, `body`, `valid_for`, `journal`), sshcerts' host keys, passwordpolicy's `passwords`, a service's health endpoint, `physical_access` and `vault.pin` (Q-585), the continuity fields (0084), the retention classes (0160), M3.34's roles. | The owner: "uniform paradigms everywhere" | The checks; a design review item for meaning |
| **C1** | **One canonical form**: keys in the schema's order, a list of single words or names in flow style, entries in block style, a scalar quoted only where Q-525 requires it, comments kept. `atomos format` writes it; the examples, fixtures and listings are held to it. | Every file reads alike; `terraform fmt`, `gofmt`, `cue fmt` | `atomos format --check` in the contract stage (M3.183) |
| **D9** | **Stated once in the documentation too.** `rules.md` is the one rulebook; the table of fields, the reference's field tables and the JSON Schema are generated from the schema (M3.59); `docs/schema/README.md` teaches by example and links, restating no rule. | Four restatements already diverge | The generated files as golden files (M3.59) |

A reserved word inside a value domain stays where it names a source or an
act the field's value type can never spell (no address is `dhcp`, no key
is `generate`), and its glossary row says so. `tls_name: none` fails that
test -- a name field whose sentinel switches encryption off -- and becomes
the yes/no `tls: false` beside it (section 3).

**Amended 2026-12-23** (roadmap M3.176; archreview-r19 R19-3): the labels
of this section are not unique across the one registry of decision 0279 --
decision 0264's check `C1` and the ports' records' `D1` meet them -- so
every rule of the rulebook has an identifier of 0279 §1's form,
`S-<TOPIC>-<n>`, written before it in `docs/schema/rules.md`, its label
beside it; the rulebook's table of identifiers maps one to the other (N3 is
`S-WORD-3`, D7 `S-CLASS-7`, D9 `S-DOC-1`, C1 `S-FORM-1`, E1 `S-ERROR-1`, G1
`S-EXTEND-1`, T1 to T5 `S-SUBST-1` to `S-SUBST-5`). A test or a check
names a rule by its identifier, and, from roadmap M3.179, a refusal.

**Amended 2026-12-23** (the coordinator's ruling on the review of M3.176):
N4 states a fourth variation -- a *reference named for its list*, a list
of references named, by P3, for the list whose entries it names, declared
in a block that encloses it or at the file's top (an allowance's
`networks`, a right's `machines` and `sites`), the shape the kinds check
of `docs/schema/fields.md` already read as one word; the rulebook's
"One word, one kind" (`S-CLASS-13`) and the table of fields refer to it
and state nothing of their own. Y6 states one exception: a test's
`holds`, the owner's word (Q-337 d), which outranks this decision. Y1 is
withdrawn into Y6, which says it sharpened, so that one rule has one
identifier (`S-BOOLEAN-1` withdrawn into `S-BOOLEAN-6`).

### 3. The words

Decided here (the coordinator's, by the owner's word of 2026-12-06):

| Now | Becomes | Source, and why |
| --- | --- | --- |
| `networks[].socket`, `bonds[].sockets`, the settings file's `socket` | `adapter`, `adapters` | "Network adapter" (IEEE 802 vendors, every operating system's own word for the card). Not `interface`: in atomos a network's name becomes its kernel interface's (rules.md "Names"), and the field names the card under it. The value grammar is unchanged (a hardware address, a PCI path, a bond), a kernel name like `eth0` still refused (Q-034) |
| `networks[].way_out` | `default_route` | iproute2's `default`, netplan's `to: default`, NetworkManager's `never-default` |
| a project network's `range` | `subnet` | RFC 4632, Kea, Docker's IPAM |
| `firewall.routes` | `firewall.forwarding` | The kernel's forward path (nftables' `forward` hook), OpenWrt's `forwarding`; frees "route" for routes. A mass noun naming a list, as Kubernetes' `ingress` |
| a test's `route` | `forwarding` | The same thing, asked (N4's test-kind variation) |
| WireGuard's `port: 51820` (a network's and a link's) | `port: udp/51820` | N4: one type for `port`; the value table's second form goes |
| `target: installation \| vm` | `delivery: installation \| vm` | How the image reaches its machine is its delivery -- the code's own word (`schema/delivery.rs`: "every delivery is the installer's"); `target` is a systemd target and a build target. The values stay, and a third one, if the owner takes projecttests' machine that only the test world reaches (decision 0277), joins them |
| `pools[].holds: backups \| state` | `pools[].purpose: backups \| state` | `holds` stays the test's polarity, as the owner chose it (Q-337 d) |
| `telemetry.to` | `telemetry.url` | The glossary's own word for a URL |
| `dns.tls_name: none` | `dns.tls: false` | A protecting yes/no, acknowledged as `dns-in-the-clear` as now; `tls_name` holds a name alone |
| the settings file's `pools[].disks` | `serials` | `disks` keeps the count |
| a test's `on` | `of` | N5 (`on` is a YAML 1.1 boolean); a relation word beside `by`, as P3 requires where an entry names two machines |
| a test's `link` | `symlink` | `ln -s`, `symlink(2)`; a `link` is a WireGuard link of the project (Q-274); people's symbolic links (0275) take `symlinks` |
| `brake`'s 30 keys | `brake`: entries of `act` (the 14 classes as its values), `each` (one administrator's limits) and `together` (all administrators') | The owner's word for the mechanism (Q-481, "one global velocity brake") stays; "rate limit" already means a service's limits per client (§12, Q-036). The classes become values of one field, the two structs that repeat them one |

What stays, with the reason:

- `role: consumer | provider`, with an honest `atomos` row: "router",
  "server" and "laptop" are never written in a project (Q-465), `gateway`
  is the next hop's address, and `client`/`server` name programs. The
  roles of people (Q-356's "a role is configuration", M3.34) are the word's
  general sense; when M3.34 is designed, the network attachment's field
  yields the word to them, in that slice.
- `internet: none | outbound | exposed` (Q-330), `instances: one | many |
  pair`, `isolation`, `tagged`, `gateway`, `priority`, `vlan`, `dhcp`,
  `tunnel: split | full`, `networks` at both levels (N6).
- `acknowledge`, `warning`, `subject`, `because` (Q-338, 0154).
- `proprietary` (Q-521), `file_cache` (Q-507 as amended), `dot_files`,
  `reads`, `external`, `people`, `capacity`, `room`, `lookup`.
- A test's `holds` (Q-337 d), `kernel` (the owner avoids "module" outside
  atomos's modules, Q-466; its row says "a loaded kernel module, by its
  name"), `encrypted` and `tls` (N4's test-kind variation), a bond's `mode`
  (the kernel's term), `dyndns2`/`rfc2136` as keys (Q-337 e, S3), `links`
  (Q-274).
- `unbuilt-*` acknowledgements in the examples (0154, the owner's ruling);
  their reasons are written without milestone numbers.
- `files[].replaces_atomos` waits for conflictdetect and decision 0275,
  where touching an object atomos owns becomes a conflict finding.

### 4. Substitution, never templating (T1-T5, roadmap M3.1)

Q-270 decided "no Jinja in the YAML, a `${name}` substitution that stays
valid YAML". Made precise:

- **T1.** A file is read as YAML first, by atomos's reader, so that it is
  YAML as written -- for the editor, the assistant and a JSON Schema.
  Substitution happens on the parsed tree, never on text: nothing a value
  holds can make indentation, a key or a line.
- **T2.** A scalar that is exactly `${name}` takes the variable's value with
  its type -- text, a number, `true` or `false`, a list or a table. Inside a
  longer text a variable is spliced as text, and must be text, a number or a
  yes/no; a list or a table there is refused at the `${`. A key is never
  substituted (S2). `$${` writes a literal `${`.
- **T3.** What a file or a command gives is data: it is never substituted
  again, at any depth (the trust rule Ansible 2.19 adopted after its
  template-injection defects).
- **T4.** `variables` is a list of entries (S2): `name`, one of `value`,
  `file` and `command` (S3), and beside them `parse`, `timeout` and
  `working_directory`, the tool's own. A project's variables are known in
  the project's file and in every machine file of it; a machine file's in
  that file alone; a name in both is refused (no shadowing, no override).
  A variable used nowhere -- in no file of the project and in no file
  template it ships -- is refused.
- **T5.** An unknown `${name}` is refused at its span, naming the nearest
  names; every later error about a substituted value names the line and
  column of its `${`. `validate` prints each variable's value and source,
  as today; no `render` command returns (round 16 removed it, M3.44).

**Amended 2026-12-26** by the coordinator (on the review of block
buildrecord2, which proposed it; REQ-BUILD-717): T5 was written before
REQ-BUILD-717 and before the coordinator's ruling of 2026-12-25 on the
review of block buildrecord, "no value of a variable goes into a log line",
and its "prints each variable's value ... as today" contradicted both; the
case they exist for is a key a `file:` variable reads, said into a CI's
log. So T5's `validate` names each
variable with where its value came from and how -- written, read from a
file, printed by a command -- and not its value. A value may be anything,
a key read from a file among them, and what `validate` and a build say is
kept in logs a person does not choose; the value is seen where it is used,
in the configuration as read (its description, its decisions), and the
record of a build names a literal's and a command's whole and a file's by
its SHA-256. Held by atomos-cli's
`a_value_read_from_a_file_is_in_no_line_validate_says_of_its_variable`:
a `file:` variable's value in no line `validate --verbose` says, at debug
level too, but the description it was put into.

Jinja stays, in full, for the files people ship as templates (Q-270;
people's resources, decision 0275). Decision 0017's "the whole template
language" is reversed for the YAML; 0021's "a value is one value" is what
T2 makes structural. `rules.md`'s "a file is rendered before it is read",
`docs/schema/README.md`'s Jinja section, CONTRIBUTING §11c and §14b are
rewritten with M3.1.

### 5. The checks

Each rule is a positive, structural check in the one rule registry of 0279
(standardsgate), never a second registry. The schema's own walk is the
engine:

1. **M3.179:** the serde walk of `tests/reference.rs` generalised into one
   walk of `Project`, `MachineFile` and the settings file -- M3.48's
   remaining step -- yielding every path with its word, shape, type,
   enumerated values and declared N4 variation. The checks are tests of
   `atomos-config` (atomos-ci links no product crate), each with a breaker,
   registered in 0279's registry: N3, N4, N5, N6, S1, S2, S3, S5, Y6 and
   E1's nearest keys; S4 by construction in the reader with its property.
   `ci/legacy.sh`'s regex walk keeps one job until M3.59's derive registers
   every reader type: CONTRIBUTING §11c's guard that no struct read from
   text is unreachable from a file a person writes. Its 18-word list goes.
2. **With M3.59** (standardsgate's language gate): the same checks read the
   registry's derive; the classes (M3.56), the generated tables and the
   JSON Schema follow.
3. **C1 (M3.183):** `atomos format --check` over every example, fixture and
   listing, in the contract stage.

Every check runs on develop first. A violation it finds is fixed in its
slice or, where a decided row removes the field (section 6), listed with
that row and an expiry, as 0279's debt lists require.

### 6. Decided directions the language follows, not yet built

Three of the owner's decisions remove whole parts of today's files; the
words above do not rename what they remove:

- **People are runtime data** (Q-356 as changed by Q-491, Q-483, Q-487): a
  person exists once, in Identity where it exists, a local person created
  with e-mail, key and name; policy is YAML, membership is runtime. Today's
  persons in `users`, their keys pasted under `ssh.users[].keys` on every
  machine and `desktop.users` are shapes from before these decisions --
  the repetition of keys ends with them, not with a project list of people
  in the YAML. Their row is Identity's and M3.34's, not this record's.
- **Foreign devices are runtime data** (Q-487): a WireGuard peer that is
  not an atomos machine leaves `networks.wireguard.peers` with its key.
- **The administrator list becomes signed acts in the ledger** (Q-491,
  roadmap M9.43): `administrators` and `recovery` leave the project's file.

Until then, a new field holding a public key is `public_key` (sshcerts'
host keys among them), and `key` keeps the sense of a secret by vault
reference.

### 7. Slices

| Row | Slice | Waits for |
| --- | --- | --- |
| M3.176 | The rulebook: identifiers, the rules of section 2, the glossary as data with sources, the language's stale records reconciled | the coordinator's acceptance of this record |
| M3.1 (amended) | Substitution: T1-T5, `variables` a list, Jinja out of the YAML | the same; in parallel with M3.176 (it owns the template texts) |
| M3.177 | Words, the network: `adapter(s)`, `default_route`, `subnet`, `forwarding`, `port: udp/...` | M3.176 |
| M3.178 | Words, the machine and the project: `delivery`, `purpose`, `url`, `tls`, `serials`, `of`, `symlink`, `brake`'s entries | M3.177 |
| M3.179 | The checks on one walk | M3.176-M3.178, M3.1, 0279's registry, projecttests' test words |
| M3.183 | `atomos format` and the canonical form | M3.58, M3.59 |
| M3.180 | Choices at their owners' homes | F1 |

### 8. What a person meets

No translation and no former spelling: until 1.0 a renamed key is refused
at its line with the keys its block takes, the new one among them
(decision 0082, Q-331). The examples, fixtures, listings and the manual
change in the same slice as each word.

### 9. Held for the owner

- **F1.** Where the choices every machine repeats have their home:
  keyboard and locale on the site; the journal's days in 0160's
  `retention` block; `sleep` only where a person sits at the machine.
- **F2.** `wifi` or `wlan`: the built word against the owner's written
  answer to Q-337 c.

The report of the research round states each with its context, the
decisions on it, the options and the recommendation.

### 10. Prior art

Taken: Kubernetes' API conventions (lists of named objects, no maps of
subobjects, no two-shape fields, enumerations over booleans, a small fixed
set of error kinds); Google's AIP-140 and AIP-126 and api-linter (each
rule a numbered guideline enforced in CI); Ansible 2.19's trust rule;
typed insertion into a tree (CUE, HCL, Go's `html/template`); Compose's two
levels of `networks`; NixOS's documentation generated from declarations;
`terraform fmt` and `gofmt`; Puppet's compile-time uniqueness; Borg and
Omega's clean separation of computation from data.

## Alternatives

- **Defaults back for the near-universal choices:** reverses Q-518's core,
  which the owner confirmed ("so bin ich zufrieden"); F1 removes most of
  the repetition by homes instead.
- **Full Jinja kept, the rendered text validated:** contradicts Q-270 and
  loses the editor, the assistant and the JSON Schema.
- **Text substitution of `${name}`, as Compose does:** the Helm and Salt
  failures (indentation, re-typing, injected structure) by design.
- **Maps keyed by name for named collections:** keys become data,
  uniqueness depends on the parser, and an editor cannot complete a name.
- **`role: host | router`:** the general words, but "router" is a label of
  what a machine is (Q-465), and a network's provider need not forward.
- **`interface` for the adapter:** a network's name is already its kernel
  interface's name in atomos.
- **A project list of people with their keys:** contradicts Q-356, Q-483
  and Q-487 (people are runtime data).
- **The records in a second YAML file:** Q-491 moves them into the ledger.
- **`kernel_module`, `tls_port`, a bond's `policy`, `rate_limits`:** the
  owner avoids "module" (Q-466); the test-kind variation of N4 covers
  `encrypted` and `tls`; `mode` is the kernel's term; "rate limit" is a
  service's per-client limit.
- **Units in key names** (`timeout_seconds`): for wire APIs read in many
  languages; one reader reads these files, and the value types close the
  unit tokens.

## Consequences

- The language reads in the words of the standards a system administrator
  knows; each remaining coinage carries its reason in the glossary.
- A word read once is known everywhere, and the walk keeps it so; the
  three variations are rules, not silent exemptions.
- No template language inside the YAML: every file is YAML as written.
- Fourteen keys change their spelling or shape, in two slices scheduled
  with QA so that parallel lanes rebase once.
- The rules stop drifting apart: one rulebook, the rest generated, each
  rule held by a check with a breaker.
