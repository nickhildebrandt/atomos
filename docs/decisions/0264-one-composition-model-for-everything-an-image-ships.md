# 0264 -- One composition model for everything an image ships

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 (research
`depmodel`, the owner's voice of 2026-12-22 ~12:00: "one solid dependency
model for everything an image ships ... derived from roots, verified
against the built image, the SBOM from the same graph, no static lists");
its questions Q1 (Recommends of packages a person names) and Q2 (the
granularity, below) decided (a) on 2026-12-22 ~20:56 by the coordinator, to
whom the owner left them, and the evening items 5.6 (the owner) and 5.10
(the coordinator) with them ([Q-646](../QUESTIONS.md#settled); the
amendment of 2026-12-23 below; and the coordinator's of 2026-12-24 on
elfedges' review, the dlopen feature's entries, below); amended 2026-12-24
(roadmap M15.108: the record's first query, `met`, and the image's
accounts held to it, C-COMPOSITION-11, below); amended 2026-12-29
(recipeaccounts: an image's fixed accounts read from the build's record of
how its base was laid, below); the vocabulary and the record
built (roadmap M15.60, with M3.108), the rest planned in M15.61-M15.72; in the owner's register D-20261222-0500-2 (the owner, 2026-12-22 05:00) ·
**Paragraphs:** §5, §12, §13, §15.5 · **Amended by:** decision 0275
(accepted 2026-12-22, its build row roadmap M3.136), point 5 --
an owned object beside the interfaces, one table of
namespaces, a file's owner and its writer apart, a resource's provenance an
attribute; written in below · **Amends:** 0039 (one sentence), 0064 (one
consequence), [0275](0275-resources-every-change-a-typed-declaration.md) (`package` an interface only, points 1 and 2) · **Extends:** 0056's package path to atomos's own programs ·
**Builds on:** 0159, 0077, 0091, 0154, 0162


**Amended 2026-12-29** (recipeaccounts, roadmap M15.108; the coordinator's
ruling of 2026-12-25 for foldtrain4): C-COMPOSITION-11 is one check, whose
source of an image's fixed accounts and groups is the build's own record of how
its base was laid (`atomos_modulekit::base::Laid`, noted by the step that lays
it), never the image's content. A base laid from Debian's packages is held to
[0026](0026-the-accounts-debian-makes.md)'s tables as before; one laid from the
line's recipes to what its recipes' sysusers.d(5) files declare
([0300](0300-the-exit-from-debian.md) amending 0026, M24.3), each name at the id
its declaration gives and a member of the package of the recipe that declares
it, its file the evidence: a name they do not declare is refused, one they declare and the image
lacks is missing, and one with another id, or another name holding one of their
ids, is refused naming the declaration. A package laid from Debian on either
base keeps its package interface's names. The derivation `accounts` draws both
sources, so that C-COMPOSITION-8 refuses a resource for a name the base fixes as
for one a package makes. Atomos's own package is spelled
`component:local:<name>@<version>`, a recipe's name and version in the line's
own grammar, by the one test of each the recipe format reads them by
(`atomos_objects::recipe_name`, `recipe_version`; the coordinator's ruling of
2026-12-29 on the review of recipeaccounts), none of whose characters is a
separator of the record's text; so the grammar's `accounts` row reaches
atomos's own package as well as a package interface, which Debian's
characters cannot always spell.
## Context

What goes into an image is decided today by some fifty hand-written lists
in about thirty files. Debian's package graph is rebuilt five times and
dpkg's status read by five parsers; atomos's own programs are laid as loose
files beside dpkg, their libraries listed by hand in seven modules and
checked only afterwards; the set of atomos's programs is written six times.
The image's bill of materials names the package tooling the build removed
and leaves out atomos's own programs, the Desktop, the Manual and the
initramfs (the research's §2; the bill's first correction is 10-sbomtruth).

The research (`depmodel-report.md`, with an inventory, a prior-art survey
and a lab of seven trixie roots, its ELF reader checked against readelf on
5,543 files) found that file-level reachability cannot decide membership:
even the fullest rule -- every executable a root, every `.note.dlopen`,
every plugin directory -- leaves 50 packages and 88 MB of a desktop
unreached, most of them data (fonts, icons, tzdata, schemas), and tools
that trim by traces break 2 of 7 and 14 of 22 programs in two studies.
Debian's own metadata -- relations, `Provides`, the Contents index, the
`Gstreamer-*` fields -- is the backbone; ELF, notes and the plugin
registries are sources of edges and checks.

## Decision

1. **Every build makes one composition graph** on `atomos-graph` (0159):
   **components** -- Debian packages, packages atomos builds (its own
   programs and recipes' outputs), the resources modules declare (0275),
   build products, crates, and identified foreign components (0162, with
   M15.69) --, **interfaces** a need names and providers meet (sonames,
   paths, package names real or virtual, plugin slots, `.note.dlopen`
   features, kernel modules, firmware files, units, D-Bus names, accounts
   and groups), **owned objects** one resource decides (0275), **files**,
   and the **artefacts** and **roots of intent** above them. Every edge
   says its derivation and its evidence.
2. **Each artefact -- system, initramfs, UKI, disk, VM, test and container
   image -- is the closure of its roots.** Roots are intent: Debian's
   Essential and required set without the package tooling, the machine's
   module instances, the project's `packages:`, Desktop, Manual, kernel
   and consented firmware categories. Below a root nothing is listed by
   hand; a definition a decision owns -- the tooling (0064), blocked kernel
   modules (Q-519), OpenZFS's leave-outs (Q-598), the boot storage drivers
   -- is written once, with its decision.
3. **Membership is at component granularity** (Q-519 as amended on
   2026-12-20; Q2 decided (a), Q-646): Debian packages stay whole,
   and file-level selection is only in what atomos assembles itself (the
   initramfs, scratch container images).
4. **Edges are derived**, one deriver for each source: the signed index
   (relations by Debian Policy 7.2's four strengths, `Provides`, the
   package's own name, `Gstreamer-*`), the Contents index, owners' file
   lists, ELF `DT_NEEDED`, `PT_INTERP` and `.note.dlopen`, `#!`, units'
   `Exec*`, the plugin registries, `modules.dep` and `softdep`, the one
   reading of the crate graph, the module registry, and typed needs.
   Recommends and Suggests are recorded and followed only by policy
   (§15.5); a package a person names brings its direct Recommends, one
   level and never one a decision keeps out (Q1 decided (a), Q-646).
5. **Removal:** the run closure is kept by all four strengths (0064 point
   2); what only the build phase reaches leaves.
6. **Every artefact is checked before it is packed**; every QEMU claim's
   trace of code loads stays inside the graph; traces verify, never decide.
7. **Each artefact's bill of materials is written from the graph**: members
   as components, the build tooling under `formulation`, dependencies with
   their evidence, `compositions` complete only after the checks.

### The vocabulary, as decision 0275 point 5 amends it

- **(a) An owned object is a node kind of its own beside the
  interfaces.** An interface is a group of providers a need is met by
  (`HasMember`, one of n); an owned object is what one resource decides
  exclusively, or what an owner composes from contributions others give it
  (0275 point 4: the accounts databases, the firewall's ruleset, a unit's
  drop-ins). The record built now holds exclusive claims, one claimant
  each; contributions join with roadmap M3.136. **One table** names, for
  each namespace, which it is:

  | Namespace | Interface | Owned object |
  |---|---|---|
  | `path` | yes: a program, a file needed | yes: the file a resource decides |
  | `key` (`path#key`) | -- | yes |
  | `soname`, `slot`, `feature`, `firmware`, `package` | yes | -- |
  | `unit`, `dbus`, `kmod`, `account`, `group` | yes | yes |
  | `uid`, `gid`, `sysctl`, `cmdline`, `alternative`, `tmpfiles`, `listen` | -- | yes |

  **`package` is an interface only**, never an owned object, and there is
  no package resource. A package is shared: two modules that both want
  libc6 agree, where two exclusive claims would contradict each other. A
  module that wants a package needs `interface:package:<name>`, which the
  package installed meets. This amends 0275 point 1, which lists
  `package:` among the namespaces a resource claims, and point 2's package
  resource kind. *At intake:* the primitives block (roadmap M3.136) takes
  0275 points 1 and 2 with this amendment.

- **(b) A file's owner and its writer are two facts.** Its owner is what
  ships it -- a package's list, a resource, a build product -- by one
  `contains` edge, so the bill of materials stays true; its writer, at
  most one besides the owner, is the resource that decides its content
  over a package's (`replaces`; §11c's one writer, Q-099): only a file
  Debian's or atomos's own package ships has a writer; a build product's
  or a resource's file has none.
- **(c) A resource is the "module output" component**: its realised paths
  and claimed objects are `contains` edges, its needs `requires` edges.
- **(d) A resource's provenance** -- the module instances that declared
  it, the outermost first -- is an attribute of its node, never a
  `built-from` edge, which stays the build's pedigree the bill reads.

**One vocabulary crate** holds both decisions' words, `atomos-composition`
(M15.60, and M3.136's resources in it): no second graph.

**The grammar of edges** says, for each derivation, which edges it may draw,
and the record refuses any other. Two sources that draw one edge keep the
first reason in the order of the derivations below (0159's rule), which
puts what Debian declares before what a reader observed. "Package" is
Debian's or atomos's own; an interface is named by its namespace:

| Derivation | From | Relation | To |
|---|---|---|---|
| `package`, `provides` (the index) | interface `package` | has-member | package |
| `pre-depends`, `depends` | package | requires | interface `package` |
| `recommends`, `suggests` | package | wants | interface `package` |
| `gstreamer` (`Gstreamer-*`) | interface `slot` | has-member | package |
| `contents` (the Contents index) | interface `path`, `soname`, `firmware`, `kmod` | has-member | Debian package |
| `listed` (an owner's list) | package | contains | file |
| | interface `path`, `soname`, `firmware`, `kmod`, `unit`, `dbus` | has-member | package |
| `accounts` (decision 0026's tables; a recipe base's sysusers.d(5) files) | interface `account`, `group` | has-member | interface `package`, atomos's own package |
| `realised` (0275 point 5 (c)) | resource | contains | file, owned object |
| | interface `path`, `unit`, `dbus`, `account`, `group` | has-member | resource |
| `product` | build product | contains | file |
| | interface `path`, `soname` | has-member | build product |
| `trigger` | build product | built-from | package |
| `crate` | atomos's own package | built-from | crate |
| `nesting` | artefact | contains | artefact |
| `root` | artefact | contains | root of intent |
| | root of intent | requires | any interface, atomos's own package, resource, build product |
| `module` | root of intent | requires, wants | root of intent |
| `typed-need` | root of intent, package, resource, build product | requires, wants | any interface |
| `needed` (`DT_NEEDED`) | file | requires | interface `soname` |
| `interpreter`, `shebang`, `exec` | file | requires | interface `path` |
| `note-required` | file | requires | interface `soname`, `feature` |
| `note-recommended`, `note-suggested` | file | wants | interface `soname`, `feature` |
| every `note-*` | interface `feature` | has-member | interface `soname` (the alternatives of a feature that is one note, UAPI.12: one meets it) |
| every `note-*` | interface `feature` | requires | interface `soname` (each note's one library, of a feature that is several notes: each is needed) |
| `registry` | file | requires, wants | interface `slot` |
| | interface `slot` | has-member | package |
| `kernel-dependency` | file | requires | interface `kmod` |
| `softdep` | file | wants | interface `kmod` |
| `weakdep` | file | observes | interface `kmod` |
| `firmware` (a module's `.modinfo`) | file | observes | interface `firmware` |
| `undeclared` (evidence required) | file | requires, wants | interface `soname`, `path`, `slot` |
| `observed` (evidence required) | package | requires | interface `package` |

*(The feature's rows amended 2026-12-24, the coordinator's ruling on
elfedges' review, roadmap M15.62: a feature requires each of its entries,
and only the sonames inside one entry are alternatives. systemd writes one
note for each `dlopen` site, so one feature may be several notes -- its
`tpm` is `libtss2-esys.so.0`, `libtss2-rc.so.0` and `libtss2-mu.so.0`,
three notes, each needed --, which the row as first written would have let
any one of them meet. A feature of several notes one of which names
alternatives, a feature of notes of different priorities, and a note of
alternatives that names no feature have no edges the grammar can say: the
drawing says them (`edges::Undrawn`), never draws a guess.)*

*(Rows `weakdep` and `firmware` added 2026-12-23, roadmap M15.71: a
module's weak dependencies, which `modules.weakdep` lists and modprobe
never loads, and the firmware its `.modinfo` says it may ask for, drawn
by `atomos-kernel-modules`' one reader of the kernel's module files. Both
are observations (`observes`), as the coordinator ruled on the block's
review the same day: no order, no availability and no closure follows
one, so the run closure over all four strengths -- soft edges on, point
4's policy and point 5's removal alike -- never reaches a firmware's
package, and unconsented firmware cannot ship through a later walk that
forgets an exclusion. A missing firmware is named by M24.15's check,
never selected.)*

Every reason handed to the record is held to the grammar, also one the
graph does not keep because another reason for the same edge sorts before
it: whether a deriver's mistake is caught never depends on the order of
the derivations.

**The accounts and groups Debian makes** are read from decision 0026's
own tables, never listed a second time: base-passwd's `passwd.master` and
`group.master`, whose accounts the package `base-passwd` provides, and
`package-accounts.tab`, each account and group a package creates with the
packages that create it. The derivation `accounts` draws
`interface:account:<name>` or `interface:group:<name>` `has-member`
`interface:package:<package>` -- the table names packages, not versions,
and the package installed meets its package interface --, so several
packages that create one name are several members of one interface. A
module that needs such an account states a need on it; a resource for an
account or group Debian makes is refused (C-COMPOSITION-8, class C) -- and,
since 2026-12-29, one a base laid from the line's recipes fixes, drawn by the
same derivation from its sysusers.d(5) declarations (below, recipeaccounts).

An interface with members is a group one of them meets; one without is a
node the checks report.

**The record** is the graph in atomos-graph's canonical form (M3.108) and
its nodes' attributes (a file's kind and writer, a resource's provenance, a
digest), one text, read back only from exactly that text; its SHA-256 names
one composition and enters the build's record (Q-328). It holds by
construction one owner for every file, one claimant for every owned object
and the object every resource is identified by, no resource for an account
or group Debian makes, a writer that claims the path it writes over a
package's file, and a claimed path's file shipped or written by its
claimant.

### The checks, by their finding identifiers

The research's C1-C6 are named, in code, by their entries of decision
0154's catalogue; the identifiers below are reserved here and registered in
the catalogue by the row that raises them, M15.67, each with its rule
identifier (decision 0279's `C-COMPOSITION-n`, held by the rule registry when it
is built) and its class:

| Research | Finding identifier | Kind (0154) | Rule | Class |
|---|---|---|---|---|
| C1 ownership | -- (by construction: the record refuses an unowned or twice-owned file) | refused | C-COMPOSITION-1 | C |
| C2 reason | -- (by construction: membership is the closure) | refused | C-COMPOSITION-2 | C |
| C3 linkage in the artefact | `requirement-unresolved` | held | C-COMPOSITION-3 | P |
| C4 strict edges, atomos-made | `edge-undeclared` | held | C-COMPOSITION-4 | P |
| C5 typed needs | `need-unprovided` | held | C-COMPOSITION-5 | P |
| C6 decided invariants | `invariant-broken` | held | C-COMPOSITION-6 | S |
| the grammar, its evidence, the groups | -- (by construction) | refused | C-COMPOSITION-7 | C |
| one claimant for each object; a resource's own object; a claimed path's file; no resource for an account a base or a package makes (Debian's, or one a base laid from the recipes fixes, amended 2026-12-29) | -- (by construction) | refused | C-COMPOSITION-8 | C |
| writers (over a package's file), provenance, attributes | -- (by construction) | refused | C-COMPOSITION-9 | C |
| every node's own text | -- (by construction) | refused | C-COMPOSITION-10 | C |
| the finished image's accounts and groups are what the composition meets (M15.108, amendment below) | -- (refused before packing, `atomos_engine::derived`) | refused | C-COMPOSITION-11 | P |

The record's refusals name their rule and their class in code
(`Error::rule`, `Error::class`).

### Left

- **Changing an account Debian makes** (its shell, its home, its groups):
  evening items 5.6 (a), the owner's (~20:07), and 5.10 (a), the
  coordinator's (~20:56), answer the principle, as
  [0275](0275-resources-every-change-a-typed-declaration.md) records them
  (F1, F5): people declare their own resources at the depth of a module's,
  and a configuration file a Debian package ships takes typed edits. An
  account Debian makes is neither: this record still refuses a resource
  for one (C-COMPOSITION-8), and whether and how a module changes such an
  account is left to the resource rows (roadmap M3.136, and those that
  enter with their blocks); until then a module only needs it.
- **Q1** (evening item 15.1) and **Q2** (evening item 15.2) are decided
  (a), points 3 and 4 above (Q-646); M15.70 builds Q1's rule.

C6's `packages:tooling_absent` is restated positively when it moves onto
the record: the image's packages are exactly the run closure, rather than
"these are absent" (the owner, 2026-12-22 05:29).

### Amended 2026-12-24: the record's first query, and the image held to it

Roadmap M15.108 (the owner's rule of 2026-10-18 that nothing comes into
being that nobody declared, R02-004). The record gains its first query,
`Composition::met`: the interfaces its components meet -- a component meets
every interface it is a member of, and an interface is met where as many of
its members are met as it needs, a least fixed point over `has-member`. The
build asks it of the finished tree's accounts before anything is packed
(C-COMPOSITION-11, class P): a composition of the packages installed (each
meeting its package interface), the names decision 0026's tables give those
packages (the derivation `accounts`, drawn only for the names a package of
the image makes, so that a name no package of the image makes stays one a
configuration may declare, as decision 0026 and
[the accounts' page](../build/accounts.md) ("What the check step does with
them") say), and a resource for each account `users`
declares and each of atomos's own service accounts -- one list,
`atomos_config::accounts::ATOMOS`, each with the module that makes it -- whose
module ran, with the group of its own name and the module instance as its
provenance. `/etc/passwd` and `/etc/group` must name exactly the accounts
and groups the composition meets, and each difference is refused by name,
with what meets a missing one. Each name is one line of its file -- the C
library answers the first of two, a tool the last, so a second line under a
declared name could be a second root -- and the names of decision 0026's
first table keep its ids, which no other name holds; a line that is no
entry is refused with its number. Every refusal names its rule
(`Undeclared::rule`, `Undeclared::class`).

Two parts are held beside the graph until the vocabulary carries them, each
said here so that it is not taken for the model: **memberships** are a
group's contributions (0275 point 4, roadmap M3.136), held against
`users.groups` directly; and **which of a module's accounts it makes for a
configuration** is the module's own decision until its resources are
declared through M3.136, so atomos's own accounts are held to their module
having run rather than derived from the configuration. The composition is
built for the accounts alone and kept nowhere: when M15.61's kept graph
writes the record, the check asks the same query of it, and its own builder
goes.

## Not chosen

- **File-level reachability over Debian's content** (the lab: 50
  packages, 88 MB unreached on a desktop, most of it data).
- **Membership derived from traces** (2 of 7 and 14 of 22 failures).
- **apt or an external solver on the build path**; a CDCL solver before a
  lock raise needs one.
- **SPDX beside CycloneDX** (0046).
- **Selecting GStreamer's packages from the apps' allow-lists** (the owner,
  2026-12-22 ~07:45: every codec ships); the `Gstreamer-*` fields check
  them.
- **A new relation in atomos-graph** for owner and writer: the writer is an
  attribute that holds at most one value by its type, so "one writer" needs
  no check, and closures over `contains` stay membership.
- **Each source's own evidence on one edge**: the graph keeps one reason for
  one edge; the derivations' order keeps the declared one.

## Consequences

- **0039, one sentence:** "each program's module asks for its libraries'
  packages" becomes "each program's packages are derived from the
  program" (M15.64).
- **0064, one consequence:** the bill lists the tooling under
  `formulation`, never `components`; points 2, 3, 6, 7 and 8 stand, as
  edges and queries.
- **0056's package path** carries atomos's own programs (M15.64, with
  0045's builder wired).
- **The one dpkg-status reader** the research put in M15.60 is decision
  0264's consumer of `debianformats`' crate, where Debian's formats are
  read once; the composition never reads dpkg's files itself.
- Reversing it means restoring the lists; no compatibility is kept before
  1.0.

## What checks it

`atomos-composition`'s tests: every node's text both ways against the
table of its documentation, every refusal of a text; the one table of
namespaces against the node kinds; the grammar held, over every derivation,
kind and relation, to the table of the grammar above written as data, and
to every reason handed over in either order; decision 0026's tables read
whole against their documented forms, every name with a provider, needs on
an account base-passwd makes, a group three packages create and a name no
one makes (only the last unmet), and a resource for one refused; the record's
golden text, its digest against `sha256sum`, every refusal of the builder
and of the reader; the property that a composition -- packages, files,
sonames, module instances, resources with their claims in every namespace
of objects, writers and provenance, interfaces of every namespace -- has
one record whatever order it was handed over in and reads back as itself,
and that whatever the reader accepts is written back as the bytes it
read. `atomos-graph`'s tests
of its canonical form, likewise. The fuzz targets `read_graph` and
`read_composition`.

## Amendment (2026-12-23, block tonightrecords): the questions decided

On 2026-12-22 at about 20:56 the coordinator decided, under the owner's
delegation of the evening's list ("du kuemmerst dich", "you take care
of it"), Q1 (evening item
15.1) as (a) -- a package a person names brings its direct Recommends, one
level, never one a decision keeps out, since "any product installable"
needs a named package to work -- and Q2 (item 15.2) as (a) -- Debian's
packages stay whole, single files only in what atomos assembles itself,
following the owner's word of 2026-12-20 that Debian's content stays
whole. The owner answered item 5.6 (a) himself (~20:07, 0275's F1) and the
coordinator item 5.10 (a) (~20:56, 0275's F5), which settle the principle
of changing an account Debian makes, not yet its form (above). So the
record is accepted, and no question of it is open ([Q-646](../QUESTIONS.md#settled)).

The owner's decision of 2026-12-23 ~02:06 to leave Debian entirely re-frames
everything here that reads Debian's index, its relations and its packages
whole (Q1, Q2, the derivers of point 4): the planning lane `debianexit`
carries that change; this amendment records only the answers as given.

## Amendment (2026-12-27, block services): a project's own services

A project's own services are composed under C-COMPOSITION-11 as the
accounts `users` declares are: the accounts and groups
`atomos_config::accounts::of_services` gives them are declared by the project,
with the services module as their provenance, so that an image that lacks one
is refused as missing it, whatever ran.
