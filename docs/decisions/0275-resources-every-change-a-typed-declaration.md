# 0275 -- Resources: every change to a machine a typed declaration, and the steps, keys, tests and footprints derived from them

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 by the owner (voice,
~20:07 and ~20:12; research `primitives`, his voice of ~07:55 and ~08:15):
F1 (a), F2 at build time only and under grants, F3 and F4 (a), and F5 (a)
the coordinator's under his delegation (below); built of it: M3.136's first
part, with M15.60 (waits for review and stage 3), the rest not yet ·
**Paragraphs:** §5a, §5b, §7, §11b, §11c, §12, §12a, §13, §15 · roadmap
M3.136-M3.148, M15.77-M15.83, M9.72 (each but M3.136 enters the roadmap with
its block) · **Amends:** 0264 (accepted 2026-12-22, Q-646) -- an owned object beside its
interfaces, one table of namespaces, the owner and the writer of a path
apart (point 5); 0049 -- its WIT interface exchanges resources; 0022 and
§13's chained key (point 7) · **Amended by:** [0264](0264-one-composition-model-for-everything-an-image-ships.md) (accepted 2026-12-22, Q-646) -- `package`
an interface only (points 1 and 2); [0311](0311-no-plugins-and-no-webassembly.md)
(2026-12-23) -- no plugins and no foreign installation program (below);
[0326](0326-a-project-s-build-time-commands.md) (2026-12-23) -- no
`network` grant for a command (point 8 and F2);
[0276](0276-conflicts-one-judgement-over-claimed-objects.md) (2026-12-22) --
its table of namespaces refined by 0276 point 1 (`listen:` and `dbus:`
scoped, `control:` added; the table's edit 02-conflictdocs's); the
coordinator's ruling of 2026-12-26 on the review of M3.137 (finding 3) --
the realisers in a crate without input or output (below); the
coordinator's ruling of 2026-12-28 on the review of M3.138 (finding 1) --
a kind realised a set at a time, by instance -- and his ruling of the same
day at its laying: one entry a kind in two forms, and a set's key, and
the tree's one refusal of the kernel's directories (below);
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (2026-12-27,
D-20261227-1051) -- no NVIDIA graphics in 1.0, nouveau refused too
(below); the
coordinator's ruling of 2026-12-28 on the review of block owncopies
(finding 5) -- `atomos-objects` may depend on pure leaves (below); the
coordinator's ruling of 2026-12-28 on block declareexecutor -- a
download's review in its type, held to the lock's pin (below)
· builds on 0010, 0022, 0049, 0056, 0091,
0154, 0159 · **Amended 2026-12-30:** a build has no network because it runs in the one sealed build environment, never in a VM (the owner's D-20261230-0015 and D-20261230-0055-4; decision 0056 as amended 2026-12-30)

**Narrowed 2026-12-23** (the owner, 08:03; [decision
0326](0326-a-project-s-build-time-commands.md#the-network)) in point 8
and F2: a command gets no network, so the network is no grant; everything
a command needs arrives as a pinned download through the lock, on the
owner's condition that a person can realise everything that way.

## Context

The owner (2026-12-22, ~07:55): whatever a machine's administrator would
otherwise do by commands -- write a file, edit one, make a link, a unit, an
account -- is a typed, tested module in the YAML, "like Ansible, but far
more detailed, better, tested, automated, supported", and atomos's own
modules use the same modules among themselves, so that the tests, the
dependencies, the order of the steps and what is cached follow from them,
for people's projects as for atomos's own. At ~08:15: no concept of
"submodules" is wanted unless it adds value -- modules use modules; the scope
is everything around the image too (the fleet, publication, tests, analyses,
backups); a module wherever it helps caching, security, tests or analysis.

Half of it exists (research report, section 2):

- **The step is a typed footprint already.** `Step` declares what it reads
  and writes in the image (0022), what it installs, downloads and reads from
  the project; the engine orders by it and checks it when the step runs; one
  file has one writer (§11c, `one_writer`).
- **The base modules §5a names exist as free functions.** `systemfile`,
  `systemd`, `account` and `apt` carry the standards (§5a, §12), but they
  produce no steps of their own: the module that calls one declares the
  callee's writes by hand (`systemd::written_by`, `apt::installing`), so a
  footprint is said twice -- once by the writing, once in the declaration --
  and held equal only by the run-time check.
- **Most system state is written as text.** sysctl keys, kernel-module
  lists and tmpfiles rules are text through `systemfile`, ten files
  written by seven modules; there is no type for an account's group alone,
  an alternative, a diversion, a structured edit or a line in a file.
  Q-099 refuses a copy into sshd's, sysctl's, modprobe's and systemd's
  directories "naming the field to use instead"; for modprobe that field is
  `hardware`, for sysctl and systemd there is none yet.
- **The expectations are derived from the schema, not from what was
  built** (§7, `atomos_config::expectations`): an atomos module's own unit
  or sysctl gets a claim only where a schema field asks for it or where
  its values are restated by hand -- the hardening module's sysctl table
  is written twice,
  `atomos-modules/src/hardening.rs:151` and
  `atomos-config/src/expectations/hardening.rs:59`.
- **The keys are a chain** (§13): each step's key covers its parent's, so
  every step after a changed one runs again, and an unchanged result stops
  nothing (no early cutoff). Q-110 left "keys that depend only on what a step
  reads" as a question of its own, to be asked when taken up.
- **Nothing outside the image build is a typed, cached operation**:
  publication, tests, deliveries and analyses are imperative code.

## Decision

1. **A resource is a typed declaration of one piece of a machine's state**:
   a file, a directory, a link, a unit, an account, a sysctl key, a kernel
   module's setting -- in general words, the thing as the administrator
   knows it, never a command that makes it. Each resource kind states, by
   construction:
   - its **parameters**, a typed value with one canonical encoding;
   - the **objects it claims**, each by an ownership key in a namespace of
     its own -- `path:`, `path#key` (a key inside a file), `unit:`, `account:`,
     `uid:`, `group:`, `gid:`, `sysctl:`, `kmod:`, `cmdline:`, `alternative:`,
     `tmpfiles:`, and for what a machine does when it runs, `listen:` and
     `dbus:`, in one table of namespaces with 0264's interfaces --
     **exclusively**, or as a **contribution** to an aggregate another
     resource owns. A package is no such object, as decision 0264 amends
     this point: it is shared, so a resource that wants one needs
     `interface:package:<name>`, which the package installed meets;
   - what it **reads** (paths, a directory's listing, a path's absence) and
     what it **needs** (decision 0264's typed needs: a unit's program by its
     path, a link's target);
   - its **realisation**, a pure function from its parameters and what it
     reads to a patch of the tree (decision 0010) -- or, for a resource that
     runs a program, the program step that realises it;
   - its **expectations** at three levels (§7): from the model, against the
     built artefact, and on the booted machine.
2. **The set is small and complete** for what an image holds -- checked
   against every path atomos writes today (the research's census): file
   (content, a project's file, a template, a typed structured value, a
   download, saying `replaces` where it takes the place of what a package
   ships), directory, link, unit, drop-in (of a unit, a daemon's
   configuration fragment, udev's), enablement (wanted, aliased, masked),
   account and group, sysctl, kernel module (loaded, options, blocked),
   kernel command line, tmpfiles entry, download, and the opaque command
   (point 8) -- a package is needed, never a resource of its own (as
   decision 0264 amends point 1); a reference to an account is a value of
   its own, read as `account:<name>` rather than as the whole of passwd.
   Permissions, structured and line edits of an existing file and
   alternatives are used by no atomos module and are offered for people's
   resources (F1 (a)), typed edits of a configuration file a Debian package
   ships among them (F5 (a)). What a program step generates or deletes
   (dpkg's filters, the caches programs build) is that step's declared
   output, not a resource; a value computed at boot has atomos-init as its
   named realiser. Every kind prefers the program's own drop-in directory
   where the program reads one, then a whole file, then a structured edit,
   and a line edit last.
3. **atomos's own modules are made of resources.** A module returns its
   resources as data -- `Module::steps` stays a pure function of the
   configuration (0049: "data in, steps out"), now returning declarations
   instead of code that writes -- and the base modules of §5a become the
   **realisers** of their kinds: `systemd` realises units with the §12
   baseline, `systemfile` files with the file conventions, `account`
   accounts, and `apt` installs the packages the modules need. A standard
   therefore applies to every resource of its kind, whoever declared it, a
   third-party module of 0049 included. A footprint is never written by hand
   again: the step's reads and writes are the union of its resources'. A
   module's packages are its needs and its configuration its resources, so
   installing and configuring are separate steps by construction, the
   configuration after every program (the research's lab: a firewall port
   change costs 69 s today and a keyboard change 33 s, both rerunning chains
   whose results came out byte-identical, because one step installs and
   configures).
4. **Modules use modules through Rust; there is no hierarchy concept.** A
   module calls another's constructors and returns what they give;
   aggregates -- the accounts databases, the keyring's credential grants,
   the firewall's ruleset, a unit's set of drop-ins, nsswitch, the PAM
   stacks -- have one owner, and other modules give it **typed
   contributions** through an extension point it declares (as Guix's
   service extensions do); the owner composes them deterministically, and
   two contributions that cannot both hold are a contradiction naming both
   lines. Every resource carries its provenance, the chain of module
   instances that declared it, so `validate --explain` answers "who wants
   this, and why". A person's reusable bundle is a third-party module
   (0049), never a macro in the YAML.
5. **One model with decision 0264**, which this record amends in four
   places. (a) An **owned object** is a node kind of its own beside 0264's
   interfaces: an interface is a group of providers a need is met by
   (`HasMember`, k of n), an owned object is what one resource decides
   exclusively or an owner composes from contributions; a namespace may be
   both (`path:` is needed by a unit and claimed by a file), and one table
   names, for each namespace, which it is. (b) **The owner and the writer
   of a path are two facts**: its owner is what ships it -- a package, a
   resource, a build product (0264's C1, unchanged, so the bill of
   materials stays true); its writer, at most one besides the owner, is the
   resource that decides its content over a package's (`replaces`), as
   §11c's one-writer rule and Q-099's `replaces_atomos` already say for
   modules. (c) A resource is 0264's *module output* component: its
   realised paths are `Contains` edges, its needs `Requires` edges. (d) Its
   **provenance** -- the chain of module instances that declared it -- is an
   attribute of the node, never a `BuiltFrom` edge, which stays the build
   scope's pedigree the bill reads. One vocabulary crate holds both
   (M3.136 with M15.60); no second graph.
6. **Steps, order and parallelism are derived.** The steps are the resources
   grouped by what realises them; edges come from claims, reads, needs and
   contributions; program steps (packages, recipes, commands) keep their
   barrier semantics on one machine's tree. One action graph serves a whole
   run -- resolution, every fetch at once (M15.34), recipes beside the
   steps, every machine of the project, the artefacts, the test images --
   scheduled by M3.109's list scheduler with the critical-path priority under
   the run's limits (cores, memory, one machine's tree for its program
   steps), and committed in one canonical order, so that the result is the
   same bytes however the work was timed.
7. **Keys are the content of what a step reads, with early cutoff** (F3 (a),
   Q-110's reserved question answered; how the scheduling and the caching
   are built is the coordinator's, delegated by the owner). A resource's key
   is its realiser's epoch -- never the declaring module's, whose code only
   decides the declaration, and the declaration's value is in the key --,
   its canonical parameters and the content digests of exactly what it
   reads; a program step's is the epoch of the code that runs it (its
   realiser's and the sandbox's, as §13 computes epochs today), its
   parameters, the packages it installs (M15.53) and the digest of the whole
   tree before it; every result is recorded with the digest of its output,
   and what follows depends on that digest, never on the key before it. Only
   expensive results are kept (package layers, recipes, downloads, packed
   artefacts); a resource that takes a millisecond is computed again and cut
   off by its output. A recipe is kept under exactly 0056's list of its
   inputs, never its module's whole epoch (M15.83, which needs no answer:
   0056 says so already).
8. **The opaque command stays possible and stays opaque** (F2): a program
   and its argument list, never a shell (§15.7's contract), run at build
   time only -- never on the running machine -- in the image's build
   sandbox, confined by default (no network; every further right, the
   network among them, granted one by one where it needs it); it reads the
   whole tree and writes what it writes -- known exactly afterwards from
   the overlay's upper layer, and checked against every claimed object;
   one finding of the risk analysis per command; never run beside an
   unknown. It is placed as 0022 places every program, before the steps that
   write files, and after what it says it reads; two commands are ordered by
   what each says it reads, never by their place in the file.
9. **Expectations come from resources.** Each kind derives its checks once
   (a sysctl key's value in `/proc/sys`, an account resolved by name with its
   identifiers, a kernel module blocked and not loaded, a unit loaded and not
   failed with its exposure no worse than the baseline), grouped per module
   instance and kind so that a finding is one per root cause; a schema field
   realised by resources is covered by them (§7's completeness).
10. **Around the image, the same contract with external effects.**
    Publication and the fleet's operations are resources whose read set is
    the observed state of the machine (its attested image digest) and whose
    realisation is an action: planned first (Q-358), the
    plan empty once applied, never content-cached. Two records compared by
    their resources give the semantic difference a publication's plan and
    risk analysis show; a claim names the resources and images it involves,
    so a change reruns what it touches (F4 (a)). Publication is the first such
    resource (M9.72); the fleet's drift is a plan that is not empty;
    backups and the analyses read the record of resources through their
    own rows.

## The answers (2026-12-22: the owner's by voice, F5 the coordinator's)

The research report's last section states each question with its context,
prior decisions and options.

- **F1 (a)** (~20:07), what people may declare in the YAML (asked against
  §5a's "a shared standard is not a parameter", §5b, §11b, §12's forbidden
  list (Q-220), Q-099's "no exception", decided.md's guard rail and the
  schema's "no inline content, no templating"): their own resources at the
  same depth as atomos's modules, under the same security baseline;
  touching what atomos owns is a finding to acknowledge.
- **F2** (~20:12), the opaque command (asked against 0056's "a
  configuration never supplies the commands" and §15, beside §15.7's
  command for a variable): at build time only, never on the running
  machine; confined and secure by default, every right -- the network and
  others -- granted one by one where a command needs it (point 8).
- **F3 and F4 (a)** (~20:07), keys by content with early cutoff (Q-110)
  and reuse of a claim's verdict: their design is delegated to the
  coordinator (points 7 and 10).
- **One kind of module for everyone** (~20:09): atomos's modules call each
  other in Rust, people reach the same modules through the YAML, and
  people's own plugins are built as atomos's are and second to them in
  nothing; the YAML, plugins and shipped modules are one unit, which revives
  0049's goal.
- **F5 (a)** (~20:56, the coordinator's, delegated by the owner and
  following from F1 (a)), edits of files a Debian package ships (asked
  against §12a's owner-confirmed "no shipped file is touched"): typed edits
  of configuration files, a departure from that rule as `systemfile`'s
  rewrites already are; drop-ins only, and any edit, were the
  alternatives.

## Not chosen

- **Ansible's execution model.** Its vocabulary is taken; its model is for
  converging a mutable host of unknown state -- tasks in file order, a
  `changed` flag each module computes, regular expressions that append when
  they do not match, no conflict between two tasks. An image is a function
  of its declaration; nothing converges, nothing is reverted, nothing drifts
  inside it.
- **NixOS's option merging by priority** (`mkDefault`, `mkForce`): a
  namespace every module may write, overrides by escalating numbers, errors
  far from their cause. Contributions to an owner, and a replacement only
  by an acknowledged finding, instead.
- **A crate per primitive.** Twenty leaf crates of a few hundred lines each
  multiply compile units for nothing; the kinds are one vocabulary, and the
  standards stay in the base modules that realise them (§5a).
- **Caching each resource.** Configuration-only steps take under a
  millisecond (measurement 0082); storing them costs more than computing
  them. Early cutoff on their output is what saves the expensive steps
  after them.
- **Tracing what a program step reads** (ptrace, seccomp notification,
  LD_PRELOAD as Rattle and fabricate do), for now: it misses static
  programs and costs a tracer in the build path (0022 declined it too).
  The lab shows what it would be worth -- a port change 69 s against an
  estimated 4.5 s -- and the split of installing from configuring
  (point 3) takes most of that gain by construction; tracing is measured
  again once the split is built.
- **A suspending scheduler** (Shake, Salsa): optimal in theory, but the
  build's dynamic dependencies are few and known -- the archive's resolution
  decides the package closure and the kernel a recipe builds against -- and
  a staged topological graph with explicit expansion (Buck2's
  `dynamic_output` in spirit) states them without a query engine.

## Consequences

- §5a's "a base module is addressable from the configuration like any
  other" becomes true; §13's "the order is what an edit costs" stops being
  true with M15.78 (F3 (a)), and its text changes with it.
- F5 (a) departs from §12a's owner-confirmed "no shipped file is touched"
  for typed edits of a configuration file a Debian package ships, as
  `systemfile`'s rewrites already do; §12a's text changes with M3.143.
- Q-099's "the field to use instead" exists for sysctl and units, beside
  modprobe's `hardware`.
- The composition record, the bill of materials (0264), the conflict
  detection of people's additions (research `conflictdetect`), the project
  tests (research `projecttests`) and the publication's plan read one record
  of resources.
- 0049's WIT interface exchanges resources, so most third-party modules
  never touch the tree.

## Amended 2026-12-23: no plugins, and what atomos runs of others'

The owner, 2026-12-23 (voice, 06:41, 06:44, 06:46 and 06:53; [decision
0311](0311-no-plugins-and-no-webassembly.md), Q-649): atomos has no plugins
and no WebAssembly, and inside atomos everything above stays exactly as
decided.

- Wherever this record speaks of a third-party module of 0049 or of
  people's own plugins (points 3 and 4, "One kind of module for everyone",
  the last consequence), read a module someone added to atomos's own code
  in a clone of it (06:53): it is a module like atomos's, under every
  standard here, with nothing between it and the resources, and atomos
  keeps no separate place for it. A person's reusable bundle is such a
  module, still never a macro in the YAML.
- 0049's WIT interface is gone, so nothing exchanges resources across a
  boundary: a module returns them as Rust values, as atomos's own do.
- **atomos never runs a foreign installation program** (06:41): among F2's
  commands at build time there is never a vendor's installer, a package's
  maintainer scripts or an installer run at lock time to see what it
  leaves.
- **F2's "every possibility" is narrowed** (06:53): atomos does not
  officially support foreign programs in the system itself. Development
  environments are the recommended way, and on servers containers and
  virtual machines; whoever installs something else brings and tends its
  dependencies, unhindered, and the documentation says so. No foreign
  kernel modules; NVIDIA only with nouveau, the kernel's own open source
  driver -- *amended 2026-12-27 by
  [decision 0407](0407-no-nvidia-graphics-in-atomos-1-0.md): atomos 1.0
  supports no NVIDIA graphics, and nouveau is refused too; no foreign
  kernel module stands.* The project's
  own files, commands and tests at build time, confined as point 8 says,
  are unchanged.
- **No `network` grant for a command** (the coordinator, 2026-12-23, on
  the above; it withdraws the network from F2's rights granted one by one;
  confirmed by the owner, voice, 2026-12-23 08:03, D-20261223-0803-4, on
  his condition that it causes no problems and a user can realise
  everything that way): a build has no network (W-1: each build in a VM without a
  network card; *amended 2026-12-30*, the owner's D-20261230-0015 and
  D-20261230-0055-4, [0056](0056-the-build-sandbox-a-central-facility.md) as
  amended 2026-12-30: no build runs in a VM, and a build runs in the one
  sealed build environment without a network), and the way a command's fetches were to be recorded at
  lock time went with the foreign installers it served. Everything a
  command needs arrives as a pinned download through the lock and the one
  cache (Q-307); point 8's other rights are still granted one by one.
- Everything else stands unchanged (06:46, 06:53): resources for every
  change, modules using modules through Rust, owners and typed
  contributions, provenance, derived footprints, keys and order, conflicts
  detected, no function written twice, and F1 (a) -- a person's own
  resources declared in the project's YAML at the same depth as a
  module's.

## Amended 2026-12-25: the owned objects in a leaf of their own

The coordinator, 2026-12-25, on the review of roadmap M3.170: point 5's
"one vocabulary crate" holds the composition and the resources, and keeps
holding them; the owned objects and the words they are spelled in -- the
validated names and paths, the socket keys of `listen:`, the bus names of
`dbus:`, the one table of namespaces and every object's one spelling --
sit below it in a leaf of their own, `atomos-objects`, pure and on
nothing. The composition keys every claim in them as before; the test
daemon, a program of the image that links nothing from the build side
(CONTRIBUTING.md §5), says a booted machine's sockets and bus names in the
same keys. One spelling for the build and for the machine, and no second
vocabulary on either side.

## Amended 2026-12-26: where the realisers live

The coordinator, 2026-12-26, ruling (a) on the review of M3.137 (finding
3): **every realiser lives in `atomos-composition`, the workspace's crate
without input or output**, beside the interface they are written against
(`atomos_composition::realise`: `Realiser`, `Realisers`, `View`,
`Recording`). A realiser reads the composition through its view alone --
every read recorded and held to its resource's footprint, refused on every
build where it read beyond it -- and has no second way to read: no file of
the build host, no clock, no environment, which a crate that does input
and output could not promise. A realiser written in a base module of
`atomos-modules` moves there with the block that writes it.

- **Dependency direction:** `atomos-composition` depends on no crate that
  does input or output and on none of the modules; `atomos-modulekit`,
  `atomos-modules` and `atomos-engine` depend on it, and the engine asks
  `Realisers::realise` and lays the patch it gets (M15.79).
- What a base module decides -- the standard a constructor declares (§5a)
  -- stays in the base module; how a declared resource becomes bytes in
  the tree is the realiser's, in the pure crate.
- Every row of wave 2 (M3.138-M3.144) inherits this; the rest of the
  record stands unchanged.

## Amended 2026-12-28: a kind realised a set at a time, by instance

The coordinator, 2026-12-28 00:55, ruling (a) on the review of M3.138
(finding 1): **a kind whose resources are the lines of one instance's file
is realised a set at a time** -- every resource of the kind one instance
declares, together -- by a `SetRealiser`, its kind's entry in
`Realisers` in the second of the entry's two forms (below), beside the
per-resource `Realiser`: one realiser a kind, either way, and
`Realisers::realise_set` the one way every kind is asked
through by instance (a kind realised a resource at a time answers it with
each resource realised alone and their patches joined). An `Instance` is
the declaring instance as its realisation names and explains its files: its
name and its reason. The reads of a set's realisation are recorded and held
to the footprints of the set -- a read one of its resources declares is
declared -- exactly as a single resource's are to its own; a resource of a
set kind asked for alone is refused (`Refusal::Alone`), as its line is no
file without the rest.

- **Why:** a file a key was only simpler to write (the primitivesplan
  study §11), and a file's lines are the set its instance declares: no
  per-resource realisation can write the file, and each kind with such a
  file (the kernel's parameters and modules, M3.138; then the tmpfiles
  lines and the drop-ins of M3.139-M3.144) would otherwise grow its own
  interface beside `Realiser`, unregistered, which M15.79's executor could
  not ask.
- **First implementors:** `realiser_sysctl` and `realiser_kmod` (M3.138)
  -- the kernel's parameters into an instance's file of `sysctl.d`, its
  modules into its files of `modules-load.d` and `modprobe.d` -- registered
  by `Realisers::built`, the realisers this crate has, which each later row
  adds its kinds to.
- **Rows M3.139 to M3.144 use it** for every kind whose file is an
  instance's; the grouping of what a module declares by instance and kind
  is M15.79's executor's. The rest of the record stands unchanged.
- **2026-12-28, the coordinator's ruling at the laying onto point 7's
  registry:** one registry, `atomos_composition::realisers::Realisers`. A
  kind has one entry (`Registered`), and the entry says how the kind is
  realised: one resource at a time (`Registered::One`, a `Realiser`) or as
  a set of its instance (`Registered::Set`, a `SetRealiser`) -- no second
  register beside it. A set's key (`key::set`) is taken over the kind, the
  kind's epoch, the instance and the sorted keys of its members
  (`key::resource`), so that neither their order nor another kind's epoch
  moves it, and a change to any member does.
- **2026-12-28, the coordinator's second ruling at the laying:** one
  idea, one mechanism. The image's tree refuses the directories the
  kernel is set by as it refuses systemd's units: one refusal,
  `Error::Reserved`, naming the class of directory (`Reserved::Units`,
  `Reserved::Kernel`) and its one writer -- the unit builder, the
  kernel's realisers, laid by the system file module's grant
  (`Rootfs::lay_kernel`, `KernelGrant`) -- and the system file module's
  own refusal goes, so a file that comes past it is refused as well.
  The tree is the wall; the declaration is where it is said: a person's
  copy into one of those directories is refused when the configuration is
  read, at its line, by the tree's own answer (`KernelDirectory::holding`
  and `decides`, systemd's directories by theirs).

## Amended 2026-12-28: the owned objects may link pure leaves

The coordinator, 2026-12-28, ruling 5 (a) on the review of block
owncopies (finding 5), by R104-10's rule for decisions about a crate's
cut: `atomos-objects` stays pure, without input or output, and the "on
nothing" of the amendment of 2026-12-25 is narrowed -- **it may depend on
pure leaves**: crates that use no `std::fs`, `std::net` or `std::env`,
link no libc and hold no `unsafe`. A grammar it shares with another
reader is then held once, in such a leaf, and asked by both (CONTRIBUTING.md
§5d rule 28), never copied into it.

- **A bus name:** the D-Bus specification's grammar of one goes to a pure
  leaf, `atomos-namespace` (`atomos_namespace::bus`), which the D-Bus
  client (`atomos-dbus`) reads a name off the wire and a match rule's
  namespace by, and `atomos-objects`' `BusName` a claimed well-known name.
- **A package's name:** Debian Policy's characters are `atomos-debian`'s
  (decision 0273), which `PackageName` asks; the copy in `atomos-objects`
  goes.
- The rest of the record stands unchanged.

## Amended 2026-12-28: a download's review and the lock's pin

The coordinator, 2026-12-28 04:18, on block declareexecutor's question
where a download's reviewed SHA-256 lives. Point 1's "held to the digest
the lock pins for that name, never to one a module writes" and decision
0148's module-pinned release say two different things, and both hold:

- **The module says what was reviewed.** `Resource::Download` carries
  `reviewed: Reviewed` -- `Reviewed::Sha256(digest)` where a person or a
  block has looked at exactly these bytes (k3s, the fonts), and
  `Reviewed::Unreviewed` where no one has: a field of its type, never an
  option hidden in a text.
- **The lock says what this image is built from.** Every download is
  pinned there, reviewed or not, as point 1 has it.
- **They must agree.** The build's resolution of the downloads refuses a
  lock whose pin of a reviewed download names another SHA-256, naming both
  digests and the module, before anything is fetched -- whatever the build
  is told, `--upgrade` included; a download fetched to be pinned is held to
  its review as a release its module pins is (decision 0148). An
  unreviewed download takes the lock's pin.
