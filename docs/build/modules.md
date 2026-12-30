# What a module is

A module is a piece of the standard library: the thing that installs packages,
the thing that writes a systemd unit, the thing that places a file. The
configuration names areas; modules turn those areas into work.

## A module declares resources

A module states the state a machine is to have as **typed resources** of one
closed set -- a file, a unit, an account, a kernel parameter
([decision 0275](../decisions/0275-resources-every-change-a-typed-declaration.md))
-- from which the engine is to derive the steps, what each reads and writes,
and their order. `Module::declare` is that statement
(`atomos_modulekit::declare`, roadmap M3.137), and the engine's executor
asks it and realises what it gets (roadmap M15.79, below):

- **One input.** A module sees the configuration only through its input:
  its own block (`Input::block`). Which block is whose is said once, beside
  the schema (`atomos_config::block`): one type a block, naming its key and
  its module, and sealed, so no module writes a block of its own over
  another's key -- the compiler refuses it -- and the input refuses a block
  whose module is another's. Where parts do not depend on each other, a
  person combines them freely (D-20261223-0652-5). It sees too the
  modules it needs on its machine, why it is there
  (selected, or needed by another), and the facts the engine holds before it
  plans: the generated material's public halves (decision 0013), the
  digest of each project file it reads (the engine asks the modules again
  until they read no file more, so none declares as if a file it reads
  were absent), the lock list's download pins and its packages' identities
  (`name_version_architecture`), read before a build's first plan. Every
  fact it reads is recorded; one the lock lacks is refused as needing
  `atomos lock`, at the line that asks for it. `atomos validate`, `atomos
  module` and the recipes' build still ask the modules without the lock
  list's facts, so there a module that reads a pin is refused as needing
  `atomos lock` even where the lock pins it: that waits for the first
  module that reads one, declarefonts (roadmap M3.137).
- **Provenance by construction.** Every declaration carries the frames of
  the module instances it passed through -- the outermost the composer's,
  never one a module names for itself -- so that `validate` can say who
  wants a resource, and why. A module uses another it needs through
  `Declarations::module`, by its name, which the composer finds in the
  registry it holds; a base module's constructor declares through the base
  module's frame (`Declarations::within`), by a framing that only the base
  module holds and the registry knows as its -- any other is refused, so
  nothing is credited to a base module that its own code did not declare.
- **One canonical result.** The same declarations and expectations give
  the same bytes whatever order they were made in: equal declarations are
  one resource with every chain that declared it, and equal expectations one
  claim with every chain that stated it, in the order of their ids -- two
  different claims under one id are refused, since an id names one claim.
- **Handles prove a declaration.** The base modules' constructors --
  `systemfile::system_file`, `account::system_account` -- return handles
  (`FileRef`, `AccountRef`) that nothing else can make, so holding one
  proves the thing was declared.
- **Realisers are held to the footprint.** Each kind's realiser makes its
  entries of the tree from the resource and what it reads through one view
  (`atomos_composition::realise`), and the one entry every realisation is
  asked through refuses one that read anything its resource's footprint
  does not declare: a read outside the footprint is a read outside the key.
  Every realiser lives in `atomos-composition`, the crate that does no input
  or output, so the view is its one way to read (decision 0275, amended
  2026-12-26).
- **A realiser's epoch is its own.** A kind's realiser is the function
  `realise` of the top-level module `realiser_<kind>` of
  `atomos-composition`, written against `atomos_composition::realise`'s
  types alone and registered in `atomos_composition::realisers`, whose
  trait it does not implement itself; its epoch is made of what its module
  reaches, and the build stops a realiser that reaches another kind's, so
  that a change to one realiser re-keys that kind's resources and no other
  (decision 0275 point 7).
- **What the screen shows is a fact.** A module with no block of its own
  that serves whatever a machine's screen shows -- the faces of every
  script -- reads `Input::screen`: a desktop session, a kiosk's compositor
  on its graphical display, or nothing (a kiosk on the console, no screen
  of its own). The engine computes it from the configuration before it
  plans (`Screen::of`, as `atomos_config::schema::desktop::carried` says
  what of the Desktop an image carries), and it is recorded as every fact
  is; the module never reads the desktop's or the kiosk's block.

## The executor

The engine asks every module of a machine to declare
(`atomos_engine::plan`, roadmap M15.79, its first part): a module the
configuration asks for by declaring anything when asked as selected
(`declare::selected`), beside every module that plans legacy steps, closes
the machine's instances under their needs, and `declare::compose` asks
each once. What they declare becomes **one declared action per module**
that realises any (`Finished::actions`; a resource two modules declare
alike is the least module's, whichever order they declared in): a step
whose footprint is the union of its resources' (`Step::realising`) -- each
path claimed a write, a directory claimed whole a write of all below it,
each path, listing or absence read a read, an account's or a group's
identifiers a read of the accounts' databases, a project's file a need --
never written by hand. It stands in the plan beside the legacy steps and is
ordered with them by the same rules (decision 0022: it writes files, so
every step that runs a program comes before it); `atomos validate --plan`
lists it as one line of its module, "Realise the *n* resource(s) *module*
declares". Its key is today's chained key over its resources' canonical
terms, each with its kind's realiser's epoch, and the pins of its
downloads, so that a change to one kind's realiser re-keys the actions
that realise that kind and no other; the key by the content of what each
resource reads (`atomos_composition::key::resource`) replaces it with
M15.78's second part, the one graph and its scheduling are M15.79's rest.

The run realises an action's resources by their kinds' realisers
(`atomos_composition::realisers::Realisers::built`, the registry's entries
of the crate's own realisers: the file of lines or of a download's bytes,
the directory, the download, each the functions of its module
`realiser_<kind>` and so each with its own epoch), each over a view of the
tree as it stood before the action, the project's files, the lock's pins
and the downloads' bytes, held to their pins on every read. Every resource
is realised before any is laid, so their order cannot change what any
makes; two entries at one path are refused, and the entries are laid in
the paths' order, each as the module's own write, held to every rule a
step is (one writer of a path, what it touched against what it declared).
A module may declare and plan legacy steps besides, as a road with
M15.79's executor at its end (the coordinator's ruling of 2026-12-30 on
M3.207): its two halves never write one place -- a declared action and a
legacy step of one module whose footprints meet are refused at the plan,
naming both (`plan::Error::Overlap`) -- and the list of legacy debts only
shrinks, a module empty of legacy leaving it in the commit that empties
it. A module that declares a resource
no realiser makes yet, of a kind none makes or of a form its kind's
realiser does not make (a file of the project's, say:
`Realisers::unmade`), is refused at the plan. An action whose resources
read a download no pin names is refused before the run's first step, and
so is one that carries a legacy step's work as well -- packages, a
download of its own, a program that writes anywhere: a declared action is
its resources alone (`Step::action`, whose declared kind `Step::realising`
alone makes).

**Downloads.** A declared download (`Resource::Download`) names its name,
its address and its review: `Reviewed::Sha256` where a person or a block
has looked at exactly these bytes, `Reviewed::Unreviewed` where no one
has. The lock pins its bytes (decision 0275), and the two must agree (0275
as amended 2026-12-28): a lock whose pin of a reviewed download names
another SHA-256 is refused, naming both digests and the module, before
anything is fetched, whatever the build is told; a reviewed download
fetched to be pinned is held to its review; an unreviewed one takes the
lock's pin. A build held to the lock names the lock list's file where it
refuses a download it does not pin. The build resolves it with every
legacy download (`atomos_engine::download`): taken as the lock pins it,
refused by a build held to the lock where it pins none, and otherwise
fetched -- its first fetch read to at most 256 MiB, every later one to the
size pinned -- kept in the one cache by its SHA-256 and pinned, so that
`atomos lock update` writes its pin into the lock as it does every
download's. A name is one file: a name declared twice otherwise -- at two
addresses, or reviewed as two files -- or declared and wanted by a legacy
step, is refused at the plan, and so is a file of a download's bytes whose
download no module declares. A file reads its download wherever it is
declared, pinned as the lock pins it.

## Legacy steps, while the ratchet falls

Until a module declares all its work, it may still answer the two older
questions, asked at different times -- the two methods of one trait,
`Legacy`, implemented whole: a module that plans steps does them, and one
that plans none has neither.

**Before anything is built**, the engine asks every module what the
configuration asks of it, and gets [steps](plan.md) back. That is a pure
function — no filesystem, no clock, no network — because a plan has to be
derivable and comparable without building anything, and a step whose inputs
depend on the machine would cache against the wrong key.

**Then**, for each step the cache does not already have, it asks the module to
do that one thing. A step that is cached is a step whose module is never asked
to run at all.

Keeping the two apart is what makes a build predictable. These legacy steps
are one action kind of the one plan, each with the footprint its module
writes by hand and today's chained key. The modules that still plan them are
the debts of `ci/legacy-modules.tsv`, each with the conversion that pays it
and its last day; the list only shrinks (C-LISTS-2 refuses a row its base has
not), and `crates/atomos-modules/tests/legacy.rs` holds it to the registry's
modules that implement the trait. A module converted to `declare` leaves it,
and the same test holds every module that declares to the list of converted
ones, each realised by the executor in every example and fixture that
carries it; the trait goes when the list of debts is empty (roadmap M3.218).

**Accounts, from the legacy half.** A legacy module declares the accounts
and groups its steps need through one more method of the trait,
`Legacy::declare(config, out)` (roadmap M3.207): `out` is
`declare::Accounts`, a door that opens only the frame of the base module
owning the accounts' kinds, so what passes is what the account module's
constructors declare. It asks the condition function its steps ask, with
the whole configuration -- a legacy module's conditions read other blocks,
which a module's own input does not hand it --, and the ratchet's test
holds every resource a module of the list declares to an account or a
group, over every example and fixture. The accounts' owner's composer
writes them into the four databases in the account module's declared
action; a legacy step that reads an account's identifiers says so
(`Step::reading_account`, `Step::reading_group`) and is ordered after it.
The method goes with the trait (M3.218).

## Shared logic is one module

Anything two modules both need — writing a systemd unit, installing with dpkg,
placing a system file — is **one module**, addressable from the configuration
like any other, and there is no second implementation of it anywhere
([§5a](../../CONTRIBUTING.md)).

A module that needs another module's work calls it **through Rust**. It does
not assemble a configuration fragment and hand it to the parser: that turns a
typed call with a compiler behind it into a string with a parser behind it, and
the schema quietly becomes an internal API that has to stay stable for reasons
the documentation does not mention.

The reason it pays for itself is that the standards live inside the shared
module, as a mechanism no caller can leave out rather than a convention each
remembers: [§5a](../../CONTRIBUTING.md#the-standards-live-inside-the-shared-module)
says why, and §12 asks for the mechanism.

## The tree a module writes through

A module is handed a `Rootfs`, and every path it writes goes through it. It
cannot write outside the image — not because it would not, but because the type
it is given has no way to express it. That is the same argument
[§11b](../../CONTRIBUTING.md) makes about the configuration, one level down: a
check can be forgotten at the next call site, and a handle that cannot leave
cannot be forgotten.

**It is data, not a directory** ([decision 0010](../decisions/0010-the-tree-is-data.md)):
path, contents, mode, owner, extended attributes. A build runs unprivileged and
cannot give a file to `root`, so a tree on disk could not express the one thing
almost every file in a root filesystem has. The tree says who owns what and the
[packer](../output/squashfs.md) takes ownership as an argument, which is the
same answer the [layer reader](registry.md) gives one step earlier. Between
the registry and the finished image, a module never writes to a disk; only the
[sandbox](sandbox.md) puts the tree on one, for the programs that need a
filesystem, and the [cache](cache.md) keeps what steps did.

| The module says | The image gets |
| --- | --- |
| `write(path, contents, mode)` | A file owned by `root`, with the directories above it |
| `put(path, entry)` | Anything a tree can hold, with its owner and its extended attributes |
| `directory`, `link`, `remove` | A directory that keeps what it already was; a link replaced rather than refused; a path gone with everything under it |
| `read`, `entry`, `exists` | What is there now, the root included |

A path is refused if any component of it is a **symbolic link**, including the
last. Following one would let a link a package shipped decide where a
module writes — `/lib` pointing at `usr/lib`, which is exactly what a Debian
root filesystem has — and that is a decision the image would be making about
the build.

A file or a link in one of **systemd's directories** — those it reads units
and presets from, runs generators from, and runs programs from at shutdown
or around sleep — or above one, such as `/usr/local/lib/systemd`, is refused
to every one of these writers, and `remove` takes none away. What is there
is something systemd starts, so it is the
[unit module](../modules/systemd-unit.md#only-this-module-writes-a-unit)'s
typed record rendered with the §12 baseline, or a package's. The unit
module alone holds the grant `place_unit` takes, and what it places is
noted in the tree's record of units, which the build's tests hold every unit
of an image to (archreview-r16 R16-5). What a package ships there comes in
as the package manager lays it, through the tree's doors that ask nothing of
what they put in: `undergo` for what the sandbox leaves, `restore` and
`seeded` for a tree put back as it was, and `payload` for a package's own
tree. Those four are open to systemd's directories, so no module writes through them:
Clippy refuses each everywhere but in the files `ci/owners.tsv` grants it —
the sandbox, the root's unpacking, the cache, the build's tools — and a
module that wrote a unit through one would have to name itself there.

## What a step reads

A module is handed the image and the **tree the configuration came with**, and
reading a file is allowed there and nowhere else: a plan has to be derivable
without a filesystem, and doing the work cannot be.

What a step reads, it **declares** — `Need::file("./motd")`, or
`Need::tree("./site", dot_files)`. That declaration is what puts the file's
contents into the step's cache key. Without it the step would cache on the
file's *name*: editing the file would leave the build serving what the last one
produced, which is the worst kind of wrong because it looks like it worked.

The reading happens once, before the plan is keyed, and a step that says it
reads something nobody gathered is refused rather than keyed as if it read
nothing.

Nothing inside a tree follows a symbolic link: a link there is copied as a
link, because following one would let a tree pull in whatever it points at.
The one link that is followed is the tree's own root, when the configuration
names the tree through one — its contents are what was asked for, and a link
in the image with the tree below it is something an image cannot hold.

## What the build generated

Beside the configuration, a module is handed the public halves of whatever this
build made for itself — a key pair behind `keys: [generate]`
([decision 0013](../decisions/0013-generated-key-material.md)). Almost every
module ignores it; [`users`](../modules/users.md) puts it where SSH reads an
account's keys.

A module that uses it puts what it took **into the step**, and that is the whole
reason it arrives when it does: material in a step is material in the step's
cache key. There is no private half in what a module is handed, so there is
nothing it could put into the image by mistake.

## The epoch

Every module carries a cache epoch, and it is **computed rather than written
down**: a module answers with the number its own sources hash to. It is a
version of the result rather than of the code; the reasoning is in
[the plan](plan.md#the-epoch-is-per-module-not-per-release).

## Golden cases

What a module writes is held, case by case, to a golden copy
(Q-230): `crates/atomos-modules/tests/golden.rs` builds a whole configuration
in process against a stand-in of the root — the plan, every step, a
sandbox that runs nothing and keeps what it was asked — and compares what each
module wrote **itself** with `tests/golden/<module>/<case>.txt`: every path,
with its kind, mode and owner, and a file's text. What the programs a step ran
in the sandbox wrote is the packages', and not in it.

```sh
ATOMOS_BLESS=1 cargo test -p atomos-modules --test golden   # write them again
git diff crates/atomos-modules/tests/golden                 # and read what changed
```

A changed line is a diff somebody reads before it is committed; a copy that
no longer matches is a failure that names the first lines that differ. A
module that writes nothing of its own — a base module, whose writes are its
caller's, or one that only installs packages — is on the test's list, with its
reason, and the test holds that it writes nothing in every case it builds. The
`contract` stage refuses a module that has neither.

## The configuration's variants

The schema's blocks meet in pairwise variants (round 14, A1):
`crates/atomos-testkit/src/variants.rs` makes each block a factor, with the
levels a configuration takes it at — left out, and one or two ways in — and
writes rows that between them hold every pair of levels of every two factors:
a couple of dozen configurations for some twenty factors, where every
combination would be hundreds of millions. `crates/atomos-modules/tests/pairwise.rs` reads each one, plans it,
builds it in process as the golden cases do, asks the tree the image audit's
state rule ([decision 0094](../decisions/0094-one-state-model.md),
`audit::every_state_is_classified`), derives its claims, and holds
what each came to — its steps, its claims and the warnings it raised — to
`tests/golden/pairwise/outcomes.txt`.

The same rule is asked of one configuration in which every module of the
registry plans a step, the base modules aside
(`crates/atomos-modules/tests/state.rs`): a module added without that
configuration growing to it fails the test, so no module's units reach an
image unasked. Stage 2 builds no image of every kind, and a kiosk's state
directory the model did not know was first refused in stage 3 (finding K,
2026-12-17).

Every row builds. Two levels the schema refuses together — a pool of two
disks on a virtual machine, a vault a TPM opens on a machine nothing installs
— are *apart*: in no row, and each pair tried in a variant of its own, which
has to be refused saying what the table says it does
(`tests/golden/pairwise/apart.txt`). The generator grows a row only by a
level that leaves it a whole row with no pair apart, so it makes rows
wherever some can hold every pair not apart. Pairs apart that leave a pair
in no such row — most often two that imply a third — are the table's to
mend, not the generator's to guess: the variant table names every such
pair (`atomos_testkit::pairwise::Unfitted`), and each goes in its list of
pairs apart. A level brings what it names and no other
level has to: a site the network it is reached from, a secret the vault it is
in, a pool on a virtual machine its size. A level that acknowledges a warning
its row does not raise fails the test.

A block added to the schema is a factor, or a line in `NOT_VARIED` that says
why it is none — a name, a text, something another factor brings; a test
holds the two lists to the schema's blocks.

**Booted, too.** The acceptance target `variants_booted` of atomos-cli
boots the variants as `atomos test` boots a configuration, beside a vault that
holds what each references, every claim asked from inside and from every
network. Each variant is a test of its own,
`the_pairwise_variant_v7_holds_every_claim_it_makes`, made from the rows as
the program runs (`atomos_testkit::variants::booted`), so that a variant added
or gone changes the listing by itself: the effect stage runs them as it runs
every acceptance test, as many at once as the machine has room for, each
timed against its own runs, and a red names its variant. The release tier
lists every one, disturbed and broken besides; any other tier one, a
different one each day, left undisturbed. A test the run's filter selects is
listed in any tier — `cargo test -p atomos-cli --features qemu --test
variants_booted -- --exact the_pairwise_variant_v7_holds_every_claim_it_makes`
boots v7 again, a variant
whose vault a TPM opens with the test's stand-in for atomos Setup
([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)).
The first boots found what building in process cannot: an app whose
program no package brought, which the build now refuses, a domain kept by a
program the image did not have where the vault waits for the installer, and a
claim that could not find the far end of a PPPoE session.

## Breakers

Every claim a module makes carries how it is shown able to fail on a running
machine (Q-230, [breakers](../planning/breakers.md)): the `breaker` beside its
check. A claim about a file is broken as its kind is, and says so with
`Breaker::OfItsKind`. A claim a command answers needs the module's own: a
script that makes the property untrue and one that makes it true again,
`Breaker::Commands`, each run by `sh -c` as root on the machine under test —
lay a drop-in over a unit and take it away, set the value and set it back.
A claim untrue while units are stopped says so with `Breaker::Stopped`: the
daemon holds them stopped while the claim is asked, whatever would start
them again, and starts them after (docs/boot/testd.md, "How each claim is
broken"). Each names the outcome the fault makes of the claim (`Outcome`:
another answer, a refusal, no answer, a stopped unit), and a breaking run
counts the claim only where it fails so. The outcome follows from what the
fault does to what the claim's check can answer: a claim a command answers
fails as another answer on any exit but 0, so its breaker plants that,
until a module's check says why it fails as a type (roadmap M3.320). A
breaker whose breaking takes a cluster member's etcd voter -- k3s stopped
or started again -- is `Breaker::TakesAVoter`, around the commands or the
units held stopped it would be otherwise, which the daemon breaks only
while the other voters keep the quorum without it
([decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md)); the
networks module's breakers for the network a member's cluster speaks on are
made so by derivation, never by a list. Where nothing on a running machine
changes the property, `Breaker::Unbreakable` says why, in a sentence a
reviewer reads.

A unit test (`atomos-config/tests/breakers.rs`) derives the claims of every
example and of every configuration a module's page shows, and refuses one
whose kind the daemon does not break as it is (the table in [the
specification](../boot/testd.md#how-each-claim-is-broken)) when its module
gives no commands and no reason. The acceptance test
`the_flagship_bound_by_atomos_test_holds_every_claim` runs `atomos test` on
the flagship example, its networks bound and its world around it, and its
breaking run breaks every claim in turn: none may hold while broken, every
breaker must mend what it broke, and none may be without one. The acceptance
tests that run `atomos test` run its breaking run (Q-239) -- by default, and left
out of a merge by `--leave-out breaking` where another test breaks the same,
never in the release tier -- which breaks what a machine claims on its wires and
with its disks, and the runner's boots its disk a second time to break its
mounts and its kiosk.

## The rest of the contract

What else every module ships (Q-230, [CONTRIBUTING](../../CONTRIBUTING.md)) is
held by one table, `crates/atomos-modules/tests/contract.rs`, a row a module:

- **its oracle** — the tests in which the program that reads what the module
  writes is asked: `sshd -t`, `nft --check`, `unbound-checkconf`, `kea-dhcp4 -t`, the time service's own reader of its file,
  `systemd-analyze verify`;
- **its virtual-machine scenario** — the acceptance tests that boot a machine
  it is part of;
- **its fault injections** — the acceptance tests that take something away
  from a running machine and ask the recovery: a cable pulled, the reset
  button, a provider that hangs up or whose line dies, a vault's wrong
  passphrase — and the breaking run, which stops what runs and asks it back.

Each part names its tests, which the table's test finds where the tests are;
or says why a module has none — a base module's are its callers', a module
that runs nothing loses nothing. The `contract` stage refuses the table's
absence. A part could once be written as still to come; the last of them —
the drivers' scenario and fault, and the faults of storage and the journal —
came with the radio fixture and the kept machine's power lost, and a module
added now comes with every part.

## The state a module keeps

A module whose work outlives an image declares it through
`Module::migrations` (roadmap M16.1). It declares four things:

- the **components** it owns, each with the step rules of
  `atomos_modules::generations` or `Compatibility::OWN`, where a build
  carries it (`Component::carried_by`) and, where the module pins one
  release of an upstream, that release (`Component::pinned`);
- the **migrations** between their generations, one for each edge and
  phase;
- the **applications** it wraps, with what each does when it starts -- an
  application whose migration on start is switched off names the module's
  migrations that run its command as a `job.run`;
- the **isolation** of each role it owns: how a unit holding it leaves
  service for a migration, and what shows that it may count again.

Like `steps`, the method declares and runs nothing. Almost every module
returns nothing. Two modules declare a component today: `updates` declares
atomos's release, the generation of every version a machine takes, and `zfs`
declares OpenZFS. A migration is declared on the component it migrates, so a
module cannot migrate a component it does not declare.

A declaration is written once and checked twice. A single declaration that
breaks a rule, for example an irreversible expand, or an `invisible` claim
where only one instance serves, is refused as it is declared and kept with
its line. The registry then refuses the build that holds a refused
declaration, or whose declarations do not fit together: a gap between
generations, two migrations of one edge and phase, a contract before its
expand, a switched-off application with no job that migrates it, a component
or role that two modules both own, an upstream's release raised across a
generation without the migration to it, or an upstream's migration that
names no claim. It names the rule and the line that declared the fault, exactly as
it names `after` lists that go round in a circle. The rules, the vocabulary
and the reasons are on [their own page](migrations.md).

A module somebody adds to their own clone of atomos declares its state the
same way, through the same types and checked by the same rules: atomos has
no plugin interface beside the module kit (the owner, 2026-12-23).
`Module::migrations` is where a module declares its state. One
`Declarations` value of a module, gathered by the module kit, is not built
until the block modulekit (roadmap M3.137) lands; its migrations move there
then.

## Related

- [The plan](plan.md) — what a module's steps become
- [Migrations](migrations.md) — the state a module keeps, and how it moves
- [§5a](../../CONTRIBUTING.md) — shared logic is a module, not a copy

## What a package may not take

A module writes a file; a package installed afterwards replaces it; nothing
says so. That is how a keymap disappeared: Debian's `tmpfiles` rules replace
`/etc/vconsole.conf` on every package install, and every test in this
repository agreed with the module, because they all look at the tree before the
next `dpkg` run.

So the build keeps a record of which module wrote which path, and the package
module compares what came back out of the sandbox against it. A build in which
a package replaced one of our files **fails**, naming the file, the module that
wrote it and the package run that took it.

What is recorded is what a module **wrote itself**, through the tree:

- **Not what a package produced.** A step that hands the tree to the sandbox
  changes hundreds of paths that are the packages' rather than ours. The tree
  keeps what a module wrote apart from what came back from the sandbox, so a
  module that installs something and writes its own configuration — the
  firewall's ruleset, its unit's link — is recorded for its own files and for
  nothing a package brought.
- **Not the package manager's own work.** What the package module writes on every install —
  its configuration, and what it tidies after the sandbox — is shared by every
  module that installs anything, and owned by none of them.
- **A step from the cache records the same as one that ran.** A layer marks
  which of its paths the step's module wrote itself, so whether a second writer
  is refused — or a module that takes another's file away — does not depend on
  what the cache happened to hold.

An expected replacement is declared by the module that wrote the file, in
`Module::replaceable`, because that is where somebody reading the code asks why
that path is special. There are two today: the four account files, which are a
registry rather than a configuration file, and `/etc/locale.gen`, which the
`locales` package rewrites in its own layout with the same locales in it.

## How a package is installed is this project's decision

dpkg's behaviour is set by files in `/etc/dpkg/dpkg.cfg.d`, and the
package module writes its own, with the reasoning in the file
([Q-055](../QUESTIONS.md)). Until 2026-12-13 every image started from
`debian:trixie-slim`, which carried six such files of Docker's — no
`fsync`, no translations, compressed indexes, the archive cache deleted
after every run, and a `path-exclude` list that stripped the documentation
and the manual pages out of every package — and a `policy-rc.d` it never
named, which shipped in every image. The module took the six out before its
first install; the root is now laid from Debian's packages and carries none
of them ([measurement
0091](../measurements/0091-a-root-from-debians-packages.md)).

**The manual pages and the documentation stay.** An atomos machine is one
where `man nft` works for somebody sitting at the console at three in the
morning with no network and no second machine — which also means the reader
is installed, by [its own module](../modules/README.md), and that nothing
rebuilds its index nightly. **So do every package's translations** (the
owner, 2026-12-20): a machine speaks its locale's language, and the atomos
Desktop is always fully translated. What is excluded is what no machine
reads -- lintian's and linda's overrides and the help of desktops it does
not run -- and the kernel modules every image blocks, which are not shipped
at all ([apt](../modules/apt.md#what-dpkg-leaves-out)).

## Debian's units are Debian's

A module may not write anywhere under `/usr/lib/systemd/system`, and the build
**stops** if one does, naming the module and the file. That is §12a, the one rule
in this project that is not negotiable: a unit a package shipped stays as it was
shipped.

What this project decides instead is whether that unit **starts** — a link under
`/etc/systemd/system/<target>.wants/`, which is exactly what `systemctl enable`
and `disable` write — and what the service is configured with, where a
configuration file may be rewritten from end to end if that produces a smaller
and more closed system.

The reason -- the maintenance a project takes over when it edits the units
of the distribution it is built on -- is
[§12a's](../../CONTRIBUTING.md#12a-debians-packages-stay-debians).

The check reads the same record as the one above, the other way round: there it
asks which module a package overwrote, here it asks which packaged unit a module
wrote. A package writing its own units is not caught by it and should not be —
once the sandbox has been in a step, what changed is the packages' work.

## What a package arranges that this machine cannot do

Installing `apt` on a Debian machine enables a daily job that fetches indexes
and installs upgrades; installing `dpkg` enables a daily backup of the package
database. Both are right on a machine somebody administers. On this one they
are a network call that can achieve nothing — an image updates by **being
replaced** — and a backup that grows in a RAM overlay for as long as the machine
is up.

So the image's preset disables them: its last line, `disable *`, decides every
unit no module runs, and the package module applies it after *every* install
rather than once, because installing anything may upgrade `apt` itself and its
maintainer script enables the timer again.

The cron scripts beside them are the same two jobs for a machine with `cron` on
it, and they are **neutralised rather than deleted**: they are files the `apt`
and `dpkg` packages ship, §12a says nothing a package ships is removed, and both
read `APT::Periodic` — so the configuration this project writes sets every one of
those keys to zero. An image that deleted them would stop matching the packages it
says it holds, and the reason the file went would be nowhere near where it was.

`fstrim.timer` is deliberately left alone: there is nothing to trim in a
squashfs, and there will be something to trim on the data partition.

The machine is asked, by name, whether each of them is disabled — `systemctl
is-enabled` reads exactly the link a module removed.

## What the finished image may not carry

Every step has run, the tree is what will ship, and nothing has been packed
yet: that is the one moment at which "this is the image" is a true statement,
and it is where the build looks through the whole tree, by the rules the
audit (`atomos_engine::audit`) states.

**No private key material.**

A private key inside an image is the same private key on every machine built
from that configuration. Three separate rules exist to prevent it — the package
facility takes out what a package's script made for one machine, the SSH host
keys and ssl-cert's snakeoil key among it, after every install
([what a package makes for one machine](../modules/apt.md#what-a-package-makes-for-one-machine)),
`keys: [generate]` hands the
private half to the operator instead of writing it down
([decision 0013](../decisions/0013-generated-key-material.md)), and every
secret a machine needs at runtime lives in the vault — and each of them is a
rule somebody has to keep. This is the one place that notices when one was not
kept, including by a package that ships an example key or by a `files:` copy
that was never meant to be in a build.

It **refuses**, naming the file and what to do about it -- and what it says
names only what there is. Material the package facility's catalogue knows is
never found here: it is taken out after the install that made it. A key a
package's script made that the catalogue does not know yet is a package to
add to it, and the refusal says to report the package; there is no
configuration that takes a package's file out, and a key a package ships as
a file says that package does not belong in `packages`. A key a `files:` copy
brings is taken out of `files`, a secret the machine needs belongs in the
vault, and somebody's own key is what `keys: [generate]` hands to the
operator. The check is about
contents rather than names. A text file is read whole for a key — in a bundle
the key comes after the certificates — by the one judgement of one, which the
test daemon, the configuration, a variable's value and a test's journal are
held to as well (`atomos_secret_patterns::private_key`): an armour whose label
ends `PRIVATE KEY` (PKCS #8, plain or encrypted, RSA, EC, DSA, OpenSSH's) or is
OpenPGP's `PGP PRIVATE KEY BLOCK`, its first line alone on its line, before its
body (40 characters of Base64, on its line, after its headers or in a JSON
string), or ending a line a body's line follows; an age identity wherever it
stands; PuTTY's key file by its first line. A line that only mentions the
words, a script looking for them, opens nothing. A
binary is asked about its beginning alone, because a library that reads keys
carries the same words as a constant. It does not look for a secret somebody is hiding — it
guards against one somebody forgot.

There is no exception: a key a package publishes, the same everywhere by
design, is refused like any other. The one such file an image carried --
testssl.sh's client key shares, in the prober -- went with testssl.sh, which
the test daemon's own TLS checker replaced (Q-249).

The running machine is asked the same question, by the
[assertion daemon](../boot/testd.md), with the same list — dpkg asked on the
machine whether each file is as shipped — and an exemption of its own: the
host keys `sshd` made for itself on first boot, which the image does not
ship and the machine is supposed to have. A snakeoil key is not exempt: no
machine makes one (the cryptography standard of 2026-12-13).

**Nothing anybody may write to.** A file or directory with the world-write bit
is one any account on the machine can replace: a configuration somebody else
decides, or a binary somebody else provides. The three places where it is
correct are the shared temporary directories, and they say so with the sticky
bit — `1777`, where anybody may create and only the owner may remove. A
symbolic link is not asked: every link on Linux is `0777` and the kernel reads
the permissions of what it points at, so a rule that took a link's own mode
seriously would refuse `/bin` in any Debian image, which is how a rule like this
gets switched off.

**Nothing that raises a privilege** ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)). A
set-user-ID or set-group-ID file runs as its owner or its group whoever
starts it, and a file with capabilities with those: a way from an account to
more than the account, which nothing on an atomos machine needs. Elevation
is `run0`, for the project's administrators alone (Q-364), and a password is
verified by the login daemon alone (decision 0270). The build lays no
package's or recipe's file with either ([no privilege
raised](sandbox.md#no-privilege-raised)), leaves out the programs nothing
calls, and the files module refuses a mode with the bits at its line; this
is where a file that has one anyway is refused, whoever put it there. A
security invariant (class S, decision 0279) with no exception: one would be
the owner's decision, recorded with its reason. A directory's set-group-ID
bit, which hands its group to what is made in it, raises nothing and is not
asked.

**Every service of the system bus started by systemd** (decision 0325).
D-Bus starts a service of the system bus by its systemd unit where its file
names one (`SystemdService=`), and otherwise through its set-user-ID
activation helper, which no image carries. So every file under
`dbus-1/system-services` names its unit, but systemd's own, which the bus
waits for rather than starts. Every service of Debian's an image installs
does.

**No identity the build decided.** `/etc/machine-id` is emptied after every
package run — a maintainer script that ran `systemd-machine-id-setup` made one
for a sandbox, which is not a machine — and D-Bus keeps the same thing in
`/var/lib/dbus/machine-id`, a file no package owns and `dbus-uuidgen --ensure`
writes. That one becomes a link to the first, so whatever still reads the legacy
path reads this machine's identity: a link carries nothing, and what it points
at is written on the first boot. The audit is what notices when a third such
file turns up — which is how the second one was found.

**No unit in a packaged unit's place.** A unit file in `/etc/systemd/system`
takes the place of the unit of the same name a package shipped under
`/usr/lib/systemd/system`, or of a name a packaged unit is known by as an
alias — and what the package meant to start quietly stops being started. A
module can only ask about the packages installed before it, and the package
that ships the unit may come later; here every package is in. It refuses,
naming the unit and the package's file it would replace.

**No log of its own.** Everything an atomos machine runs logs to the journal:
no log daemon beside it, and nothing that rotates log files nobody should be
writing. Neither is in Debian's minimal system, so one that is here came with
a package somebody asked for — which the refusal names, since that is the line
to change. Debian says what a log daemon is: every one provides
`system-log-daemon`.

**No service that starts what the image does not have.** Every service written
for the machine under `/etc/systemd/system`, every drop-in over one, and
every service a package shipped that the image enables — a link under
`/etc/systemd/system` names it, as the [image's
preset](../modules/apt.md#a-plain-package-brings-programs) made it — starts
its programs by path: each `ExecStart=` and its siblings, past what systemd
reads before the path (`-`, `@`, `+`, `!`), and a bare name in the directories
systemd searches. Each is looked for through every link on the way — `/bin` is
one in every Debian image — as the kernel walks it on the machine, and has to
be a file that may be run. A path that goes round the image's links, past the
forty Linux follows, is refused with the links it went through: it names no
file, and the build does not answer for another -- in any directory systemd
searches, as a loop is a fault of the image wherever it lies. A service
whose program came from no package is a service that fails every time it starts,
and nothing but its boot would say so; a module writes its unit before every
package is in, and a `files:` copy may bring the program after it, so this is
the one place that can ask. What only the machine resolves — a specifier
(`%h`), a variable — is not asked; nor is a unit a package shipped that the
image does not enable, which is the package's to start or not; nor a line a
shell runs (`|`), whose first word may be the shell's own.

**No firmware file without its one owner** (roadmap M24.15). Every file and
link under `/usr/lib/firmware` is the kernel step's, named in its record
`/usr/lib/atomos/firmware` with the SHA-256 of the bytes it reaches -- the
record the claim `base:firmware` holds the running machine to -- or a
package's, named by dpkg's list of the package's files or, for a link
`update-alternatives` makes (`wireless-regdb`'s `regulatory.db`), by dpkg's
alternatives; never both. A file of neither is one no claim holds the
machine to, and one of both, or one the record names with other bytes, is a
file a package laid over the record's. A link that reaches a directory
under `/usr/lib/firmware` holds no bytes and is answered by the files below
it; one that reaches a directory elsewhere, whose files the kernel would
load with no claim on them, is one of neither. A package's path is read
through every link above it, `/lib` to `/usr/lib` among them. A package installed
after the kernel's step may write there, so this is asked here, once every
package is in, while dpkg's database is still in the tree.

**No credential asked for before anything answers.** A unit given a credential
by a keyring -- `LoadCredential=` or `LoadCredentialEncrypted=` naming the
keyring's socket, `/run/atomos-keyring/give`, or the early unlock's,
`/run/atomos-early/give` -- is refused it when it starts before the keyring
answers, and fails: closed, but by a race rather than by design (STD-SEC-77).
Every service unit, of any writer's, a template among them, with every
drop-in over it, says `After=` the unit until which nothing answers there
-- for the keyring's socket the vault's gate, `atomos-vault-opened.service`,
which looks once the keyring is ready whether it gives anything (Q-499);
for the early unlock's `atomos-early-unlock.service` -- in a `[Unit]`
section, where systemd reads it. A unit file is the same on every machine, so
this is asked of the file, once, here; the modules' test asks it of every
example's machines as well.

**No credential taken by its name but the vault** (roadmap M5.244,
[decision 0337](../decisions/0337-what-a-machine-takes-from-outside-its-image.md)).
systemd looks a credential a unit takes by its name -- an
`ImportCredential=`, or a `LoadCredential=` with no absolute path -- up
first in what the machine was handed at its start: a hypervisor's SMBIOS,
the firmware's, a container manager's. A credential of that name handed
from outside then stands in for the image's own, and a pattern takes
whatever is handed under a name it matches. So every service unit, of any
writer's, a package's among them, loads each credential from an absolute
path once every drop-in over it is read -- an empty setting resets the
list, as the image's `15-atomos-credentials.conf` does for systemd's own
imports -- and one that takes a credential by its name is refused, naming
the unit, the setting and the credential. The one exception is
`atomos.vault`, the hypervisor's passphrase of a virtual machine's vault,
which the keyring imports by its name. The modules' test asks it of every
example's machines as well.

**No kiosk login beside a session for people** (the owner, 2026-12-22). The
[kiosk](../modules/kiosk.md)'s unit logs its account in at boot, on the first
console, with no password: whoever walks past is given what it shows. So an
image whose kiosk unit is there carries no other unit that opens a login
session on a console (`PAMName=` with `TTYPath=`), whoever wrote it. The
check of the file refuses a kiosk beside a desktop session first; this is
where an image is held to it, whatever wrote its units.

**No owner the image does not define** (M15.6). Every file belongs to root or
to an account and a group `/etc/passwd` and `/etc/group` define: an id nobody
has is given to whoever is made with it later, an account a package adds in an
update among them.

**No user of the moment that leaves something behind** (§12b). systemd hands
the uid of a unit that runs as one (`DynamicUser=yes`) to the next such unit,
so a service unit that runs as one and may write beside its own directories
(`ReadWritePaths=`, `BindPaths=`) or open `/dev/zfs` is refused unless it says
why it makes nothing that outlasts it (`X-AtomosLeavesNothing=`). A unit that
says `DynamicUser=yes` under a name -- its `User=`, or its own -- whose
account the image's `/etc/passwd` defines runs as that account, which systemd
takes as it is (systemd.exec(5)), and is none.

**No root that asks the keyring over a socket.** The keyring gives a unit's
credential to a process of root's in that unit, so a unit given a credential
by the keyring that runs as root may open no `AF_UNIX` socket.

**No root in the machine's PID namespace without its reason.** A service
written for the machine that runs as root runs in a PID namespace of its own
(`PrivatePIDs=yes`), where `kill(-1)` reaches nothing, or says why it needs the
machine's process numbers (`X-AtomosMachinePIDs=`).

**No state nobody said where it is kept** (decision 0094). Every state
directory a service unit names is one the state model knows, and the unit of
each kept place keeps it as the model writes it.

**No boot that waits for a card.** A missing card fails no boot (decision
0086), and holds none. Every later unit of the boot waits for `basic.target`
and the targets before it, and every network for `network-pre.target` and
`network.target`. A service or socket ordered before one of them that waits
for the device of a network's interface -- `After=` or `BindsTo=` it, or a
socket's `BindToDevice=`, itself or through the units it waits for -- holds
them all where the card is not there, until the device's job times out a
minute and a half later. The build refuses such a unit, of any writer's,
with every drop-in over it, wherever the image starts it -- read as the
firewall's rule below reads what an image starts: links, aliases, buses,
what each of those starts, a device's drop-in as the device appears, and
udev's rules. A unit file nothing starts holds no boot: Debian's
`wpa_supplicant-nl80211@.service`, a template for an administrator to
enable on one card, lies unused in every image with wireless networks. An
instance started by hand, which no file says, is not seen; an instance any
file starts is refused, and one udev starts for each card by its kernel's
name is read as its template. A socket's default dependencies order it
before `sockets.target`, so a socket bound to a card writes them out
without that order (`DefaultDependencies=no`), and its card's device
starts it once the card is there.

**Every card waits for the firewall.** The services that listen on a
card -- the clock's, SSH, the resolver, each network's DHCP server -- are
ordered after no firewall, and need not be: a card stays down until a unit
brings it up, and every unit that does requires `nftables.service` and
starts after it -- NetworkManager by the firewall's drop-in -- so that a
ruleset that fails to load leaves every card down and every such service
unanswered ([measurement 0043](../measurements/0043-firewall.md)). That
holds only while every unit that brings a card up says so, so the build
holds it: every service and socket the image starts that runs a program
that brings a card up, its unit read with every drop-in over it, says both,
in a `[Unit]` section (`BindsTo=` counts as requiring; an empty value takes
back no dependency, as systemd reads it). NetworkManager's is the unit
atomos ships so; a hotspot's `hostapd` (roadmap M21.30) and atomos's own
network manager (M21.27) are held to the same. The firewall's unit is what
they all stand on, so it fails where its ruleset does and is done only once
it is loaded: `Type=oneshot`; a command that runs `nft`, with neither a `-`
before it, which takes a failure for success, nor a `|`, which hands the
line to a shell whose script decides its exit; no `SuccessExitStatus=`; and
no condition that skips it rather than failing it (`Condition*=`,
`ExecCondition=`, an empty value taking back those before it). What the
image starts is followed as systemd follows it: a link in a `.wants`,
`.requires` or `.upholds` directory, an alias, a dependency (`Wants=`,
`Requires=`, `BindsTo=`, `Upholds=`, `OnFailure=`, `OnSuccess=`), a socket,
timer or path unit, a bus's file of its system services, `systemctl` in
another's command, and the units a udev rule has systemd start with a
device (`ENV{SYSTEMD_WANTS}`). What runs outside any unit is ordered after
nothing, so it may bring no card up at all: no bus's file that runs its
own program (`Exec=`, in every directory the bus reads its system services
from), and no udev rule by `RUN`, `PROGRAM` or `IMPORT{program}`. A bus's
`Exec=` is read as a shell reads a script, which parts commands at `;`,
`&` and `|` where the bus parts none: more commands judged, never fewer.
What brings a card up is a manager of links -- NetworkManager, atomos's own
network manager, `systemd-networkd`, ifupdown's `ifup` and its hot-plug
helper, ConnMan, iwd -- a DHCP client, `wpa_supplicant` given a card,
`hostapd`, `pppd`, `wg-quick up`, or a command that sets a link up (`ip
link set ... up`, `ifconfig`, `networkctl up`), in a shell's script too,
and behind what only runs it (`env`, `nice`, `timeout`, `exec`, `sudo`,
`su -c`, `systemd-run`, a shell's `if`); an `ip -batch` cannot be judged
by its command and is refused. A shell's script is split one way wherever
it is read, for what it runs and for the units it asks `systemctl` to
start. What only reads, sets a card down, or acts in another network
namespace (`ip -n`) is not. udev's rules are read as udev reads them,
which `udevadm verify` checks the reader against. The initramfs carries no
network card's driver: a driver of the boot storage that needs one refuses
the build, since the system is read from a disk and a network up there
would come before the firewall.

Who brings up what is no card of its own, each after NetworkManager: a
PPPoE session is `pppd`, which NetworkManager starts for the network's
profile; a WireGuard tunnel is NetworkManager's own profile; a VLAN and a
bond are NetworkManager's profiles over their card; a WLAN's station is
`wpa_supplicant`, which NetworkManager asks over the bus and which takes no
card of its own (no `-i`). An access point is refused by the configuration
(`wifi.ssid`, joined and never provided) -- a hotspot's `hostapd` is to be
a unit of its own that requires the firewall's and starts after it, as
NetworkManager does (roadmap M21.30) -- and no module makes a bridge
(roadmap M4.55). A cluster member's k3s makes its pods' bridge and `veth`
links, which are no cards: nothing reaches them but through a card, and
the cards stay down. (`network-online.target`, which k3s waits for, is
reached even where NetworkManager failed.)

What the rule reads is what the image's files say. It does not see a
program that sets a link up through netlink itself under another name, a
generator's units, a script a command runs from a file, NetworkManager's
dispatcher scripts, a kernel's `ip=` on the command line, a netconsole
(`netconsole=`, or the module's options), which the kernel brings its card
up for, or a write to a card's `flags` in `/sys`; a unit started only by
the `Wants=` of a `.mount`, `.swap` or `.slice` unit, whose dependencies it
does not read; a unit put in place by `systemctl link`, from outside the
directories of units; a drop-in for one instance alone
(`name@instance.service.d/`), where it reads the template's; nor what an
administrator does by hand. The gateway's QEMU test looks once, when
NetworkManager's start is over: a card brought up after that moment is not
seen there.

**No state set again at every start on a place that outlives it**
(D-20261226-1659, D-20261226-1701). Every `tmpfiles.d` file the system's
or a person's `systemd-tmpfiles` reads in the finished image -- a
package's, a recipe's, atomos's -- is read by its grammar
(`atomos_engine::tmpfiles`, as systemd v263 reads it, a person's with the
directories of their home), and every command whose program directly
changes a place's state (`chown`, `chmod`, `chgrp`, `setfacl`, `rm`,
`install`, `mkdir`, `systemd-tmpfiles` with its files, and the subcommands
of `zfs` and `zpool` that change a dataset or a pool, the pool and the
datasets above one among those they change) of every unit a package
ships, the system's manager's and a person's -- whatever starts it, a
link, another unit, D-Bus, a person, or nothing today: a unit is judged
by what it would do (the coordinator's ruling 1 on the second review,
2026-12-29) -- with every drop-in the packages ship, and of each of a
person's `services:`. atomos's own units
are not read: what a module writes is its decision, held by its tests. A
line -- but one of `x` or `X`, which only keeps a path from being cleaned
-- or a command that reaches a persistent place of the machine -- a
dataset atomos makes, a filesystem of `mounts`, the ESP, read through the
image's links -- refuses the image, naming the file, the line and the
place: on such a place it puts back an owner or a mode somebody changed
and makes a deleted place again, empty and without a word. A line acts
at its path; below it, across the mounts there, only by `C` or a
recursive `Z`, `A`, `T`, `H` or `K`, whose walk does not stop at a mount
-- an age, `D`, `e` and `R` clean or remove through systemd's
`dir_cleanup`, which skips every other mount. A member of the closed list
`atomos_config::repairs::RepairDebt`, each with its carrier, covers what
still ships until its carrier removes it -- its last day and roadmap row
belong in a debt's row of the list of repairs of `ci/` that the block
repairaudit brings, and are written nowhere until then; a person's own
`files:` and `services:` raise [`state-set-again-at-start`](../warnings/state-set-again-at-start.md),
held until acknowledged. A line that does not read as systemd reads it is
refused too: what is not read is not taken for clean. A command a shell
runs is not read (D-20261224-1354). A vendor's file whose lines set a
persistent place again is left out of every image by systemd's own way, a
link of its name in `/etc/tmpfiles.d` to `/dev/null` laid with the root
(`atomos_modules::tmpfiles::MASKED`: systemd's `home.conf`, until M24.4
lays the line's own systemd, whose recipe leaves it out), which the audit
reads as no file; the network test `example_units` asks the rule of every
example machine composed for real, with its own datasets.
