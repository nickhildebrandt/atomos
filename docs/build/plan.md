# The plan

Everything a build will do, worked out before it does any of it.

Deriving a plan touches no filesystem, no network and no sandbox. It is a pure
function of the parsed configuration and the registered modules, and that is
what makes a build something you can look at: printed, compared, and reasoned
about without running it. "The same configuration produces the same plan"
becomes a property rather than a hope ([§13](../../CONTRIBUTING.md)).

## A step is not a module

A module is a piece of code. A **step** is one thing that code was asked to do
— this file copied there, this package installed. A module contributes as many
steps as the configuration asks of it, and each one caches on its own, so
changing one file re-runs one step rather than everything the module does.

A step carries its inputs as a sorted map: everything that decides the result,
and nothing else. The summary — the line a person reads in a build log — is
deliberately *not* an input. A cache that is invalidated by rewording a log
line is a cache that stops log lines being improved.

Nor is **where it was declared**. A step asked for by a field carries the field
and its line and column — `ssh` at line 4, column 11 — so that a step that
fails, a second writer, or a file a step cannot read is reported against the
line that asked for it ([§6](../../CONTRIBUTING.md)), with the configuration's
file named in front. The same work asked for from another line is the same
work, though, and moving a block in the file is no reason to do it again: the
location travels with the step and stays out of its key. Work every image gets
— the kernel, the hardening, the firewall, the clock, the manual pages — was
asked for by no line, and says nothing.

## The order is worked out

A build's steps form a graph, and the order they run in is read off it rather
than written down anywhere (Q-106,
[`crates/atomos-engine/src/order.rs`](../../crates/atomos-engine/src/order.rs)).
The unit is the **step**, not the module: the `ssh` module installs the server
in one step and says who may log in in another, and the two need not run next to
each other.

### What must come before what

Every step declares what it **reads** in the image and what it **writes**
there: paths, a directory with everything below it, or — for a step that runs
a program in the sandbox — *anywhere*. From those, and from a little that is
declared outright, come the edges:

| Edge | Because |
| --- | --- |
| A module's own steps, in the order it gives them | The module knows why: the network backend before the networks on it |
| Every step of a module named in another's `after`, before every step of that one | The fallback, for what no read or write says; followed through modules that have no steps. Today every entry names a module whose code the other calls |
| A step whose file another takes over (`replaces_atomos`), before that one | The copy is what the machine gets |
| A step that writes what another reads, before it — unless each reads what the other writes | The reader has to see what it reads |
| A step that writes a directory, before a step that writes inside it — unless each writes inside the other's, or the inner one writes what the outer one reads | Writing a path makes the directories above it that are not there, as root's and open: a copy into a home before the step that makes the home would leave that step finding the copy's |
| A step that runs a program, before a step that writes files | A program can write anywhere, so the file a step writes is written after it: the configuration's word is the last, and no package replaces it |

**No edge is ever overridden.** A graph with a cycle in it is two declarations
that cannot both hold, and the plan stops, naming every step on the cycle and
why each waits for the next — not the steps that merely wait behind it.

**The edges are found by the paths, not by asking every pair place by
place.** What the steps write is entered once a plan into a trie of their
paths, by the names they are made of, and each step's own paths are walked
through it once: the steps that write what it reads or takes over, and those
that write a directory it writes inside. A step is asked only of those, of the
step before it in its module, of the steps of the modules its `after` names
and of the steps that run a program, and whether two steps' places meet is
looked up in what was found. Every edge of the table has one of those on its
earlier side, so the edges are the ones every pair would give, each with the
same reason (roadmap M3.407; tests hold the two to each other, over generated
plans and every plan of the examples). What remains in proportion to the
square of the steps is a lookup a pair, for the pairs a step that runs a
program, a step that reads everywhere, the step before in a module or an
`after` names.

### Where that leaves a choice: what an edit costs

Every step after a changed one runs again, because a step's key is chained onto
the one before it. So among the orders the edges allow, the one chosen puts
what is expensive first and what is cheap last:

1. **A step is as urgent as the most expensive step that waits for it.** A step
   that runs a program — seconds to a minute — is more urgent than one that only
   writes files — milliseconds — and a cheap step that a program waits for is as
   urgent as the program.
2. **Work every image gets before work a line of the configuration asked for.**
   The kernel, the clock and the manual pages change when atomos does; the
   packages, the name and the copies change when the operator edits the file.
3. **Then the module's name, then the step's place in the module.**

Static properties only, so that one configuration is one order on every machine
and in every run (§13), and nothing about it is a field: the order is what the
steps do, not something an operator writes. For the example gateway that is
every program — the root laid from Debian's essential and required packages
first, which every module that installs waits for by its `after` (Q-375,
[the package module](../modules/apt.md)), then the firewall, the kernel, the manual pages, the clock, then the
keyboard, the locale, the network, the packages and the SSH server — and after
them every step that only writes files, with who may log in, the copies and an
account's keys at the end. What that buys an edit is
[measurement 0026](../measurements/0026-the-order-worked-out.md).

### The declarations are checked

An order worked out from declarations nothing holds to is an order nothing
holds to. So a step that ran is compared with what it declared, and the build
stops — naming the module, the step and the path — when a step:

- wrote a path it did not declare — a directory made on the way to a declared
  path, where there was none, is part of the declaration; one the step made
  itself, with a mode and an owner of its choosing, or one that was there and
  was changed, is not;
- read a path it did not declare reading, before it wrote there, or the whole
  image — what it reads back after writing it is its own work, and what it read
  before is what decides whose step it has to come after;
- ran a program and declared it writes less than anywhere;
- ran none and did not declare what it writes.

The record a step is compared with is the engine's to take, once per step; a
module's code that took it would erase what it did from the check, and the
`contract` stage refuses it.

The one thing declared and not checked is what a **program** reads: nothing
short of tracing it could see that. A step that installs packages declares that
its programs read the account databases — every package that adds a system user
does — and the release file the archive is named from; not the files other steps
write for the machine. A package's scripts do not read the machine's name or its
timezone, and taking them to would put every cheap step in front of every
expensive one. The acceptance tests boot what that order builds, and the check
that two builds of one configuration are the same bytes holds it to account
(§13).

## The cache key

```
SHA256( parent ‖ cache_epoch ‖ module_id ‖ canonical inputs ‖ auxiliary inputs )
```

Two properties follow from the shape, and both are the point.

**A key depends on everything before it.** `parent` is the key of the step that
ran previously, so a chain of steps produces a chain of keys. Changing the
first step changes every key after it — which is correct: a layer built on a
different base is a different layer, whatever the step itself did.

**A key depends on nothing else.** Not the clock, not the machine, not the
order a map iterated.

**And a step's part is everything of it that decides its result**
(`Step::canonical`): its inputs, what it reads of the project, the packages it
installs and the paths it takes over -- the last two each after a word of its
own, sorted and each name once. The rendering names every field of a step, and
each it leaves out says why there: its module, keyed apart; its summary, its
time limit, its room and where it was asked for, which decide nothing it
produces; what it reads and writes in the image, declarations the plan orders
the steps by -- the order is in the parent key -- which decide no byte; its
downloads, each the input its setters write; and what it answers of the
image's claims, which its inputs decide. A field added to a step does not
compile until it is in the key or in that list. Two machines whose hardening
installs `AppArmor`'s parser on one and not on the other share no layer,
though every input of the step is the same (M15.158). What a step reads and
writes in the image stays a convention: a step that runs is held to its
declarations, but a layer served from the cache is held to one writer per file
alone, so the key relies on a module deriving them from what the key holds.

Every part is length-prefixed, both here and in a step's own rendering, so that
two different sets of parts can never produce the same stream of bytes. Without
it, `to=/a` plus `mode=0777` and a single `to=/a\nmode=0777` would hash alike.
The parts are the fields of one framed digest under the domain `"atomos step"`
(`atomos_cryptography::digest::Framed`, the one way every name in the cache is
made), so that a step's key never equals a name of another kind made of the
same bytes.

### The epoch is per module, not per release

A global version number invalidates every cached layer in the world on every
release, which makes the cache nearly worthless — and a worthless cache is one
people work around. A per-module epoch invalidates what actually changed.

It is **computed, never maintained**: at compile time, from the module's own
source, every module in its crate it calls, the crates underneath, and the
package version ([the cache](cache.md)). A change to a base module therefore
invalidates every module that calls it whether or not anybody noticed, and a
release never serves a cache from another release. The `contract` stage refuses
a module that answers with a literal, because a number somebody has to remember
to raise is a number somebody eventually does not — which happened, once, and
cost an afternoon of images that looked built and were not.

### Auxiliary inputs

Anything a step depends on that the configuration does not contain. Two kinds,
and they are one idea: what comes from outside and must therefore reach the key.

**A file on the build machine**, most often.

Without them, a step that copies a file would cache on the file's **name**, and
editing the file would leave the build serving the old contents. So a step
**declares what it reads**: one file, or a tree with the dot-file answer that
was given. The declaration is part of what the step is, and what the file
contains is gathered — read once, digested — before the plan is keyed.

The gathering is the caller's, not the planner's: a planner that opened files
could not be run against a configuration whose files are somewhere else, which
is exactly what validating on another machine is. A step that says it reads
something nobody gathered is refused rather than keyed as if it read nothing.

**And what the build generated** — the public half of a key the build made
([decision 0013](../decisions/0013-generated-key-material.md)). A module is
handed it when it is asked what it would do, and puts what it took into the
step, which is what makes a new key a new cache key. Reading it at run time
instead would produce two identical-looking steps for two different keys, and
the second build would be served the first one's `authorized_keys`.

`atomos validate` derives its plan against no material at all, because reading a
configuration must not leave a private key on the disk. A module tells that
apart from a build that generated nothing for it: the first is a plan nobody
builds from, the second is a defect and stops.

### What is deliberately not in the key

Two things a result depends on are **not** in the plan's keys, because the plan
is derived before anything outside is asked and `atomos validate --plan` needs
no network: the state of the archive packages come from
([Q-079](../QUESTIONS.md)), and, until Q-375, the base image's manifest digest
([Q-078](../QUESTIONS.md)), which no build has any more. The state goes into
**where** a result is kept instead ([the cache](cache.md)).

Which steps the archive's state reaches is decided per module and, like the
epoch, **computed rather than declared**: a module whose source reaches the
package module installs packages, and the `contract` stage refuses one that
answers by hand.

## What a hit is worth, and what it costs

A step whose key is in the [cache](cache.md) does not run: its stored result is
put back and the module is never called. Because a key covers everything before
it, that is safe anywhere in a run — the image reached this state either way.

It also means a change is not free. Changing the third step changes the third
key and every key after it, so everything from there on is done again. That is
not a shortcoming of the cache; it is what "this step ran against that image"
means.

## The machines of a project, at once

`atomos build` and `atomos test` build every machine of a project at once,
each on a thread of its own, and one run's list decides which step of which
machine runs next ([decision 0275](../decisions/0275-resources-every-change-a-typed-declaration.md)
point 6; roadmap M15.50 and M15.79; `atomos_engine::actions`). A machine's
steps stay its own chain on its own tree, one at a time ([decision
0022](../decisions/0022-the-order-is-worked-out.md)); what is shared is the
choice between machines:

- **Every plan first.** Each machine says every action it will take before
  the first of them: its steps -- those before the first whose result is
  not kept as taken from the cache, the rest as they will run -- and then
  the image's own three, the tree made ready and judged (the verdict), the
  packing, and the unified kernel image put together and signed. No step
  of any machine starts before every machine has said its own, so
  everything a plan is checked against is checked, on every machine, before
  any program runs anywhere; a machine that fails before it gets there stops
  the run.
- **One node per key.** Two machines whose steps share a key share every
  step before it and the tree it makes. The first to reach it runs it; every
  other waits for it and takes the result from the cache, so no key is
  built twice at once. A machine that takes the result of a step on whose
  tree packages were installed afresh -- the cache held none of the archive
  as it is now -- takes nothing more from the cache that the run did not
  make, as the machine that ran it does (Q-082). A step whose result the
  cache will not serve (a build that keeps nothing, a step past packages
  whose archive's state is not known) is no other machine's: each runs its
  own in its turn, and so are the image's actions. Where a result could not
  be kept, a waiting machine runs the step itself, outside the list.
- **A machine's tree is memory of the run.** The tree is held in memory
  from the machine's first action to the end of its packing, and each of
  its actions holds memory besides, one after another. So a machine opens
  in the run only where its tree and the most any of its actions is
  expected to hold fit beside the trees already open, and holds that until
  its packing ends; a machine whose tree is larger than the memory opens
  alone, and is never refused. A machine whose tree is open goes on; the
  others wait. The tree's size is what the machine's build before recorded
  (the record's `tree_bytes`), and where there is none, the rooms its steps
  declare.
- **The list** is the dependency engine's (`atomos_graph::Scheduler`,
  roadmap M3.109): the action with the longest way to the end first, in the
  time each took when it last ran (the record of the machine's build
  before: its `durations` under the step's key, or under the image's phase
  for the image's actions); a second where nothing says. Each action holds
  one of the processors this process may run on. What a step is expected
  to hold in memory is the most of what it used when it last ran (the
  record's `memory_peak_bytes`) and its declared room, which is memory --
  so a cold build, which has no record, still counts each step's room. A
  step's time limit counts from its turn, not from when its machine began
  to wait for it.
- **The first failure stops every start.** What runs ends; no step is
  taken from the list or from another machine any more; every machine's
  next step is said not started, naming why, and the command says the
  first failure of a machine's own, in the project's order.
- **One lock list.** Each machine puts what it installs and downloads into
  the project's lock list as its build ends -- the list read as it is then,
  one machine at a time -- and takes no other machine's away; every machine
  began from the list as it was when they all did. A machine built from
  another state of the archive than the list names by then -- another
  command, building a machine of the project at the same time, heard the
  archive after it had moved -- is refused, naming why: built again, every
  machine is built from the state the list names.
- **One archive state.** The machines of one command hear Debian's archive,
  read its indexes into one catalogue and ask whether the build sandbox can
  be made once, the first machine that asks for every other that asks
  alike -- from the same lock list, installing or not, through the same
  mirrors (measurement 0564). What each machine makes of them stays its
  own: the names its plan asks that no index names, the packages it holds
  ahead, what it says of indexes it could not read. A machine built from a
  record asks the record's state, alone.
- **The same bytes.** What a step makes is its machine's alone and is kept
  under its key, and each machine's tree is its chain's: however the steps
  were timed, every machine's image is the bytes its steps make one after
  another.

Each machine says its route and its summary as it ends; a project asked
with `--test` is tested machine by machine once every machine is built.

## What is refused before anything is built

| Refused | Because |
| --- | --- |
| A module asking for the same work twice | The second would do nothing, and a plan that lists it says otherwise |
| A module that cannot serve the configuration | Named, with what it cannot do — the configuration is valid and this module cannot serve it, which is a different thing from a validation error |
| An order that cannot exist | Naming every module caught in the cycle |
| A module coming after one that is not registered | Either that module belongs in the build or the declaration is stale, and the message leaves both open |

## Related

- [What a module is](modules.md) — the contract a plan is derived through
- [The packages](packages.md) — where the root the plan's first step lays comes from
- [The cache](cache.md) — what a key buys
