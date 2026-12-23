# 0022 — The order is worked out

**Date:** 2026-10-06 · **Status:** amended; accepted (Q-106) — replaces the
module-level order of [the plan](../build/plan.md) as it stood, where each
module's `after` list and then the module's name decided everything ·
**Paragraphs:** §5a, §13, §14 · **Amended by:**
[0229](0229-ssh-keys-are-declared-and-outside-the-home.md)

**Amended 2026-12-21** ([decision 0229](0229-ssh-keys-are-declared-and-outside-the-home.md),
the laptop's desktop image): the keys step writes nothing
in a home any more -- every account's keys are root's file for it,
`/etc/atomos/ssh/<account>` -- so the case below is the `files` module's
now: a copy into a person's home makes the directories on its way the
person's, `0700`, as the home is, and declares them. The edge for a
directory and what is inside it is unchanged.

## Context

A step's key is chained onto the one before it, so every step after a changed
one runs again: the order steps run in is what an edit costs. It was the
modules' order — each module's `after` list, then names — and the cheap steps an
operator edits most sat among the expensive ones. Renaming the machine ran
seventeen of eighteen steps; a user's SSH key fourteen, a minute each
([0024](../measurements/0024-the-name-and-the-zone-late.md)). Naming the order
by hand where it paid fixed the name and the timezone, and only them.

The owner asked for the whole thing rather than a little of it: a graph of
steps rather than of modules, an order chosen by what it costs, no fields for
it, real dependencies never overridden and a contradiction an abort,
determinism from static properties, dependencies derived from what steps read
and write with a hand-written `after` only as the fallback — and the
parallelism after it in stages, each measured.

## Decision

**Every step declares what it reads and writes in the image**, and the order is
worked out from that ([`order.rs`](../../crates/atomos-engine/src/order.rs)):

- **Edges** — a module's own steps in its order; every step of a module named in
  `after` first; a taken-over file's writer first; a writer before what reads it,
  unless each reads what the other writes; the writer of a directory before what
  writes inside it; and a step that runs a program — which can write anywhere —
  before every step that writes files, so the configuration's word is the last.
- **A cycle is a contradiction**, and the plan stops naming the steps on it and
  why each waits. Nothing is guessed to break it.
- **Where the edges leave a choice**: a step is as urgent as the most expensive
  step that waits for it — a program before a file — then work every image gets
  before work a line asked for, then the module's name and the step's place.
- **Declarations are checked** when a step runs: writing or reading outside
  them, or running a program while declaring less than anywhere, stops the
  build with the path. A read is of what the step was given — before it wrote
  there — and a directory made on the way to a declared path, where there was
  none, is part of the declaration; one the step made itself, or changed, is
  not. What a program reads is declared and not checked —
  nothing short of tracing could — and is the account databases and the release
  file for every step that installs packages.
- **Steps are split where an edit and an expense meet**: the SSH server and who
  may log in; an account and its keys.
- **`after` is the fallback**, and today names only modules whose code the other
  calls. Every entry that said "cheap steps late" is gone: the order says that
  now.

## Alternatives

**Order by cost in the registry, module by module** (Q-106's option 3). A
module is the wrong unit: a module whose server is expensive and whose access
list is edited daily is one place in that order, and either half pays for the
other.

**Fields for the order, or named stages.** Refused by the owner: the order is a
property of what steps do, and a field is something somebody gets wrong.

**Watching what every step reads, programs included** — tracing the sandbox
with `seccomp` or `ptrace`. It would make the one undeclared read checked, at
the price of a tracer in the build path; the acceptance tests and the
reproducibility check catch what a wrong declaration would change.

**Keys from a step's dependencies rather than from the step before it.** Then
an edit runs only what depends on it, wherever it sits. It is the fine-grained
stage below, and it is not built: what it would save is measured there.

## The stages after this one

**Parallel output targets** are decided (Q-110): with Q-085's formats a build
makes several artefacts from one tree — the UKI among them — and they are packed
at once, built together with those formats. **Fine-grained parallelism**
— steps at once — has nothing to run at once: every step that runs a program
writes anywhere and apt holds one lock, so those are one at a time whatever the
graph says, and the steps that only write files take milliseconds together
([0026](../measurements/0026-the-order-worked-out.md)). §14's rule — parallelism
when a measurement shows it pays — keeps it unbuilt, and the owner agreed
(Q-110). Keys that depend only on what a step really depends on are a question
of their own, to be asked when they are taken up.

## What checks it

Property tests on any graph of steps — every edge kept, programs first, a
cheaper step ahead of a dearer one only when the dearer waits for it, the same
order however the steps are listed, and a cycle reported as a closed circle of
real edges. Tests of each way a step can go outside its declaration. A test
that the example gateway's programs all come before its files. The QEMU
acceptance tests boot what the order builds, and the `effect` stage builds the
gateway twice and requires the same bytes.

## The review

A review of the first version found that two steps that only write files had
no edge between them when one wrote inside the other's directory: a copy to
`~/.ssh/config` ran before the step that makes `~/.ssh`, made the directory on
its way as root's and open, and the keys step kept what it found. Correct
declarations, and a subtly different image — the one thing this decision says
cannot happen. The edge for a directory and what is inside it is the answer,
and the keys step now puts `~/.ssh` as the account's whatever was there. The
same review found that a read of a path the step also wrote was never counted,
though whether a step declares it decides the order, and that a directory above
a declared path could be changed rather than only made; both are checked now.
And the record a step is checked against is the engine's alone: the `contract`
stage refuses a module's code that takes it.

## Consequences

An edit to the machine's name, its timezone, a copy, who may log in over SSH or
a user's key runs that step and the few cheap ones after it. A new module that
writes files lands after every program without anybody naming it; one that
reads what another writes waits for it without anybody naming it either. A
module that declares wrongly is a build that stops, not an image that is subtly
different.

Two things moved with the order, and both are stricter. **The packages are
installed after the steps that configure what every image gets** — the
firewall, the keyboard, the network, the clock — so apt's check that no package
replaces one of our files now covers theirs too, and a package that does stops
the build where before the module wrote its file again afterwards. **The
accounts are made after every package**, so a service user named like an
account a package makes for itself — `dnsmasq`, `_chrony` — is refused as one
the image already has, where before the package found ours.
