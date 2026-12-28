---
type: how-to
area: building
---

# Add a module

Make atomos do something it does not do yet, by adding a module to its
code. atomos has no plugins and no place for code of others beside its own:
whoever wants more takes the source, adds a module where atomos's own
modules are and builds and signs an atomos of their own (decision 0311).
The module is then one like the others, held to the same rules and tested
by the same tests. The copy is yours: you keep it current with atomos, and
nobody else answers for it.

This page describes the tree as it is. The layout of modules is being made
clearer before 1.0, and the page changes with it.

## Before you begin

- A Debian 13 machine that builds atomos from source, as the README's
  *Build from source* says, with Git, rustup and `cargo xtask setup`.
- The rules every change follows, in `CONTRIBUTING.md`: they bind your
  module as they bind atomos's own, and the checks that hold them run on
  your copy too.
- Whether a module is the right tool. A program that brings everything it
  needs runs best where atomos keeps such programs apart: in a development
  environment, or on a server in a container or a virtual machine. atomos
  does not support programs of other vendors installed into the system
  itself, and never runs an installation program of theirs; whoever
  installs one anyway brings and tends what it needs. No kernel module of
  another vendor is supported either.

## Take the source

Clone atomos's repository with Git and work on a branch of your own. A
branch keeps your work apart from atomos's own history, so that taking
atomos's next version is a merge or a rebase of your branch onto it.

## Where a module lives

A module is a type that implements the `Module` trait of the crate
`atomos-modulekit`, in a file or directory of its own under
`crates/atomos-modules/src/`: the module `media` is
`crates/atomos-modules/src/media.rs`. It has an identifier, the modules it
comes after and the steps it adds to a build, each with its own time
limit. A module uses another module by calling it, never by copying what
it does.

Besides its code, every module has a page of its own,
`docs/modules/<module>.md`, which the build requires. Adding one also
touches these existing files:

| File | What it gains |
| --- | --- |
| `crates/atomos-modules/src/lib.rs` | The module's `mod` line and its entry in `registry()`, the one list every build, `atomos validate` and the manual read |
| `crates/atomos-modules/tests/contract.rs` | The module's row in the contract the tests hold every module to |
| `crates/atomos-modules/tests/golden.rs` | A test that writes the module's golden files, or the module's name among those that write nothing |
| `docs/modules/README.md` | The module's row in the index of the modules' pages |
| `crates/atomos-modules/tests/golden/registry/levels.txt` | The module's identifier at its level of the order, a golden file blessed again |

A module with a configuration block of its own adds the block to the
configuration's schema in `crates/atomos-config/src/schema/`, the field to
the project and the image file in `crates/atomos-config/src/project/`, its
fields to the schema's documentation in `docs/schema/` and the claims it
makes on a running machine to `crates/atomos-config/src/expectations/`,
each claim with its breaker in `crates/atomos-config/tests/it/breakers.rs`.

## Test it

Every kind of test atomos's own modules have, your module has too. Its unit
and integration tests go under `crates/atomos-modules/tests/`, its golden
files in a directory named for it under
`crates/atomos-modules/tests/golden/`, written with
`ATOMOS_BLESS=1` and read back on every run. Its claims are proven on a
running machine by the QEMU tests. The stages of the pipeline run them all:
`cargo xtask ci` for the first stage, `--tier feature` for the second.

A module that adds a step to every image changes the step counts the
golden files and some transcripts show; blessing them again records the new
count.

## Build and sign your own atomos

Build the Debian package as the README's *Build the Debian package* says.
Your atomos states the commit it was built from, the commit of your branch,
when you ask it `atomos --version`, so it never passes for a release of
atomos's own. atomos's release key never signs your build: whether and
with which key of your own you sign what you publish is yours to decide,
and atomos brings no tool for it. The images your atomos builds are signed
with your project's keys, as every image is.

## Take atomos's next version

Before 1.0 atomos keeps no interface stable, so a new version may change
the module kit your module is written against. Move your branch onto the
new version, build and mend what the compiler and the tests name.

## Verify

`atomos validate --plan` on a project that uses your module lists the
module's steps in its plan, and `cargo xtask ci --tier feature` exits 0 on
your branch.

## Related

- [How atomos builds](../../concepts/how-atomos-builds.md)
- [Write tests of your own](../testing/write-tests-of-your-own.md)
- [Verify a release](../../releases/verify-a-release.md)
