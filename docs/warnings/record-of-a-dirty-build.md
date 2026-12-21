# record-of-a-dirty-build

**The record was built by an atomos whose tree was not its commit.** ·
Category: the run · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: it is about one build, not about the
configuration.

## What it says

`atomos build --from-record` read a record whose atomos was built from a
tree that was not its commit: its commit has `-dirty` after it. This atomos
says the same commit with the same mark, so the record is taken
([decision 0068](../decisions/0068-every-program-names-its-commit.md)).

## Why it warns

A commit names one tree; the mark names none. The atomos that wrote the
record and the one that reads it may each hold changes no commit names, and
not the same ones, so the build is not shown to be the record's again. A
record whose atomos did not know its commit at all, or a build by an atomos
that does not know its own, is refused instead: there is nothing to hold it
to.

The record is taken because a developer builds from a tree with changes in
it, and tests what it builds.

## What to do

Nothing, for a build that tests a change. For a build that is to be made
again, build it with an atomos built from a commit with nothing changed: its
record names that commit, and a build from it raises no warning.
