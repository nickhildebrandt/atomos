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
and its line and column — `services` at line 4, column 11 — so that a step that
fails, a second writer, or a file a step cannot read is reported against the
line that asked for it ([§6](../../CONTRIBUTING.md)), with the configuration's
file named in front. The same work asked for from another line is the same
work, though, and moving a block in the file is no reason to do it again: the
location travels with the step and stays out of its key. Work every image gets
— the kernel, the hardening, the firewall, the clock, the manual pages — was
asked for by no line, and says nothing.

## The order is declared by the modules

Each module says which modules it comes after. Not a list of phases somewhere
central, because the reason for an order lives with the module that has it:
the files module knows that a file it places may be inside a package, and
therefore that packages come first. A second place to keep that knowledge is a
second place for it to drift.

Where the declarations leave a choice, **the name decides**. So a plan is the
same on every machine and in every run, and two people comparing plans are
comparing the same thing. A declared order that cannot be satisfied names
everything caught in it, and nothing else.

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

Every part is length-prefixed, both here and in a step's own rendering, so that
two different sets of parts can never produce the same stream of bytes. Without
it, `to=/a` plus `mode=0777` and a single `to=/a\nmode=0777` would hash alike.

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
no network: the base image's manifest digest ([Q-078](../QUESTIONS.md)) and the
state of the archive packages come from ([Q-079](../QUESTIONS.md)). Both go into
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

## What is refused before anything is built

| Refused | Because |
| --- | --- |
| A module asking for the same work twice | The second would do nothing, and a plan that lists it says otherwise |
| A module that cannot serve the configuration | Named, with what it cannot do — the configuration is valid and this module cannot serve it, which is a different thing from a validation error |
| An order that cannot exist | Naming every module caught in the cycle |
| A module coming after one that is not registered | Either that module belongs in the build or the declaration is stale, and the message leaves both open |

## Related

- [What a module is](modules.md) — the contract a plan is derived through
- [The base image](base-image.md) — where the tree the plan runs against comes from
- [The cache](cache.md) — what a key buys
