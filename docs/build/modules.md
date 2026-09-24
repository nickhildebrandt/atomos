# What a module is

A module is a piece of the standard library: the thing that installs packages,
the thing that writes a systemd unit, the thing that places a file. The
configuration names areas; modules turn those areas into work.

## Two questions, asked at different times

**Before anything is built**, the engine asks every module what the
configuration asks of it, and gets [steps](plan.md) back. That is a pure
function — no filesystem, no clock, no network — because a plan has to be
derivable and comparable without building anything, and a step whose inputs
depend on the machine would cache against the wrong key.

**Then**, for each step the cache does not already have, it asks the module to
do that one thing. A step that is cached is a step whose module is never asked
to run at all.

Keeping the two apart is what makes a build predictable.

## Shared logic is one module

Anything two modules both need — writing a systemd unit, installing with apt,
placing a system file — is **one module**, addressable from the configuration
like any other, and there is no second implementation of it anywhere
([§5a](../../CONTRIBUTING.md)).

A module that needs another module's work calls it **through Rust**. It does
not assemble a configuration fragment and hand it to the parser: that turns a
typed call with a compiler behind it into a string with a parser behind it, and
the schema quietly becomes an internal API that has to stay stable for reasons
the documentation does not mention.

The reason it pays for itself is that the standards live inside the shared
module. A module that wrote its own unit could forget `NoNewPrivileges`; a
module that calls the unit module **cannot**, because there is no argument for
it. That is the difference between a convention and a mechanism, and
[§12](../../CONTRIBUTING.md) asks for the second.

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
same answer the [layer reader](base-image.md) gives one step earlier. Between
the registry and the finished image, nothing touches the disk.

| The module says | The image gets |
| --- | --- |
| `write(path, contents, mode)` | A file owned by `root`, with the directories above it |
| `put(path, entry)` | Anything a tree can hold, with its owner and its extended attributes |
| `directory`, `link`, `remove` | A directory that keeps what it already was; a link replaced rather than refused; a path gone with everything under it |
| `read`, `entry`, `exists` | What is there now, the base image included |

A path is refused if any component of it is a **symbolic link**, including the
last. Following one would let a link the base image shipped decide where a
module writes — `/lib` pointing at `usr/lib`, which is exactly what a Debian
root filesystem has — and that is a decision the image would be making about
the build.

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

Nothing there follows a symbolic link. A link inside a tree is copied as a
link, because following one would let a tree pull in whatever it points at.

## The epoch

Every module carries a `CACHE_EPOCH`, raised on every behavioural change. It is
a version of the result rather than of the code; the reasoning is in
[the plan](plan.md#the-epoch-is-per-module-not-per-release).

## Related

- [The plan](plan.md) — what a module's steps become
- [§5a](../../CONTRIBUTING.md) — shared logic is a module, not a copy
