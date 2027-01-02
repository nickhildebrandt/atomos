# 0384 -- How often a recipe was built again, and why

**Date:** 2026-12-25
**Question:** Over the last 100 commits of `develop`, how often did the key
of each expensive kept result move -- so that every cache building each
commit built it again -- and how often for something its build is made of
(02-recipekeys; effectpool's finding of 2026-12-23 13:28: a comment in the
systemd module gave OpenZFS's kernel module a new key, 187.8 s against
75.8 s for the flagship's whole build phase)?
**Answer:** **46 times for OpenZFS's module, once for what it is built
from.** In 101 commits (277bfa350d, 2026-12-24 10:52, to 46b25c9926,
2026-12-25 05:55; no merges), OpenZFS's kept module moved its key 46 times:
38 times by the `zfs` module's epoch, 8 more by the engine's epoch of a
recipe's result, which every kept recipe result's place holds. One of the
46 changed the build (49c54f22a7: `--runstatedir` added to `configure`); a
second changed how the facility is called and runs the same commands
(84c5fe7f86). At about 112 s and 1.2 GiB each, that is about 86 minutes and
55 GiB of results a cache built over 19 hours, 44 or 45 parts of 46 for
nothing. The engine's epoch of a recipe's result moved 45 times, none for
anything a recipe's build reads, and each move builds every kept recipe
again. Keyed by what their build reads (`atomos_recipe::key`), the
thirteen recipes of the base line would have been built again at 2
commits, both real: e93b1c7b62 changed zlib-rs's plan, fc9c5df9a8 put
`SOURCE_DATE_EPOCH` into every plan -- where the engine's epoch built the
three older ones 45 times. That holds only if the key's epoch of the code
that carries a plan out is of that code alone: no such epoch existed in the
window, and one computed as the engine's epoch of a recipe's result is
would have moved 45 times.

## What each epoch is made of

Read at `46b25c9926` from the same calls the build scripts make, and
checked against the generated code of a real `cargo check` at three
commits (all nine numbers equal):

| Epoch | Files | Of which hold what the build is made of |
| --- | ---: | --- |
| `zfs` (atomos-modules) | 694: 13 modules of atomos-modules, every file of 41 crates (atomos-config 167, atomos-syscall 70, atomos-openssl 49 ...), `manual/src/SUMMARY.md`, the root manifest, the toolchain pin, 72 registry pins | `zfs.rs` and the OpenZFS release key |
| `ingress` (atomos-modules) | 695, the same with `ingress`, `kea` and `unbound` | none: its inputs enter its key directly |
| a recipe's result (atomos-engine, `RECIPES`) | 873: 50 of the engine's modules, 43 crates, atomos-recipe's `data/` -- every recipe of the line | the facility's code |

The lock that `atomos-epoch` closes over does not tell a test's or a build
script's dependency from a program's, so test crates (atomos-test-world)
are in these epochs.

## The causes

| Result | Moves | Real | Test code only | Other code | Manifest or toolchain only | Comment only | Commits it moved most for |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| OpenZFS's module, its module's epoch | 38 | 1 (+1 arguable) | 2 | 27 | 7 | 0 | atomos-config 17, the root manifest 11, atomos-modules 14 (`systemd` 6, `apt` 4, `zfs` 4) |
| OpenZFS's module, as kept | 46 | 1 (+1) | 3 | 34 | 7 | 0 | the above, and 8 commits of the engine, atomos-init, atomos-image and atomos-recipe alone |
| The engine's epoch of a recipe's result | 45 | 0 (+1) | 3 | 35 | 6 | 0 | atomos-config 17, atomos-engine 12, the root manifest 11, atomos-init 7, atomos-recipe 4 |
| A recipe of the base line, by what it reads | 2 | 2 | -- | -- | -- | -- | e93b1c7b62, fc9c5df9a8 |

`zfs.rs` itself changed in four commits, so a key over that file alone
would still have moved four times. No commit of the window moved a key by
comments alone; comment-only files rode along with code in 11 of the 38
module moves.

## Setup

- For each commit, oldest first, its tree laid on atomos-build12, and a
  program built against that commit's own `atomos-epoch` made the
  build scripts' calls (`Epochs::read`, `of`, `with_name`) for `zfs`,
  `ingress` and the engine's `RECIPES`, printing each number and the files
  it hashed; a second, against the commit's `atomos-recipe`, printed each
  recipe's own key with the environment and the engine's epoch held fixed.
- Checked against the real build scripts at 46b25c9926, 277bfa350d and
  f19ce180fe: 9 of 9 equal.
- Each move attributed to the files `git diff --name-only` names within the
  epoch's set at either commit; a file's diff classed comment, test code,
  manifest or code, and "real" judged by reading the diffs of `zfs.rs`,
  `ingress.rs`, `apt.rs`, the facility, the sandbox and the plan.

## Limits

- The classes are heuristics: a comment behind code counts as code, and a
  test module is taken to end its file. "Real" was read by hand.
- A move counts as a build where every commit is built, as CI and a lane
  rebased onto each landing do.
- OpenZFS's cost is one pair of runs on a busy VM (the 13:28 finding), and
  its 1.2 GiB the brief's figure; the XDP object's is not measured.
- At `46b25c9926` no program builds a recipe of the base line by its key;
  their row is what the key would have done.

## Consequence

The base line's recipes are keyed by what their build reads, never by an
epoch of a module or of the whole engine ([the recipes](../build/recipes.md#its-key)).
The epoch of the code that carries a plan out stays a part of that key
(decision 0056), and must be its own code's: computed as the engine's
epoch of a recipe's result is today, it would have moved 45 times in this
window, and since atomos-recipe's `data/` holds every recipe, any recipe's
edit would move every recipe's key. OpenZFS's module keeps its module's
epoch until it is a recipe of the base line (02-kernelsign).

Raw data and tools:
[0384-how-often-a-recipe-was-built-again-and-why/](0384-how-often-a-recipe-was-built-again-and-why/)
([measure-rebuilds.md](0384-how-often-a-recipe-was-built-again-and-why/measure-rebuilds.md),
`measure-rebuilds.tsv`, `analyse.py`, `summarise.py`, `tools/`), the lab's
as it ran, with the paths made the repository's; the two programs lie
there as `main.rs.txt`. `tools/run.sh` and `tools/verify.sh` ran from the
root of a checkout of 46b25c9926 as
`bash docs/measurements/0384-how-often-a-recipe-was-built-again-and-why/tools/run.sh`
(atomos-build12) and `.../tools/verify.sh` (atomos-build18). Their logs
are not in the repository, for they name the account that drove them:
`raw-vm.log` (249,665 bytes, SHA-256
`f69d0739a9fbefa1fc09ba581dbf1b61883457c0e5e8f5a73a778be5842cef5f`) and
`raw-verify.log` (3,341 bytes, SHA-256
`d6cd6a7d2b6af0fadc8f63bdb80046ff8fa0ee6940adcaaac5e854838547ef79`).
