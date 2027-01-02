# 0330 -- A Debian environment against mmdebstrap, cold and warm

**Date:** 2026-12-24
**Question:** Is atomos's bootstrapper (`atomos_engine::environment::laid`,
roadmap M24.67; the owner's order D-20261224-0205) faster than mmdebstrap.
The comparison lays the same packages from the same archive, cold (nothing
kept) and warm (the packages or the root kept). Do both tools lay the same
set, and is the set whole by dpkg's own check?
**Answer:** **Yes, in both, as shipped (optimised).** Cold, atomos takes
6.1 s against 7.1 s for the essential set, and 10.4 s against 12.6 s for
buildd's. Warm, it takes 0.73 s against 7.2 s and 0.76 s against 11.8 s,
because the root is taken from the store. Times are medians of nine rounds
(section 3). Both tools lay the same 59 and 122 packages at the same
versions. `dpkg --verify` finds every file of the environment as its
package says, except those dpkg's filters left out. An unoptimised test
build of the engine is slower cold: 9.7 s and 13.9 s, almost all of it in
reading the indexes (section 4).

## 1. The input

- **The archive:** Debian trixie as deb.debian.org served it on
  2026-12-24 between 03:39 and 03:55 UTC+1. That is trixie,
  trixie-updates and trixie-security, each with `main contrib non-free
  non-free-firmware`, so twelve indexes. Both tools were given these three
  suites. Both laid the archive as it was then, not a state pinned before:
  a build environment held to its lock list reads its state the same way,
  and from snapshot.debian.org where the archive has moved on, which these
  times do not cover.
- **The sets:**
  - `essential`: every package `Essential: yes` names, and what it needs;
    mmdebstrap's `--variant=essential`.
  - `buildd`: the same, with `apt` and `build-essential` named;
    mmdebstrap's `--variant=buildd`.
- **atomos:** the `Essential` variant with the names, laid by the package
  module (`atomos_modules::apt::lay_environment`). The lock list is kept,
  not held, so the archive's state is taken as it is now.
- **Cold:** a store of its own for each round, with nothing in it; every
  index and package is fetched. **Warm:** the same call again in the same
  store.
- **mmdebstrap 1.5.7** (Debian's package on the build VM), in
  `--mode=unshare`. **Cold:** a fresh run, which also fetches every index
  and package. **Warm:** mmdebstrap's documented cache: the packages kept
  by one run's `sync-out` hook and given to the next by `sync-in`, with
  `--skip=essential/unlink`. The run that fills the cache is not timed.
  mmdebstrap still reads its indexes and runs dpkg; it keeps no root.
- **Output:** atomos lays a tree in the store; mmdebstrap writes a tar file.

The test is `crates/atomos-modules/tests/environment_laid.rs`. It needs
the feature `network` and Debian's `mmdebstrap` on the machine. Its times
are `an_environment_is_timed_against_mmdebstrap`, a measurement run by
hand: ignored, run with `--ignored`, never by a gate. The checks of
section 3 are `an_environment_is_debian_s_own_and_mmdebstrap_s_set`, which
every run of the crate's tests over the network makes, untimed; with
`--include-ignored` both run. *(Amended 2027-01-01, examplesonce: until
then the one test timed and checked alike, in every gate.)*

## 2. The hardware and the command lines

- **Machines:** two Azure build VMs, each with 64 processors (AMD EPYC
  9V45) and the work directory on a software RAID of local NVMe.
  - atomos-build2, for the unoptimised run: 251 GiB of memory, kernel
    6.12.122+deb13-cloud-amd64.
  - atomos-build5, for the optimised run, of the same size.
- **Load:** other lanes' builds ran beside both runs. On build2, load
  per core was 1.34 when the run started.
- **Commands:** each run on a VM went through
  `~/tcc/atomos-coordination/vm-run.sh <worktree> -- bash -c '...'`.

Optimised, as shipped:

```
ATOMOS_ROUNDS=9 cargo test --release --locked -p atomos-modules --features network --test environment_laid -- --include-ignored
```

Unoptimised (the test profile):

```
ATOMOS_ROUNDS=9 cargo test --locked -p atomos-modules --features network --test environment_laid -- --include-ignored
```

mmdebstrap, cold (`<into>` is a fresh tar file):

```
mmdebstrap --mode=unshare --variant=<essential|buildd> --quiet trixie <into> \
  "deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware" \
  "deb http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware" \
  "deb http://deb.debian.org/debian-security trixie-security main contrib non-free non-free-firmware"
```

mmdebstrap, warm: the same, with these options before `trixie`:

```
--skip=essential/unlink --setup-hook='sync-in <kept> /' \
--customize-hook='sync-out /var/cache/apt/archives <kept>/var/cache/apt/archives'
```

## 3. The raw numbers, optimised (atomos-build5)

Each row is one round. "Cold by stage" is atomos's three stages: release
verified, indexes read, packages chosen and the root laid or taken.

| Set, round | atomos cold | cold by stage | atomos warm | warm by stage | mmdebstrap cold | mmdebstrap warm |
| --- | --- | --- | --- | --- | --- | --- |
| essential 0 | 7.7 s | 0.17 / 1.4 / 5.8 s | 0.80 s | 0.12 / 0.29 / 0.07 s | 8.3 s | 7.5 s |
| essential 1 | 7.5 s | 0.13 / 1.2 / 5.8 s | 0.80 s | 0.11 / 0.30 / 0.05 s | 8.1 s | 7.8 s |
| essential 2 | 7.0 s | 0.16 / 1.2 / 5.3 s | 0.73 s | 0.10 / 0.29 / 0.04 s | 7.2 s | 7.6 s |
| essential 3 | 7.9 s | 0.11 / 1.2 / 6.2 s | 0.79 s | 0.12 / 0.29 / 0.06 s | 8.7 s | 8.0 s |
| essential 4 | 6.0 s | 0.15 / 1.1 / 4.5 s | 0.66 s | 0.11 / 0.23 / 0.04 s | 7.1 s | 7.2 s |
| essential 5 | 6.1 s | 0.12 / 1.1 / 4.6 s | 0.79 s | 0.12 / 0.24 / 0.06 s | 6.9 s | 5.7 s |
| essential 6 | 5.4 s | 0.12 / 1.1 / 4.0 s | 0.58 s | 0.10 / 0.21 / 0.03 s | 6.0 s | 5.7 s |
| essential 7 | 5.4 s | 0.14 / 1.0 / 4.0 s | 0.59 s | 0.11 / 0.21 / 0.03 s | 5.9 s | 5.8 s |
| essential 8 | 5.4 s | 0.12 / 1.1 / 4.0 s | 0.58 s | 0.11 / 0.21 / 0.03 s | 6.2 s | 5.9 s |
| buildd 0 | 10.4 s | 0.14 / 1.1 / 8.9 s | 0.86 s | 0.12 / 0.22 / 0.26 s | 12.4 s | 11.9 s |
| buildd 1 | 10.4 s | 0.16 / 1.1 / 8.9 s | 0.75 s | 0.12 / 0.20 / 0.19 s | 13.4 s | 11.8 s |
| buildd 2 | 10.2 s | 0.15 / 1.0 / 8.8 s | 0.77 s | 0.14 / 0.22 / 0.17 s | 12.6 s | 11.8 s |
| buildd 3 | 10.3 s | 0.11 / 1.1 / 8.9 s | 0.71 s | 0.12 / 0.20 / 0.14 s | 12.4 s | 11.8 s |
| buildd 4 | 10.1 s | 0.15 / 1.0 / 8.7 s | 0.71 s | 0.11 / 0.22 / 0.14 s | 12.5 s | 11.7 s |
| buildd 5 | 10.2 s | 0.12 / 1.0 / 8.8 s | 0.77 s | 0.10 / 0.23 / 0.15 s | 12.5 s | 11.7 s |
| buildd 6 | 10.8 s | 0.15 / 1.1 / 9.3 s | 0.68 s | 0.11 / 0.20 / 0.13 s | 12.7 s | 12.6 s |
| buildd 7 | 10.6 s | 0.11 / 1.1 / 9.1 s | 0.76 s | 0.15 / 0.20 / 0.14 s | 12.9 s | 16.7 s |
| buildd 8 | 15.2 s | 0.12 / 1.3 / 13.4 s | 1.0 s | 0.16 / 0.30 / 0.23 s | 18.6 s | 19.4 s |

Round 8 of
buildd was slow for both tools alike, as was round 7 for mmdebstrap's
warm run: the VM was shared.

| Set | atomos cold | atomos warm | mmdebstrap cold | mmdebstrap warm |
| --- | --- | --- | --- | --- |
| essential, median of 9 | **6.1 s** | **0.73 s** | 7.1 s | 7.2 s |
| buildd, median of 9 | **10.4 s** | **0.76 s** | 12.6 s | 11.8 s |

In round 0 of each set, two checks passed:

- **Same set.** The environment's dpkg database and the dpkg status file
  in mmdebstrap's tar file name the same packages at the same versions:
  59 for essential and 122 for buildd.
- **Whole by dpkg.** `dpkg --verify`, run inside the environment by its
  own dpkg, says nothing but `missing` for files dpkg's filters left out
  (`atomos_modules::apt::left_out`): 26 files for essential, 55 for
  buildd. Every other file's bytes, mode and owner are as the package says.

## 4. Unoptimised (atomos-build2)

The same nine rounds as an unoptimised test build: the engine as
`cargo test` builds it.

| Set | atomos cold | atomos warm | mmdebstrap cold | mmdebstrap warm |
| --- | --- | --- | --- | --- |
| essential, median of 9 | 9.7 s | 1.7 s | 6.6 s | 6.8 s |
| buildd, median of 9 | 13.9 s | 1.9 s | 12.0 s | 12.0 s |

| Set, round | atomos cold | atomos warm | mmdebstrap cold | mmdebstrap warm |
| --- | --- | --- | --- | --- |
| essential 0 | 11.1 s | 2.5 s | 8.9 s | 8.0 s |
| essential 1 | 11.3 s | 2.1 s | 6.4 s | 9.6 s |
| essential 2 | 15.0 s | 2.6 s | 9.5 s | 6.8 s |
| essential 3 | 9.7 s | 1.7 s | 6.6 s | 6.1 s |
| essential 4 | 8.6 s | 1.7 s | 7.0 s | 5.9 s |
| essential 5 | 8.6 s | 1.6 s | 6.5 s | 5.2 s |
| essential 6 | 8.7 s | 1.5 s | 5.6 s | 7.3 s |
| essential 7 | 10.0 s | 1.7 s | 6.0 s | 5.4 s |
| essential 8 | 8.5 s | 1.6 s | 6.7 s | 6.9 s |
| buildd 0 | 16.4 s | 2.3 s | 14.1 s | 12.5 s |
| buildd 1 | 13.4 s | 1.9 s | 12.3 s | 11.1 s |
| buildd 2 | 13.4 s | 1.7 s | 11.8 s | 10.9 s |
| buildd 3 | 14.7 s | 1.8 s | 12.0 s | 12.2 s |
| buildd 4 | 13.2 s | 1.8 s | 11.9 s | 11.2 s |
| buildd 5 | 20.7 s | 3.1 s | 18.3 s | 16.1 s |
| buildd 6 | 13.9 s | 1.9 s | 11.6 s | 12.0 s |
| buildd 7 | 14.1 s | 2.1 s | 11.9 s | 11.3 s |
| buildd 8 | 13.6 s | 1.8 s | 12.4 s | 12.8 s |

Reading the indexes took 4.0 to 6.7 s cold, against 1.0 to 1.4 s
optimised. Warm, it took 1.0 to 1.7 s against 0.2 to 0.3 s. So a gate's
tests that lay an environment pay that time, but the shipped `atomos` does
not.

## 5. Why atomos is faster, and what is left

- **Warm:** the root is taken from the store under its key, so no
  package is extracted and dpkg does not run. mmdebstrap's cache saves
  only the downloads. So the warm times compare a kept root with kept
  packages laid again, not two layings: what the store saves, not the
  laying's own speed, which the cold times measure.
  - What is left is verifying the release (0.1 s) and reading the twelve
    indexes from their tables in the store (0.2 to 0.3 s). Without that
    read the packages cannot be chosen, so the key cannot be made.
  - An environment held to a lock list, with packages pinned by version
    and hash, could be keyed from the lock list alone. That would skip
    the read: a lever for later.
- **Cold:**
  - Packages are fetched in parallel, each held to its hash, with no apt.
  - dpkg runs over the sandbox's volatile overlay, whose syncs are no-ops
    ([measurement 0091](0091-a-root-from-debians-packages.md)).
    mmdebstrap does not use eatmydata by default.
  - The order is the same as mmdebstrap's: the essential packages' files
    laid, then one `dpkg --install --force-depends` of them all, then the
    rest.
  - Almost all of the cold time is in the last stage, fetching and laying.
    The twelve indexes cost 1.1 s, against the 4 to 9 s of that stage.

## 6. Reproducing it

On a build VM with Debian's `mmdebstrap` and network access, run the
command line of section 2 from the repository's root. The measurement
prints every round and the medians; with `--include-ignored`, as there,
the same set and `dpkg --verify` are checked in the same run. `--ignored`
alone gives the times without them.
