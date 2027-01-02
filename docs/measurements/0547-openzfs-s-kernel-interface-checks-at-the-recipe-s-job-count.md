# 0547 -- OpenZFS's kernel-interface checks at the recipe's job count

**Date:** 2026-12-30
**Question:** OpenZFS's `configure` compiles its kernel-interface checks
with `TEST_JOBS` jobs and, where it is not given that, counts the
processors itself (`config/zfs-build.m4:317-321`, `config/kernel.m4:720`,
`config/ax_count_cpus.m4:45`, all `@zfs-2.4.5`). The recipe sandbox answers
one processor (roadmap M24.72), so the checks are compiled one at a time.
What does the build of OpenZFS's two halves take, and how much memory,
once the facility's recipe gives `configure` the count of jobs it already
gives `make` (`TEST_JOBS=<jobs>`), and are the results the same bytes --
against the recipe before, and at two different counts (block
zfsconfigurejobs; archreview-r114 R114-1, clarity round 50 A50-4,
archreview-r128 R128-5)?
**Answer:** **The modules' half takes 135.6 s instead of 344.8 s** (the
medians of five pairs on one host; the median of the pairs' differences
217.1 s), its kernel-interface checks **23.5 s instead of 199.4 s**, and
a cold `atomos build --recipes-only` of examples/ci's `runner` **247.1 s
instead of 476.9 s**, on a host shared with other work (a load of 1.6
to 3.9 a processor as the runs began). The userland's half, whose
`configure` runs no kernel check, is not changed by the switch; it was
shorter in the block's runs by a median of 14.2 s, which nothing of the
change explains and which is not claimed. The scope's peak memory rises
from 6.22 GiB to 8.64 GiB (medians; page cache included). **The results
are the same bytes:** each recipe result's layer as the store keeps it,
both Debian environments, `zfs.ko.xz`, `spl.ko.xz` and the whole root
image (`runner.root.raw`) are identical before and after, and at 64 and at
8 jobs. The sandbox still answers one processor: `configure` says
`checking the number of available CPUs... 1` in every run, and is told
`TEST_JOBS` beside it.

## Input

The block zfsconfigurejobs's tree on develop a75bfb80b52, in its block on
the build VM, as staged when the run began: `src/recipes.rs` of
`atomos-modulekit` and a comment in `atomos-engine`'s
`src/sandbox/hermetic.rs` (the block's later changes are comments, the
test's form and documents, none of them a command the recipe runs). Two
`atomos` binaries, built there in one script (`cargo build --locked
--release -p atomos-cli`, the workspace's release profile) into the
block's own target, one after the other:

- **block**: the tree as staged, whose recipe
  (`atomos-modulekit` `src/recipes.rs`) puts `TEST_JOBS=<jobs>` on
  `configure`'s command line, `<jobs>` the same
  `std::thread::available_parallelism` `make -j` is given;
- **base**: the same tree with `src/recipes.rs` as a75bfb80b52 holds it
  (`git show HEAD:<path>`), then restored and checked against the index.

Their recipes differ in that one argument; their keys differ besides,
since every module's epoch moves with the crates beneath it. The same
programs of the image beside both (`cargo build --locked --release` of
`atomos-cli` and every program `crates/atomos-programs/programs.tsv` marks
`beside` or `none`), after `cargo --locked xtask sysroot lay`.

The project: a copy of `examples/ci`, with `atomos key create pcr-policy
--machine runner` and `atomos key create secure-boot-db --machine runner`
made once in it.

The caches: a first, uncounted run of the base binary fetched every
download into a cache of its own; each counted run then had a fresh cache
seeded with a copy of that cache's downloads (`blobs`, `leases`,
`packages`, `sandbox`, `sources`) and nothing of its `recipes` or `steps`,
so that every step and both recipes ran cold and nothing waited on the
network.

## Hardware

atomos-build10, an Azure build VM: AMD EPYC 9V45, 64 logical processors,
251 GiB, the work disk `/srv/work` a software RAID (`/dev/md127`, 3.5 TB,
74 % full), Linux 6.12.122+deb13-cloud-amd64, Debian 13, gcc 14.2.0; the
image's kernel headers `linux-headers-6.12.122+deb13-amd64` 6.12.122-1.
Shared with other lanes' work: the load average of the minute at the start
of the runs was 101 to 252 on 64 processors, and `/proc/loadavg` read 545
once, at 01:11:14 UTC, during the fourth pair's base run. The pairs
alternate as ABBA to spread the host's drift over both.

## Command lines

On the build VM, from a checkout of the block (unit
atomos-zfsconfigurejobs-run-20261230T005654-1774969, exit 0), from the copy
of `examples/ci`, each counted run in a scope of its own:

```sh
timeout -k 30 2700 systemd-run --user --scope --quiet --unit=zcj-<run>-<pid>.scope \
  -p MemoryAccounting=yes -- [taskset -c 0-7] env ATOMOS_TIMINGS=<run>-timeline.json \
  <binary> build --recipes-only runner.atomos.yaml -v --cache <fresh cache> </dev/null
```

- **The order:** base, block, block, base, base, block, block, base, base,
  block (pairs 1 to 5), then the block's binary once more under
  `taskset -c 0-7`, where `available_parallelism` is 8.
- **The wall:** `date +%s.%N` around the command.
- **The recipes' times:** the build's own line, `the recipe OpenZFS 2.4.5,
  its userland (...)` and `its modules for 6.12.122+deb13-amd64 (...):
  built in <s> s`.
- **The checks:** the time between the lines `checking for kernel config
  option compatibility... done` and `checking for available kernel
  interfaces... done`, as `-v` stamps them.
- **The peak:** the scope's `memory.peak`, read each second while its
  group was there (the last reading at most a second before its end): what
  was charged at once to every process of the run, the page cache they
  read and wrote through included -- an upper bound of what they needed,
  as `atomos_engine::accounting` says of its own.

Then, from the first pair's two caches and the run at 8 jobs, each with its
own binary, the image: `<binary> build runner.atomos.yaml -o
<out>/runner --cache <that cache>` (exit 0, no recipe built: each was in
the cache), `runner.root.raw` read by `unsquashfs`, and the SHA-256 of the
image file, of the two modules, and of every file and link of the root
(`find . -xdev \( -type f -o -type l \) -print0 | sort -z | xargs -0
sha256sum 2>/dev/null`, which follows a link to what it names and leaves
out one that names nothing -- the image file's own digest, the same in
all three, holds every link as it is).

The kept results, read over `ssh` on the VM while the run went on and
its caches were there (after the first pair, and after the run at 8 jobs;
the script removed them at its end): each store entry is the cache's
header (`atomos-cache\n` and the length, 21 bytes), then the 32-byte hash
the store notes over the entry's name and its bytes, then the layer
(`atomos-layer\n` ...). Its name is the recipe's key, which differs
between the two binaries, so the bytes are compared from the layer on:
`tail -c +54 <entry> | sha256sum`. The script's own comparison read past
32 bytes, leaving 21 bytes of the keyed hash in, and so printed every
block run "DIFFERENT" from the base's; it holds within one binary alone,
whose keys are one.

## Results

Every run ended 0, and both `configure` lines of each run said `checking
the number of available CPUs... 1`. The block's runs carried
`TEST_JOBS=64` on both (`TEST_JOBS=8` at 8 jobs), the base's none; `make
-s -C /source/zfs-2.4.5 -j64` in both (`-j8` at 8 jobs).

| Run | Wall (s) | Userland (s) | Modules (s) | Checks (s) | Peak (GiB) | Load at start |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 base | 416.2 | 80.1 | 288.1 | 156.6 | 5.96 | 188 |
| 1 block | 270.0 | 78.0 | 139.6 | 30.0 | 8.64 | 172 |
| 2 block | 200.6 | 48.5 | 113.5 | 16.4 | 9.39 | 131 |
| 2 base | 471.4 | 62.7 | 366.2 | 212.5 | 6.75 | 101 |
| 3 base | 489.8 | 90.8 | 344.8 | 199.4 | 6.22 | 179 |
| 3 block | 257.2 | 85.7 | 127.7 | 21.3 | 6.25 | 132 |
| 4 block | 237.0 | 58.4 | 140.0 | 26.4 | 6.99 | 112 |
| 4 base | 783.9 | 72.6 | 665.1 | 522.9 | 6.09 | 159 |
| 5 base | 476.9 | 88.5 | 332.1 | 194.9 | 6.54 | 252 |
| 5 block | 247.1 | 67.4 | 135.6 | 23.5 | 9.21 | 175 |
| block, 8 jobs | 315.7 | 91.2 | 188.1 | 52.0 | 4.47 | 125 |

The first, uncounted run (base, downloads fetched): wall 427.5 s, userland
72.3 s, modules 309.3 s, checks 182.2 s, peak 6.11 GiB.

| Median of five | base | block | the pairs' differences |
| --- | ---: | ---: | ---: |
| Wall | 476.9 s | 247.1 s | 232.6 s |
| Modules | 344.8 s | 135.6 s | 217.1 s |
| Checks | 199.4 s | 23.5 s | 178.1 s |
| Userland | 80.1 s | 67.4 s | 14.2 s |
| Peak | 6.22 GiB | 8.64 GiB | -2.64 GiB |

**The bytes.** The layers, from the first pair's base and block runs and
the run at 8 jobs:

| Result | Layer bytes | SHA-256 | base, block, 8 jobs |
| --- | ---: | --- | --- |
| The modules (`zfs.ko`, `spl.ko`, what their `make install-strip` wrote) | 15,347,099 | `2220d125d9a0d839...` | the same |
| The userland | 19,408,468 | `9b1653c4fd07a3ec...` | the same |
| One Debian environment | 531,741,196 | `3b91c895c724db8c...` | the same |
| The other Debian environment | 764,522,888 | `593766bd76166199...` | the same |

Within each binary, the script's reading past 32 bytes is one for every
run: the six of the base (the uncounted one among them) and the six of the
block (the run at 8 jobs among them).

The three images: `runner.root.raw` `751c5a4cd2f3e48d...` each;
`usr/lib/modules/6.12.122+deb13-amd64/extra/zfs.ko.xz` `34ab387c265e3cc2...`
and `spl.ko.xz` `543ce67b4d1a07b5...` each, signed by the one db key; the
root's 13,122 files and links one list of digests (`1bab1108de7aa042...`).
The package `atomos-openzfs` is not kept as a file by a build, and the
image holds no list of its files (the script's reading of
`var/lib/dpkg/info/atomos-openzfs.list` found none); every file it
installed is in that root.

## Reading

- **The cause is the count, as clarity round 50 found.** With one
  processor answered, `AX_COUNT_CPUS` gives 1 and `configure` compiles
  each check after the one before; told the count `make` has, it compiles
  them at once. The checks fall from 199.4 s to 23.5 s (8.5 times), and
  at 8 jobs they take 52.0 s.
- **No byte moves.** The job count reaches no result: the modules, the
  userland, both environments and the whole image are the same at 1, 8
  and 64 jobs of the checks, and at 8 and 64 of `make`. The sandbox's view
  is untouched -- `configure` still counts one processor --, and the count
  is in no key, as `make -j`'s is not.
- **The memory is the cost.** Compiling the checks at once holds more at
  once: the scope's peak rises by a median of 2.64 GiB a pair at 64 jobs
  (0.02 to 2.68 GiB), and
  with the page cache in it the figure is an upper bound; at 8 jobs it is
  4.47 GiB. The count is the build machine's, as `make -j`'s already was:
  a machine with fewer processors compiles fewer checks at once. The one
  job server (roadmap M15.122, brief 05-recipejobs) is where the count
  and the memory a build may take become one admission.
- **The spread is the host's.** One pair (the fourth) ran its base under a
  load of up to 545 on 64 processors, and took 665.1 s; the medians and
  the pairs' differences are given, not the means, for that reason. A
  check compiled alone waits on the scheduler once for each check, so the
  base suffers a busy host more than the block does.

## Conclusion

The facility's OpenZFS recipe gives `configure` `TEST_JOBS`, the count it
gives `make`, from that one value: in these pairs, on a 64-processor build
machine shared with other work, about 3.5 minutes off a cold build of
OpenZFS's modules, with no byte of any result changed and no check
weakened. A quiet machine's figures are not measured here. What it costs
is memory at once, bounded by the same count. What remains is the count's
form: the job server's tokens rather than the build machine's processors
(05-recipejobs), and the same switch in the base line's own recipe of
OpenZFS (02-kernelsign).
