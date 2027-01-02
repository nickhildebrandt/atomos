# 0556 — The run's one job server

**Date:** 2026-12-30

**Question:** Roadmap M15.122 replaces the static count of jobs with one GNU make job server per run. The run hands each recipe's build a named pipe at `/run/jobserver` and `MAKEFLAGS=--jobserver-auth=fifo:/run/jobserver`, and no `-j`. The build still sees one processor. Three questions follow:

1. Does a cold build of examples/ci's recipes cost the same wall time and keep the same processors busy as before? Before, OpenZFS ran `make -j<available_parallelism>`.
2. Are its outputs the same bytes, before against after?
3. Are they the same bytes at one token against the machine's 64 tokens? That checks `plan.rs:27`'s premise, that a job count makes no other bytes, against the measured outputs rather than assuming it.

**Answer:** **Yes on all three.**

- **Speed.** At the machine's 64 tokens, the block's cold build took a median of 336.2 s against the base's 324.3 s over three ABBA pairs. The block was faster in two pairs and slower in one, within the shared VM's load. Both kept 2.74 and 2.78 processors busy.
- **Bytes.** The OpenZFS layers are byte for byte the same in every run: base, block, and block at one token.
- **The pool feeds the builds.** At one token the same build held 1.01 processors and took 804.7 s. At 64 tokens it held 2.74 and took 336.2 s, 2.4 times faster. So make, told no `-j` and shown one processor, ran its jobs from the pool's tokens.

---

## What was measured

- **The input** is `examples/ci`'s machine `runner`: `atomos build --recipes-only runner.atomos.yaml -v --cache <cache>`. Its recipes are OpenZFS 2.4.5's userland and its modules for Debian's 6.12.122 kernel, built by the module kit's facility in the recipe sandbox (`Sandbox::build`, the Recipe shape). Today no other recipe builds outside the base line's tests, because `line::run` has no production caller.
- **Cold:** each run's cache was seeded with a warm cache's downloads but none of its recipes or steps.
- **The two binaries:**
  - *base* is develop `188f5c33ac90`, from `git archive HEAD`, built in its own export with its own `CARGO_TARGET_DIR`. OpenZFS's make there is `make -s -C /source/zfs-2.4.5 -j64`.
  - *block* is block recipejobs' tree as staged at 13:00 CET: 36 files against the base. OpenZFS's make is `make -s -C /source/zfs-2.4.5`, which takes its jobs from the run's pool of 64 tokens.
  - The review's later changes moved the engine's own token to an eventfd and let the pool go once no recipe holds it. They do not change how a recipe's make takes tokens, so these runs stand for them.
  - Each binary ran with its own tree's programs.
- **The host:** build VM atomos-build8: 64 vCPUs, 251 GiB of memory, kernel 6.12.122+deb13-cloud-amd64, `/srv/work` on md RAID. The VM was shared with other lanes' work: its 1-minute load was 49 to 116 during the runs, and each run's load is in its row.
- **The order:** three pairs in ABBA order (base, block, block, base, base, block), then the block's binary once at one token (`ATOMOS_CI_CORES=1`, so the run's pool is the engine's own token alone).

The command, per run:

```sh
unset MAKEFLAGS CARGO_MAKEFLAGS MFLAGS CARGO_BUILD_JOBS ATOMOS_CI_CORES
timeout -k 30 6000 systemd-run --user --scope --quiet --unit=rj-<label>-<pid>.scope \
  -p MemoryAccounting=yes -p CPUAccounting=yes -- \
  [env ATOMOS_CI_CORES=1] env ATOMOS_TIMINGS=<label>-timeline.json \
  <binary> build --recipes-only runner.atomos.yaml -v --cache <cache>
```

How each number was read:

- **Wall:** around the scope.
- **Processors busy:** the scope's `cpu.stat` `usage_usec` (its last reading, taken each second), divided by the wall.
- **Load:** the mean of `/proc/loadavg`'s 1-minute figure, read each second.
- **Peak:** the scope's `memory.peak`.
- **Bytes:** each kept recipe result's payload past its 53-byte head (`tail -c +54 | sha256sum`).

The runs went on the one VM, one after another, from the root of a checkout of the block's tree. Each cache was a copy of the warm-up's, without its `recipes` and `steps`, and was removed after its run.

## The runs

| Run | Binary | Wall (s) | Processors busy | Processor (s) | Load (mean) | Peak (GiB) | Userland (s) | Modules (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| warm-up | base | 329.0 | 2.79 | 916.4 | 83.8 | 7.27 | 61.4 | 239.8 |
| p1 | base | 324.3 | 2.78 | 900.4 | 69.1 | 6.63 | 39.7 | 255.6 |
| p1 | block | 312.4 | 2.90 | 906.2 | 94.5 | 9.56 | 62.7 | 208.4 |
| p2 | block | 358.6 | 2.67 | 956.6 | 82.7 | 8.19 | 48.7 | 277.5 |
| p2 | base | 421.7 | 2.36 | 996.0 | 115.6 | 6.84 | 82.5 | 298.2 |
| p3 | base | 310.1 | 2.92 | 905.2 | 68.8 | 8.34 | 49.0 | 231.2 |
| p3 | block | 336.2 | 2.74 | 922.2 | 75.5 | 8.01 | 46.1 | 255.1 |
| one token | block | 804.7 | 1.01 | 815.4 | 80.1 | 4.67 | 221.0 | 543.5 |

The warm-up only fetched the downloads; it is not counted. "Userland" and "Modules" are the engine's own `built in` lines for the two recipes, which build at once and overlap.

**Medians of the three pairs:**
- base: 324.3 s wall, 2.78 processors busy;
- block: 336.2 s wall, 2.74 processors busy.

No pair separates them beyond the load:
- the block was faster in p1 (312.4 s against 324.3 s) and p2 (358.6 s against 421.7 s), slower in p3 (336.2 s against 310.1 s);
- the run of 421.7 s ran under the highest load (115.6).

## The bytes

| Run | Modules (bytes, SHA-256 of the payload) | Userland (bytes, SHA-256 of the payload) |
| --- | --- | --- |
| every base run | 15347100, `a1f752361e1c4a7b3e98351a3a72f4904fd5228c3587aae2e67d0c063d84dac4` | 19408469, `7848b38c9e0f761ce1aad13af4bbaa8e7273985d143f657d89d65c66d275266d` |
| every block run at 64 tokens | the same | the same |
| block at one token | the same | the same |

The two binaries key the recipes differently, because the commands differ: the base's has `-j64`. Their results are therefore kept under different keys, and the payloads are what is compared.

## What it shows

- **The wall and the busy processors are the old grant's.** Before, OpenZFS's make took 64 jobs by `-j64`. Now it takes them as tokens of the run's pool of 64, of which the engine holds one for each of the two recipes.
- **The examples' build is bound elsewhere.** About 2.8 of 64 processors are busy, as archreview-r128 measured (2.39). The time is OpenZFS's `configure`: its kernel-interface checks run at the one processor the sandbox shows, because `TEST_JOBS` counts it (zfsconfigurejobs, measurement 0547, which this base does not hold). The job server does not shorten that part; `TEST_JOBS` given the pool's count does, once both land (roadmap M15.122, what is left).
- **At one token the pool is the engine's own token alone.** The debug log says `the run's job server: its own, 1 at /tmp/.jobserver-…/jobserver`. The binary measured made its pool in the process's temporary directory. Since the coordinator's note of 2026-12-30 21:35 the block makes it in the engine's work directory instead, in a directory of its own beside the sandboxes' and held as theirs are; either way it outlives every sandbox that builds on it, and the place changes no token and no command line.
  - The two recipes then build one after the other: the second waits for the first's token. Userland took 221.0 s and the modules 543.5 s, together 764.5 s of the 804.7 s.
  - Each make runs one job, so the scope held 1.01 processors.
  - At 64 tokens the same two builds overlap, and their makes take further jobs as tokens come: 2.7 to 2.9 processors and 2.4 times less wall.
  - The processor time is lower at one token (815.4 s against 906 to 957 s), as a serial build's is.
- **Not measured here, and why:**
  - **The meson and cargo recipes' bytes at one token and at N, and Mesa's speed.** No such recipe builds outside the base line's tests: `line::run` has no production caller.
  - **meson's ninja in the sandbox.** The build environment's ninja is 1.12.1, which takes no tokens. The line's ninja 1.13.2 was measured outside the sandbox (below).

## ninja 1.13.2 and a meson recipe, outside the sandbox

Added 2026-12-30 (the block's fix round 1). The coordinator's ruling of 16:50 made ninja 1.13.2 a recipe of the line and a `run` input of every meson recipe. Two questions:

1. Does the release the recipe pins join a GNU make job server by its named pipe, at one processor?
2. Does a meson recipe of the line give the same bytes at one token and at N, built by it?

**Answer: yes to both, outside the sandbox.**

- **The source.** On atomos-build21, Debian's `ninja-build_1.13.2.orig.tar.gz` was 292385 bytes with SHA-256 `974d6b2f4eeefa25625d34da3cb36bdcebe7fbce40f4c16ac0835fd1c0cbae17`, the coordinator's pin. Its pax header names commit `3441b633c2fe2c494e958780ba0f4227b1327634`, and every member is of 2025-11-20T16:26:20Z (atomos-build18).
- **The build.** The host's CMake 3.31.6 built it with `-DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF`, and `ninja --version` printed `1.13.2`.
- **The jobs, at one processor** (`taskset -c 0`). Each build was a ring of `k` jobs: job `i` writes to the named pipe `p_i` and reads `p_{i-1}`. ninja counts a job done only once its output pipe closes, so a ring of three or more ends only if at least three of its jobs run at once. Each command was held to 20 s and the run to 60 s.
  - With no job server, a ring of 3 did not end (exit 124). ninja's own count at one processor is 2 (`GuessParallelism`, `src/ninja.cc:254-264`).
  - Told `--jobserver-auth=fifo:<pool>` in `MAKEFLAGS`, rings of 4 and 5 on a pool of 4 and a ring of 8 on a pool of 8 all ended (exit 0). Each run's log says `ninja: Jobserver mode detected: --jobserver-auth=fifo:<pool>`.
  - So it ran more jobs at once than it counts for itself, on the pool's tokens. That the number never exceeded the pool was not measured.
- **The bytes.** libdrm 2.4.134 was fetched and held to its recipe's size and SHA-256. It was built by the host's meson 1.7.0 and this ninja (`NINJA=`), using its recipe's switches with the plan's release and `auto_features=disabled`, on processors 0 to 7. It was built three times, at one token, at eight and at one again:
  - each installed the same 28 files, with the manifest of their SHA-256s `4f7ed90d018f9104b64ef407694f06b0741309706ada36349257eb2e8ad699a0`;
  - the compile took 3.0 s, 1.3 s and 2.7 s.

**Not measured, and why.** These builds ran outside the recipe sandbox, by the host's compiler. The sandbox's half of this measurement, and a meson build there, need a ninja of 1.13 or later inside the sandbox. The build hosts carry Debian's 1.12.1, and the line's own build of ninja runs in no test, because `line::run` has no caller but its tests. No tool is added to the build hosts for it: the test lays the line's own ninja and comes with the line's first production run (roadmap M24.105, after M24.4; the coordinator, 2026-12-30 21:35), and until then this section is the evidence that stands.

## Conclusion

M15.122's job server replaces the static count without cost: the wall and busy processors match the old grant's, and the bytes are the same. It feeds a recipe's make jobs by tokens alone, with no `-j` and with the sandbox still showing one processor. The bytes at one token and at 64 are the same, so on this recipe the count of jobs makes no other bytes, as `plan.rs:27` assumes.

The examples' build stays bound by OpenZFS's configure, which counts the one processor the sandbox shows. That waits for `TEST_JOBS` to take the pool's count (zfsconfigurejobs and M15.122's rest). The line's ninja 1.13.2 takes its jobs from a pool by its named pipe, and libdrm's bytes are the same at one token and at eight, built outside the sandbox. A tool that asks no job server waits for its plan's fixed `parallelism: <n>` (roadmap M15.122, a block of its own).
