# 0457 -- Build tuning: Mesa's ACO and elfutils' libdw under their release configurations

**Date:** 2026-12-27; run 4 2026-12-28
**Question:** Mesa and elfutils are built as their projects release them,
with atomos's common part on top (measurement 0449, roadmap M24.55). A
recipe departs from that only on a measurement whose rule was fixed before
measuring: a speed departure needs the recipe's benchmark to fall in
processor time by 3 % or more. Two departures are possible:
- **Mesa** (the study basebuildplan's row 22: "ACO-only compile time,
  GLmark2"): `-O2` in place of its release's `-O3`. Does AMD's shader
  compiler, ACO, compile faster under it?
- **elfutils** (no row of the study names one): `-O3` in place of its
  release's `-O2`. Does libdw read DWARF faster under it?

**Answer:** **No departure is taken.**
- **Mesa:** its release, `-O3`, compiles the same shaders with 1.6 to
  1.7 % fewer instructions than `-O2`. Processor time sees no difference
  (x0.993 [0.956, 1.023] in run 2, x0.999 [0.959, 1.039] in run 3,
  x1.008 [0.987, 1.032] in run 4).
- **elfutils:** `-O3` executes 0.12 % fewer instructions by GCC (runs 1 to
  3) and 0.27 % fewer by Clang (run 4). Its processor time leans faster by
  GCC, x0.955, x0.964 and x0.974, and not by Clang, x0.996. The intervals
  of runs 2 to 4 hold 1, and their A/A twins move by x0.984, x1.004 and
  x1.022 within ±6 to 11 %. So the build VMs do not resolve a 3 % gain,
  and nothing departs.
- **Run 4 builds elfutils as its recipe now plans it** (D-20261227-1936,
  the coordinator's ruling of 2026-12-28,
  [measurement 0468](0468-elfutils-0-197-under-the-strict-flex-arrays-levels-and-its-exprlocs-test-under-the-profile.md)):
  by Clang, `-fstrict-flex-arrays=2`, with `--gc-sections`. Run 3 built
  it as the recipe planned it on 2026-12-27, by GCC without
  `--gc-sections`; runs 1 and 2 by GCC without the flag.
- **Mesa's GLmark2 half** of row 22 needs a GPU. It is the test laptop's,
  handed to QA below.

## What was measured

**The builds.** Builds 16 and 17 are lab only: every recipe's plan run
in a Debian 13 build root, build 16 on atomos-build19 and build 17 on
atomos-build14, 2026-12-27.
- Toolchain: the official Clang 23.1.8. There is no Rust compiler in the
  root.
- Mesa 26.3.3 at its release configuration, `--buildtype=release`, is
  `optimization=3` and `b_ndebug=if-release`, so `NDEBUG` is defined. It
  is installed at `/ours`.
- Its `-O2` arm differs from the release in the optimisation level alone:
  `-Doptimization=2 -Ddebug=false -Db_ndebug=true`. It is installed at
  `/ours-o2`.
- elfutils 0.197 is built by GCC 14.2 in runs 1 to 3 and by the official
  Clang 23.1.8 in run 4. Its release flags are `-O2` (`/elf-o2`), and its
  `-O3` arm is `/elf-o3`.
  - In runs 1 and 2 both are built without `-fstrict-flex-arrays=3`, which
    its release does not build under; the owner's question flex-1 held
    that flag then.
  - In run 3 both are built as its recipe planned them on 2026-12-27:
    `-fstrict-flex-arrays=2` in level 3's place and no `--gc-sections`
    (measurement 0468).
  - In run 4 both are built as its recipe now plans them: by Clang,
    `-fstrict-flex-arrays=2` in level 3's place, with `--gc-sections`.
- Apart from the arm's flags, each arm takes the line's common part with
  x86-64-v3.

**Mesa: ACO's compile time.** radv compiles ten compute shaders with
`vkCreateComputePipelines`. The shaders are GLSL turned into SPIR-V by
glslang: reduce, scan, matmul, bitonic, blur, histogram, n-body, FFT,
ray-marching and particles.
- The VMs have no GPU. radv therefore runs over Mesa's own AMDGPU
  drm-shim as a Radeon RX 7900 XTX: `AMDGPU_GPU_ID=navi31`, from a
  separate lab build `-Dtools=drm-shim` that ships nothing. Mesa 26.3
  removed radv's null winsys (`src/amd/common/ac_gpu_info.c:224-231`),
  and with it the former `RADV_FORCE_FAMILY` way.
- The shader cache is off (`RADV_DEBUG=nocache`,
  `MESA_SHADER_CACHE_DISABLE=true`).
- The probe measures its own processor time around the compile call alone
  (`acocompile.c`). One sample is five rounds of the ten shaders.
- Instructions are counted with callgrind, toggled on
  `vkCreateComputePipelines`.

**elfutils: libdw reading DWARF.** The command is `eu-readelf -w` of the
build's own `libEGL_mesa.so.0.0.0` (3.4 MB, 0.87 MB of `.debug_info`),
timed by the shell's `time` (user and system).
- Both arms print the same bytes: the MD5 of the output is equal.
- Instructions are counted with callgrind over the whole run.

**The statistic** is the bench's own: `atomos-statistics`' `compared`.
It gives the Hodges-Lehmann factor of b over a with its interval at 99 %.
A lab program calls it over the runs' rows. 30 rounds were run, with the
arms interleaved. Each round of the second run also ran the kept arm a
second time, which gives the A/A twin, case `*-aa`; the twin swaps places
with the first run every other round.

**The machines** are the build VMs: AMD EPYC 9V45, 64 vCPUs, 251 GiB,
kernel 6.12.122, valgrind 3.24.0.
- Run 1 was on atomos-build13, at the build's release configuration with
  NVK and zink still in. Its load was 0.52 a core at the start, 3.19 at the
  end, and 3.7 during its timing (`uptime`). Run 1 timed elfutils alone:
  radv found no device by the removed `RADV_FORCE_FAMILY`.
- Run 2 was on atomos-build19. Its load was 4.75 a core at the start and
  1.22 at the end.
- Run 3 was on atomos-build14, build 17 at elfutils' flags of that day.
  Its load was 0.30 a core at the start and 1.27 at the end.
- Run 4 was on atomos-build3, build 20 (2026-12-28), elfutils by Clang as
  now planned and no project's suite built. Its load was 2.32 a core at
  the start and 0.37 at the end.

Performance counters are not exposed on these VMs, hence valgrind
(measurement 0449, "The machines").

## Mesa: -O2 against its release's -O3

| Run | Case | b/a | 99 % interval |
| --- | --- | --- | --- |
| 2 | ACO compile, b = `-O2`, a = the release | x0.9926 | [0.9556, 1.0228] |
| 2 | A/A, the release twice | x0.9840 | [0.9439, 1.0130] |
| 3 | ACO compile, b = `-O2`, a = the release | x0.9993 | [0.9594, 1.0391] |
| 3 | A/A, the release twice | x0.9912 | [0.9557, 1.0270] |
| 4 | ACO compile, b = `-O2`, a = the release | x1.0083 | [0.9872, 1.0316] |
| 4 | A/A, the release twice | x1.0102 | [0.9866, 1.0453] |

| | The release (`-O3`) | `-O2` |
| --- | --- | --- |
| Instructions in `vkCreateComputePipelines`, run 2 | 169,782,184 | 172,579,342 (+1.6 %) |
| Instructions in `vkCreateComputePipelines`, run 3 | 169,725,779 | 172,632,726 (+1.7 %) |
| Instructions in `vkCreateComputePipelines`, run 4 | 169,763,960 | 172,701,303 (+1.7 %) |
| `libvulkan_radeon.so`'s `.text` | 7,266,718 bytes | 6,502,814 bytes (-10.5 %) |
| The file, with its debug information | 98,483,000 bytes | 95,450,440 bytes |

**Mesa keeps its release.** `-O2` compiles no faster: its interval holds
1, and it takes 1.6 % more instructions. Its smaller code is no size
departure either, because the rule's size departure is `-Os`, taken only
when the image shrinks by 5 % or more at no measured speed loss.

**GLmark2**, the row's second measurement, needs a GPU. It is the test
laptop's, which is QA's. Handed over: the same two builds, the release
and `-O2`, with `glmark2-es2-wayland` in the laptop's session. Each arm
runs by its own `__EGL_VENDOR_LIBRARY_FILENAMES` and `LD_LIBRARY_PATH`,
interleaved, and the bench's statistic judges them once 05-benchcommand
gives the bench a program's command.

## elfutils: -O3 against its release's -O2

| Run | Machine | Case | b/a | 99 % interval |
| --- | --- | --- | --- | --- |
| 1 | build13 | `eu-readelf -w`, b = `-O3`, a = the release | x0.9553 | [0.9289, 0.9861] |
| 2 | build19 | `eu-readelf -w`, b = `-O3`, a = the release | x0.9641 | [0.9102, 1.0242] |
| 2 | build19 | A/A, the release twice | x0.9838 | [0.9237, 1.0447] |
| 3 | build14 | `eu-readelf -w`, b = `-O3`, a = the release | x0.9737 | [0.9227, 1.0244] |
| 3 | build14 | A/A, the release twice | x1.0041 | [0.9542, 1.0617] |
| 4 | build3 | `eu-readelf -w` by Clang, b = `-O3`, a = the release | x0.9957 | [0.9546, 1.0504] |
| 4 | build3 | A/A, the release twice | x1.0217 | [0.9757, 1.1096] |

| | The release (`-O2`) | `-O3` |
| --- | --- | --- |
| Instructions, run 1 | 129,282,371,073 | 129,123,277,589 (-0.12 %) |
| Instructions, run 2 | 127,481,896,052 | 127,322,789,167 (-0.12 %) |
| Instructions, run 3 | 127,481,901,377 | 127,322,866,143 (-0.12 %) |
| Instructions, run 4 (Clang) | 127,057,131,223 | 126,710,653,166 (-0.27 %) |
| `libdw.so.1`, run 2 | 4,712,792 bytes | 4,991,760 bytes (+5.9 %) |
| `libdw.so.1`, run 3 (no `--gc-sections`) | 4,735,824 bytes | 5,014,840 bytes (+5.9 %) |
| `libdw.so.1`, run 4 (Clang, `--gc-sections`) | 4,069,640 bytes | 4,095,880 bytes (+0.6 %) |

**elfutils keeps its release.**
- The instructions settle what the code does: 0.12 % fewer under `-O3`
  by GCC, 0.27 % by Clang.
- The processor time is not settled:
  - Run 1 has no twin, and its interval lies 1.4 to 7.1 % below 1, not
    beyond 3 %.
  - The intervals of runs 2, 3 and 4 hold 1; run 4's leans to no gain
    at all, x0.996.
  - Their own twins move 1.6 %, 0.4 % and 2.2 %, with intervals of ±6 to
    11 %.
- The level of `-fstrict-flex-arrays` and the section collection do not
  move it: run 3's instructions differ from run 2's by under 0.0001 %.
- A 3 % question is answered on the build VMs by instructions retired
  (measurement 0449). Where a measurement cannot resolve the effect,
  nothing departs. An idle machine may still be asked, by the same
  05-benchcommand rerun on the test laptop that carries PCRE2's.

## What loading the build costs

Build 16, the one measured here, has no NVK and no zink. Its loading is
measured as in [the recipes](../build/recipes.md), "What loading it costs".
The figures there are this run's.

## Raw data

In [`0457-build-tuning-mesa-s-aco-and-elfutils-under-their-release-configurations/`](0457-build-tuning-mesa-s-aco-and-elfutils-under-their-release-configurations/):
- every timed row, `run1-build13.tsv`, `run2-build19.tsv`,
  `run3-build14.tsv` and `run4-build3.tsv`;
- each run's whole output, `run1-build13.txt`, `run2-build19.txt`,
  `run3-build14.txt` and `run4-build3.txt`;
- every program and script as it ran, in [`method.md`](0457-build-tuning-mesa-s-aco-and-elfutils-under-their-release-configurations/method.md).
