# 0443 -- Which memory gets huge pages: what a program asks for, nothing by chance

**Date:** 2026-12-29 · **Status:** accepted; the study hugepages' draft,
built by the block hugepageswire on the coordinator's brief (cleared
2026-12-29), which answered the study's question hp-1: one setting on
every image, no difference between machines ("no server/desktop
distinction") · **Stands beside:** [0300](0300-the-exit-from-debian.md)
(the base line's kernel, Linux 7.3), [0148](0148-k3s-the-cluster-of-a-site.md)
(no hugetlb on a cluster's members), the decision on virtualization of
2026-12-06 (k3s with KubeVirt) · **Measurement:**
[0535](../measurements/0535-which-memory-transparent-huge-pages-back.md) ·
**Roadmap:** M22.746 (this record's block), M22.429 (its half on
`PR_SET_THP_DISABLE` moot), M22.32 (the compositor's own setting gone),
M22.424 (its huge pages in the idle compositor answered) ·
**Requirement:** REQ-MODULE-257

## Context

Debian's kernel, and Linux by default, back any anonymous memory with
2 MiB pages where a region allows (`always`). Which memory of a program
that is depends on the boot: on the desktop test's machine 20 to 28 MiB of
the session's heaps, a different set each run; once 4 MiB of PipeWire's,
past the session's budget (foldtrainx and develop's round 11, 2026-12-29).
No measured workload an atomos image runs is faster for it (measurement
0535: pgbench, k3s, Speedometer 3, a crate build's wall time, the apps'
starts). Programs that gain from huge pages ask for them: QEMU advises
every guest's memory itself (since 2012), and a guest without them built
7 to 10 % slower and served a median 16 % fewer transactions (measurement
0535), and an atomos guest's memory cleared 2.5 to 10.5 times slower
(routedheadroom).

## Decision

1. Every atomos image boots with `transparent_hugepage=madvise`: anonymous
   memory is in huge pages only where its program advised it
   (`MADV_HUGEPAGE`) or collapsed it (`MADV_COLLAPSE`). One word of the
   kernel's command line, in the `memory` module's list
   (`MEMORY_COMMAND_LINE`, written right after `KERNEL_COMMAND_LINE`'s
   hardening), signed in the UKI, in force before the first process, the
   same on every image and on every kernel atomos boots. Never a write to
   `/sys/kernel/mm/transparent_hugepage/enabled` at boot, which would leave
   every process started before it the pages it had by then; never the
   kernel's built-in default (`TRANSPARENT_HUGEPAGE_MADVISE`) beside the
   word, which would say it twice.
2. Nothing else of the kernel's huge-page settings is set: defrag `madvise`
   (only an advised region waits for compaction), khugepaged's
   `max_ptes_none` 511 (an advised region is collapsed whole), every size
   below 2 MiB `never`, shmem `never`: the kernel's own defaults, written
   out in the module's page so that a reader need not look them up.
3. A program that gains from huge pages asks for them itself. Today: QEMU
   (every guest, KubeVirt's included). None other on an image asks, and
   none needs to: a setting per program (an allocator's `thp`, glibc's
   `glibc.malloc.hugetlb`) is added only with a measured gain in the
   program's own time, recorded beside it.
4. A process keeps itself off huge pages no longer by itself: under (1)
   nothing it does not advise is in one. The compositor's
   `PR_SET_THP_DISABLE` goes, with `atomos_syscall`'s wrapper of it.
5. The claim `memory:huge_pages_asked` on every machine: the running kernel
   brackets `madvise` in `/sys/kernel/mm/transparent_hugepage/enabled`
   (level 2, the setting adopted). Its breaker writes `always` there and
   its mend `madvise`. What the setting does on a machine -- no process's
   memory in a huge page it did not ask for -- is held by the desktop
   test's reading of every process's `AnonHugePages`, 0 for every process
   of the desktop machine, where nothing asks. The other side -- QEMU's
   guest memory in huge pages, advised -- is QEMU's own (`ram_block_add`
   advises every RAM block) and was read in measurement 0535 (1 GiB of
   1 GiB under `madvise`); no test machine runs a guest of its own to read
   it again. A server's and a member's processes are held by the claim
   alone: nothing there asks either (measurement 0535's k3s member, 0 in
   huge pages under `madvise`).
6. Memory budgets count what they counted -- the proportional set size,
   and the machine's held memory including what the zones' watermarks keep
   free -- and say the setting they hold under (`madvise`, and
   `min_free_kbytes` as the kernel raises it for khugepaged).

## Alternatives

- `always` (Debian's): memory by chance, no measured gain.
- `always` with `max_ptes_none` 0: stops most collapses, not the
  fault-time huge pages; the session still held 20 to 22 MiB in them.
- 64 KiB folios: no measured gain on x86 (user time equal; kernel time in
  faults -40 %, as 2 MiB pages give), more memory, the worst fault tail
  under fragmentation (p99 4.6 ms, max 16.3 ms, twice the compaction).
- `never` on every image: guests lose their huge pages (builds 7 to 10 %
  slower, pgbench -16 %, clearing 2.5 to 10.5 times slower), and
  KubeVirt's guests on members can have no hugetlb pages either (0148).
- `never` where no guest runs, `madvise` on members: a difference between
  machines the owner's "no server/desktop distinction" does not make (the
  study's question hp-1, answered by the brief hugepageswire).
- Per-program opt-outs (`PR_SET_THP_DISABLE` in each program that draws in
  software, as appsondemand began): each program would carry the kernel's
  policy; one word decides it for all.
- A claim reading every process's `smaps` for mappings in huge pages
  without `hg`: `MADV_COLLAPSE`, which (1) allows, collapses a region
  without setting `hg` on it, so the reading would refuse what the decision
  grants; the kernel enforces the rule itself once the mode is `madvise`,
  and the desktop test reads its effect.

## Consequences

- None of the idle desktop's memory is in huge pages, in every run, where
  20 to 28 MiB of its processes' was under `always`, a different set each
  boot. The machine's held memory falls less: the built image's five runs
  held 586.1 to 605.1 MiB, the median 598.1, against `always`'s 600.1 to
  624.3, the median 608.6 (measurement 0535) -- the larger part of what it
  holds for huge pages is the zones' watermarks, 229 MiB, which this
  decision leaves raised and the block's second part addresses. A k3s
  member's 374 MB of huge pages go, 15 MB of its PSS with them; a
  build's peak 93 MB.
- The person's other processes still hold 38.5 to 38.9 MiB of their 40
  MiB budget: that row's measurement (31.6 MiB) is stale by the programs
  added since, and huge pages were only the last 2 MiB of the red; the
  row's restatement is its owner's (M22.322), its bound not raised.
- What the zones keep free stays raised while khugepaged runs for advised
  regions: 229 MiB on the test's 3 GiB machine against 42 MiB under
  `never` -- what the kernel holds back for QEMU's guests' huge pages on
  every image. Whether a reserve set back to the kernel's own rule keeps
  both gains is the block hugepageswire's second part.
- No speed is lost on anything measured; a build's kernel time in faults
  rises by about 40 % (14 to 24 s of 135 s wall, the wall unchanged).
