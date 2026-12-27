# 0439 -- the judgement over a full image's claims

**Date:** 2026-12-26
**Question:** The research behind decision 0276 timed its prototype's
judgement over 76 judgements (3.8 ms) and left a full image's claims --
tens of thousands of claims on paths -- unmeasured (conflictdetect report
§3.7). How long does `atomos_composition::judge` (roadmap M3.167) take over
the claims of an image the size of the office gateway's root, and does its
index of candidates keep it from judging every pair?
**Answer:** 27.0 ms (median of 21 runs; least 26.5 ms, most 44.1 ms) for
21,896 claims and the 21 findings they must give, on a shared build VM.
The index hands the judgement about 236,000 candidate pairs of the 239.7
million an image's claims make two by two -- about one in a thousand --
almost all of them the kernel parameters and sockets, which it takes two by
two within their namespaces.

---

## Input and hardware

- **Hardware:** the build VM atomos-build3 (Azure), AMD EPYC 9V45, 64
  vCPUs (one socket, two threads a core), the run's memory bound 239 GiB;
  shared with other lanes' runs -- load per core 2.29 when the run began.
  The kernel's version was not read for this run.
- **Input:** the claims `a_full_image` builds in
  `crates/atomos-composition/tests/judgement.rs`, 21,896 of them: 18,701
  paths of atomos's -- the office gateway's root as built, measurement
  0019's count -- below 900 packages' directories of seven parts each;
  2,000 copies of the person's, every hundredth on a path atomos holds and
  every two-hundredth taking it over; 20 mounts and the kernel's five
  filesystems; 600 kernel parameters of atomos's, 50 of them set again by
  the person at a later rank; 200 sockets of atomos's programs and 20 of
  the person's services, each on a port of its own; 300 accounts as
  contributions. Synthetic in its paths and names, real in its sizes: no
  producer writes an image's claims yet (M3.166, M3.164), so no built
  image's could be read.
- **What the answer depends on:** the number of claims that share a path
  text or lie below a claimed subtree (the index takes each such group two
  by two), the number of kernel parameters and sockets (taken two by two
  within their namespaces), and the number of findings.

## Command line

Through `vm-run.sh <worktree> -- <command>`, which synced the worktree to
the VM as it does for every run:

```
cargo test --locked --release -p atomos-composition --test judgement -- \
    --ignored the_judgement_of_a_full_image_s_claims_is_measured --nocapture
```

The test asserts the findings the image must give (21: the 20 copies on
atomos's paths, each its own root cause, and the 50 parameters set again
as one) and prints the median, least and most time of 21 runs of `judge`.

## Raw readings

The release build of the test, run once (2026-12-26 21:12, the worktree
of block conflictalgebra as staged after its review's fixes):

```
vm: atomos-build3 (load/core 2.29, promised/core 3.00, warm)
    Finished `release` profile [optimized] target(s) in 24.76s
claims 21896, findings 21, median 27.012642ms, least 26.513095ms, most 44.055195ms of 21 runs
test the_judgement_of_a_full_image_s_claims_is_measured ... ok
```

The test prints the median, least and most of its 21 runs, not each run.

## Interpretation

- The candidate pairs, counted from the input: the 650 kernel parameters
  (600 of atomos's, 50 of the person's) are taken two by two, 210,925
  pairs; the 220 sockets 24,090; the paths only within one text or below a
  claimed subtree -- the 20 copies on atomos's paths and the mounts' and
  kernel filesystems' empty subtrees -- a few dozen. About 236,000 in all,
  against 239.7 million for every pair of 21,896 claims.
- So the time is the parameters' and sockets' pairwise share, not the
  paths'. Paths grow the index's build, an ordered map of path texts, a
  little faster than their number; kernel parameters and sockets grow
  their share by the square of theirs -- ten times the parameters, a
  hundred times their pairs. Were an image's parameters ever thousands,
  grouping them by their keys' first fixed components is the next step,
  measured again by this test.
- 27 ms is small beside what a build of an image takes, so the judgement
  can run on every build and every `validate` without a cache of its own.
- The spread (most 44 ms against a median of 27 ms) is the shared VM's:
  other lanes ran beside it. A quiet VM would only lower the figures.
