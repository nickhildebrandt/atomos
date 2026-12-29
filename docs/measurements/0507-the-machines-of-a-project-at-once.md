# 0507 — The machines of a project at once

**Date:** 2026-12-28
**Question:** `atomos build` and `atomos test` build every machine of a
project at once, one run's list deciding which step of which machine runs
next (roadmap M15.50 and M15.79), where before they built one machine after
another. CONTRIBUTING §13 lets parallelism in only where a measurement shows
that it pays. Does it pay for the office example, cold and warm, and does
counting each machine's tree and each step's memory against the machine's
memory -- the measure being what a step held when it last ran, its control
group's `memory.peak`, page cache included -- take the gain away?
**Answer:** **Warm, 5.80 s to 4.26 s (×0.727, 99 % interval 0.678 to
0.800: faster). Cold, 142.9 s to 113.8 s by the medians (×0.773), which
the bench calls undecided at 99 % (interval 0.498 to 1.393)**: the first
round of each version ran beside a load of 48 to 56 busy threads (221 s
and 199 s); in the five rounds after it, every round at once (105.0 to
121.3 s) was faster than every round one after another (140.1 to 146.9 s).
The processor time is the same (950 s and 944 s cold), and both images are
byte for byte the same size as before. The memory took nothing away here:
the two trees hold 520 and 615 MB, the machine 251 GiB, and the bench's
builds record no `memory.peak` (they run without a control group the
service manager delegated), so each step was counted at its declared room.

---

## Input

The example project `examples/office` (two machines, `gw01` and `files`),
each version building its own copy, by `cargo xtask bench`:

- the version before: develop `3b033c2131a`, cloned beside the block
  sharing its objects, its programs built by its own
  `cargo xtask release programs` into its own target;
- the candidate: the same commit with block actiongraph's change (fix
  round 1) staged on it, its programs built the same way.

The bench's archive held still (its proxy on the loopback,
[the CI's documentation](../ci.md), "The archive held still"): 368 files
fetched from Debian's archive once, 608 answers given from what it kept.

## Hardware

atomos-build7, an Azure Standard_D64ads_v7 Spot VM: AMD EPYC 9V45, 64
processors, 251 GiB, the work on four NVMe disks in RAID 0 (XFS); Debian 13,
kernel `6.12.122+deb13-cloud-amd64`.
The load the runs shared it with is in the table below, as the bench read it
for each run.

## Command lines

In the block's checkout on the VM, `B` the version before's clone:

```sh
(cd "$B" && CARGO_TARGET_DIR="$B/target" cargo xtask release programs)
cargo xtask release programs
cargo xtask bench --before "$B" --candidate . \
    --into /srv/work/bench/actiongraph-fix1b \
    --scenario office-cold --scenario office-warm
```

Six cold rounds and twelve warm rounds a version (the defaults), the
versions taking turns going first.

## Raw numbers

`runs.tsv` as the bench wrote it (wall and processor seconds; the threads
the machine's other work kept busy; the load average at the run's start):

| Scenario | Version | Round | Wall s | CPU s | Other threads | Load at start |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| office-cold | before | 0 | 221.251 | 967.73 | 55.84 | 69.64 |
| office-cold | candidate | 0 | 198.931 | 1154.67 | 48.27 | 144.86 |
| office-cold | candidate | 1 | 121.306 | 1059.24 | 9.95 | 78.64 |
| office-cold | before | 1 | 142.765 | 947.17 | 3.82 | 23.30 |
| office-cold | before | 2 | 142.290 | 931.66 | 5.18 | 16.50 |
| office-cold | candidate | 2 | 117.305 | 953.23 | 17.27 | 14.89 |
| office-cold | candidate | 3 | 110.222 | 933.98 | 8.35 | 33.30 |
| office-cold | before | 3 | 143.080 | 953.51 | 4.25 | 16.85 |
| office-cold | before | 4 | 146.866 | 963.86 | 3.84 | 11.37 |
| office-cold | candidate | 4 | 106.155 | 918.25 | 1.41 | 7.59 |
| office-cold | candidate | 5 | 104.965 | 923.67 | 3.28 | 10.74 |
| office-cold | before | 5 | 140.112 | 939.65 | 2.33 | 13.47 |
| office-warm | before | 0 | 6.050 | 14.68 | 2.17 | 14.99 |
| office-warm | candidate | 0 | 3.929 | 15.02 | 2.12 | 18.76 |
| office-warm | candidate | 1 | 3.935 | 14.93 | 2.25 | 17.49 |
| office-warm | before | 1 | 5.776 | 14.58 | 2.13 | 16.33 |
| office-warm | before | 2 | 5.791 | 14.80 | 2.12 | 14.36 |
| office-warm | candidate | 2 | 4.490 | 18.53 | 2.33 | 13.53 |
| office-warm | candidate | 3 | 5.254 | 15.78 | 2.73 | 12.85 |
| office-warm | before | 3 | 5.737 | 14.79 | 2.21 | 11.33 |
| office-warm | before | 4 | 5.699 | 14.52 | 2.18 | 10.67 |
| office-warm | candidate | 4 | 5.168 | 16.15 | 2.66 | 10.05 |
| office-warm | candidate | 5 | 4.019 | 15.05 | 2.32 | 8.97 |
| office-warm | before | 5 | 5.764 | 14.77 | 2.31 | 8.49 |
| office-warm | before | 6 | 5.792 | 14.74 | 2.30 | 8.05 |
| office-warm | candidate | 6 | 3.925 | 14.45 | 2.35 | 7.97 |
| office-warm | candidate | 7 | 4.247 | 15.48 | 14.28 | 7.57 |
| office-warm | before | 7 | 5.862 | 14.98 | 4.34 | 8.32 |
| office-warm | before | 8 | 5.814 | 14.70 | 2.47 | 8.62 |
| office-warm | candidate | 8 | 4.362 | 14.88 | 4.90 | 8.17 |
| office-warm | candidate | 9 | 4.275 | 15.91 | 2.35 | 7.83 |
| office-warm | before | 9 | 6.135 | 15.01 | 2.12 | 7.45 |
| office-warm | before | 10 | 6.055 | 14.51 | 2.14 | 6.92 |
| office-warm | candidate | 10 | 4.618 | 15.35 | 2.75 | 6.85 |
| office-warm | candidate | 11 | 4.030 | 15.01 | 2.30 | 6.26 |
| office-warm | before | 11 | 5.955 | 14.64 | 2.16 | 6.00 |

The bench's verdicts (`verdicts.tsv`, 99 %):

| Scenario | Measure | Before | Candidate | Factor | Interval | Verdict |
| --- | --- | ---: | ---: | ---: | --- | --- |
| office-cold | wall | 142.922 s | 113.763 s | 0.7733 | 0.4982 to 1.3934 | undecided |
| office-cold | cpu | 950.340 s | 943.605 s | 0.9927 | 0.9545 to 1.2191 | undecided |
| office-cold | bytes of `files` | 317,422,816 | 317,422,816 | 1.0000 | | same |
| office-cold | bytes of `gw01` | 349,634,272 | 349,634,272 | 1.0000 | | same |
| office-warm | wall | 5.803 s | 4.261 s | 0.7269 | 0.6777 to 0.7995 | faster |
| office-warm | cpu | 14.720 s | 15.200 s | 1.0344 | 1.0095 to 1.0867 | same |

What each machine's record says its tree held (`tree_bytes`) and the most
memory a step of it was recorded to hold:

| Machine | `tree_bytes` | Most `memory_peak_bytes` of a step |
| --- | ---: | --- |
| `files` | 519,872,628 | none recorded |
| `gw01` | 615,338,851 | none recorded |

The first bench run of the candidate (on atomos-build19, the same command)
failed every measured run: each machine's build wrote the project's lock
list back whole, as it had read it when both began, so the last to end took
the other's packages away, and `files` built with `--locked` was refused
("not as locked"). That was mended before this run -- each machine puts its
own image into the lock list as it is when its build ends, one at a time
(REQ-BUILD-744) -- and is why the run above is the second.

## Conclusion

- Building the machines at once pays for the office example warm (a
  quarter of the wall time) and, by every quiet round, cold (a fifth); it
  costs no processor time and changes no image. The cold verdict is to be
  taken again on a machine without the first round's load; the bench's own
  shift row is not set by this document.
- Counting the memory took nothing of the gain on this machine, and could
  not have: nothing was recorded of the steps' memory, and two trees of
  about 0.6 GB are far below 251 GiB. On a machine where the steps' peaks
  are recorded (a build in a control group the service manager delegated),
  `memory.peak` counts the page cache the step's programs read and wrote
  through, which the kernel drops before it refuses anything; there the
  measure that holds what a step needs is `memory.peak` less the file pages
  the group held (`memory.stat`'s `file`), and the run would admit by it.
  Whether `memory.peak` takes the gain away on a small machine is not
  measured here.
