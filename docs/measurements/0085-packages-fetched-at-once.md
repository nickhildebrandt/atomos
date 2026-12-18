# 0085 — Packages fetched at once

**Date:** 2026-12-12
**Question:** The build fetches each package step's `.deb` files for apt
([the packages](../build/packages.md)). Until now one after another, over
one kept connection. How should they be fetched -- how many at once, in what
order -- and what does a package step, and a build, gain?
**Answer:** **On this line, fetching is bounded by the line, not by waiting:
the gain is in the order, not in the number of connections.** Everything at
once over eight connections, or over four, was *slower* than one after
another (6.0 to 7.7 s against 4.7 s): the kernel's 108 MB, fetched beside
the small packages, shared the line with them and, over a kept connection
that had done so, never had the whole line again. The large packages first,
each alone over a connection of its own, then the small ones four at once,
is the fastest order measured, and with the step's `autoclean` gone the
cold build of `examples/ci` took **55.2 s instead of 57.6 s**.

**Superseded 2026-12-17** by [measurement 0100](0100-one-fetch-scheduler.md):
the order this record chose -- each large package alone over a fresh
connection, then the rest four at once, step by step -- went with the one
fetch scheduler (PF-3), which asks for every step's packages ahead, gives
a host sixteen connections and fewer only where it refuses or loses
transfers, and fetches a large file in ranges.
What this record measured of a kept connection that shared the line stands.

---

## Input and hardware

- `examples/ci`, machine `runner`, built with `--cache` in a directory of
  its own, `-y -v`; before every run the step results and the package cache
  were emptied (`rm -rf cache/steps cache/packages`), so every step ran and
  every package was fetched: 92 packages, 153.4 MiB, the largest
  `linux-image-6.12.121+deb13-amd64` at 108.8 MB, then `intel-microcode` at
  13.1 MB and `console-setup-linux` at 6.2 MB.
- Before: `atomos` at `61232fdb`, release build. After: the same with the
  pool, release build.
- AMD Ryzen 7 PRO 8700G (16 threads), 60 GiB, NVMe, Linux
  6.12.121+deb13-amd64; deb.debian.org over the reference machine's home
  line. Nothing else used the line during the runs below.

## What a step spent fetching

From the first package's `GET` after apt said what it wanted to the moment
the install started, summed over the steps, read from the `-v` log -- the
same span for both, hashing and writing included:

```awk
/engine::sandbox +asked in the sandbox:/ { asking = 1; start = ""; next }
asking && /oci::archive +GET http[^ ]*\.deb$/ { if (start == "") start = $1; next }
/engine::sandbox +in the sandbox: / { if (asking && start != "") total += $1 - start; asking = 0; start = "" }
END { printf "%.2f", total }
```

Before and after interleaved, a round each, three rounds per variant:

| Variant | Before: fetching, build | After: fetching, build |
| --- | --- | --- |
| Eight at once, the largest first | 4.54, 4.77, 4.80 s (separate runs) | 4.88, 7.66, 6.54 s |
| Four at once, the largest first | 4.74 s, 57.2 s; 4.78 s, 58.5 s; 4.86 s, 57.8 s | 6.79 s, 58.2 s; 6.87 s, 57.9 s; 6.03 s, 56.8 s |
| **Large ones first, each alone on a fresh connection; then four at once** | 5.05 s, 58.0 s; 4.71 s, 57.0 s; 4.69 s, 57.8 s | **4.52 s, 54.7 s; 4.75 s, 55.2 s; 4.71 s, 55.7 s** |

In the step that installs the kernel (20 packages, 129.7 MB), the kernel's
file took 2.1 s alone and over a fresh connection before; 4.5 to 5.6 s beside
nineteen small ones, or after them over a connection that had fetched some of
them; and the whole step 3.1 s in the order taken.

With the package cache warm (`rm -rf cache/steps` only; the first round,
which filled each side's cache, left out): before 50.8 and 50.7 s, after
49.1 and 50.3 s. Handing every package over from the pool -- each held to its
hash and linked -- took 0.09 s of a build in all. (Measured with hard links; the hand-over
has since become a clone or copy of its own per build, not measured again.)

## The orders, without atomos

The kernel step's packages fetched with `curl` 8.14.1 into `/dev/null`, four
rounds, the 19 small ones in `small.txt` and the kernel in `$big`:

```sh
curl -s -Z --parallel-max 4 $small -o /dev/null "$big"         # a
curl -s -Z --parallel-max 4 $small; curl -s -o /dev/null "$big" # b
curl -s -o /dev/null "$big"; curl -s -Z --parallel-max 4 $small # c
curl -s $small -o /dev/null "$big"                              # d
```

| Round | a: at once, the kernel over a kept connection | b: at once, then the kernel fresh | c: the kernel fresh, then at once | d: one connection |
| --- | --- | --- | --- | --- |
| 1 | 5.56 s | 4.07 s | 4.12 s | 4.67 s |
| 2 | 5.57 s | 4.10 s | 3.67 s | 4.43 s |
| 3 | 5.77 s | 5.02 s | 4.10 s | 4.59 s |
| 4 | 4.39 s | 4.47 s | 3.96 s | 5.43 s |

And all 94 files of a build's packages and the 92 of them under 16 MiB, three
rounds each, at once over 4, 8 and 16 connections and over one:

| | Over 4 | Over 8 | Over 16 | Over one |
| --- | --- | --- | --- | --- |
| All 94 | 6.97, 5.46, 6.51 s | 7.20, 5.01, 6.99 s | | 4.97, 5.30, 4.54 s |
| The 92 under 16 MiB | 1.55, 1.47, 1.67 s | 2.61, 1.47, 1.66 s | 2.45, 1.47, 2.38 s | 2.34, 2.60, 2.59 s |

## Conclusion

- **Small packages at once, four connections**: a third less time than one
  after another; more connections bought nothing (`pool::CONNECTIONS`).
- **A large package alone, first, over a connection of its own**
  (`archive::ALONE`, 8 MiB and more): fetched beside others, or over a kept
  connection that had been, it took twice as long.
- On this line the fetching is now within a few hundred milliseconds of what
  the line carries (153 MiB at about 50 MiB/s); the build's 2.4 s is mostly
  the `autoclean` each package step no longer runs. A line with a longer
  round trip gains more from the small packages at once, which this one could
  not show.
