# 0022 — What changes the image

**Date:** 2026-10-05
**Question:** §13 says the same configuration on the same inputs is the same
image. Which of the things a build does not choose — where it runs, from which
directory, in which environment, under which umask, on how many cores, from the
cache or not — reach the image anyway?
**Answer:** **the umask did, and the shared package cache did
([Q-103](../QUESTIONS.md)).** Everything below gives one image, byte for byte,
now that the sandbox runs under Debian's umask, gives the tree's root its mode,
and binds apt's download directories whether a cache is used or not.

---

## Input

`examples/office-gateway.atomos.yaml`, built with the release binary into a
cache on this machine's `/home`, with Debian's packages and the base image
shared and every step running (the step store emptied before each build, except
where it says warm). The material directory was the same for every build, so
that the keys the image trusts were too.

## Results

| Built | Image |
| --- | --- |
| Twice in a row | the same |
| With the configuration copied to another directory, and built from there | the same |
| With `LANG`, `LC_ALL` and `TZ` of another country, and another `HOME` | the same |
| With the cache at another path | the same |
| On one core (`taskset -c 0`) | the same |
| Warm: every step from the cache | the same |
| Under umask 002, 022 and 077, before | three images |
| Under umask 002, 022 and 077, after | the same |
| With the shared package cache, and with `--fresh`, which uses none, before | two images — Q-103 |
| The same, after (2026-10-06): 138 packages served from the cache, against a `--fresh` build | the same |

## And when something goes wrong

| What happened | Afterwards |
| --- | --- |
| One bit flipped in the middle of the kernel step's stored layer, 286 MB | The next build took it for a miss, ran that step and every package step after it again, and made the same image |
| A cold build killed with `SIGKILL` twenty seconds in, inside a package step | The next build into the same file cleared the sandbox the killed one left, wrote over its half-made image, took the nine steps it had kept, and made the same image |
| Two builds of it at once, sharing one cache with no steps in it | Both succeeded with the same image; the second took two steps the first had just kept |

## What the umask reached

Under 022 and 002, the modes of two directories: the package cache's mount
point, made by the sandbox, and debconf's working directory, made by a
maintainer script. Under 077, also the whole package manual index: the tree's
root, which is no path of the image, was 0700, `mandb` drops to the `man`
account, and it could not load its own library — so `/var/cache/man` was
empty. The programs now run under 022, and the root is 0755.

## What is not covered

Another machine — another kernel, another filesystem, another CPU — and another
day of the archive. The first needs a second machine; the second is a different
image by design, recorded by the package versions in the manifest.
