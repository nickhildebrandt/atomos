# 0009 — What a shared package cache is worth

**Date:** 2026-09-28
**Question:** §13 asks for a cache of Debian's packages shared by every build.
How much of a build does it save, and does it change what a build produces?
**Answer:** **about nine seconds of a fifty-second rebuild — the 202 MB of
downloads — and nothing else: the image is byte-identical either way.**

---

## Input

`examples/office-gateway.atomos.yaml`, built with the release `atomos` binary on
one machine and one internet connection, in four runs. Before every run the store
of **step results** was emptied, so all seventeen steps ran and apt really
installed every package each time; the base image's layers were cached
throughout, so what differs between the runs is the package cache and nothing
else.

| Run | Package cache | Time |
| --- | --- | --- |
| 1 | warm | 40.8 s |
| 2 | warm | 41.3 s |
| 3 | emptied first | 51.7 s |
| 4 | emptied first | 48.0 s |

The very first build of all — nothing cached, the base image fetched too — took
52.6 s and left 202 MB in the package cache.

## The command lines

With `B=target/release/atomos`, `INIT=target/x86_64-unknown-linux-musl/release/atomos-init`,
the example and its `motd/` copied into a directory `$S`:

```sh
rm -rf $S/cache/steps                      # every run: all seventeen steps run
$B build $S/office-gateway.atomos.yaml --cache $S/cache --program atomos-init=$INIT --output $S/run.efi
rm -rf $S/cache/packages                   # before runs 3 and 4 only
```

Timed with `date +%s.%N` around the command. `cmp $S/warm1.efi $S/coldpk1.efi`
for the comparison of the images.

## Reading it

- **Nine to ten seconds**, about a fifth of a full rebuild, is the download of
  the same 202 MB of packages. It is the whole of what the cache can save: apt
  still asks the mirror for fresh indexes every time and still checks every file
  against the signed index, so nothing that decides *what* is installed is
  skipped.
- **The images are identical**, byte for byte, with and without it (`cmp` of the
  two `.efi` files). The cache changes how long a build takes and not what it
  produces — which is the claim §13 makes for it.
- The number depends on the connection. On a slow one the saving is larger; on a
  mirror in the same room it is smaller. The shape does not change: a warm
  package cache removes the download and nothing else.

## Not measured here

A warm **step** cache makes all of this moot — a step whose result is stored does
not run apt at all — so this is the saving for the build that has to install:
the first build of a changed configuration, or any build after a package moved.
