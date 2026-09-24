# 0006 — What installing packages costs

**Date:** 2026-09-24
**Question:** [Q-028](../QUESTIONS.md), the part that needed a module that did
not exist: how long does installing packages take, what does the sandbox
boundary cost on top of it, and what does the cached layer for that step weigh?
**Answer:** **the boundary is 0.25 s** and everything else is apt. A whole
build with two packages takes 6.5 s cold and 2.3 s warm, and the step's cached
layer is 47.5 MB — which is the one number worth thinking about.

---

## Input

| Property | Value |
| --- | --- |
| Base image | `debian:trixie-slim`, digest `sha256:7792b1f7…`, 3,268 paths, 163 MiB written out |
| Configuration | `examples/office-gateway.atomos.yaml`: eight steps, of which one installs `tcpdump` and `vim` |
| Machine | AMD Ryzen 7 PRO 8700G, 16 threads, NVMe, Linux 6.12.107 |
| Network | An ordinary connection to `deb.debian.org` |

## The boundary, on its own

Running `/usr/bin/true` in the sandbox against the base image: everything the
boundary costs and nothing else — writing 3,268 entries out as files, taking
ownership of them inside the namespace, running, and reading the whole tree
back as entries.

| | |
| --- | --- |
| Three runs | **0.25 s, 0.25 s, 0.25 s** |
| Paths in, paths out | 3,268 → 3,268 |
| Peak memory | 263 MiB |

[Decision 0010](../decisions/0010-the-tree-is-data.md) said the explicit
boundary was worth its copy without a number. The number is a quarter of a
second for a Debian root filesystem, against the several seconds apt spends
inside it.

## The step, and the build around it

| | Cold | Warm |
| --- | --- | --- |
| Whole build, eight steps | **6.5 s** | **2.3 s** |
| Steps that ran | 8 | 0 |

The warm build fetches the manifest, reads its layers out of the
[cache](../build/cache.md), applies eight stored layers and packs the image:
2.3 s of which about a second is packing. So **the package step is roughly four
seconds of the cold build**, and everything else together is two.

What the image gains is 2,558 paths and 14 MB compressed: 3,268 → 5,826 paths,
27.1 MB → 41.3 MB.

## The layer, which is the number to think about

| Step | Stored layer |
| --- | --- |
| `install tcpdump, vim` | **47,507,224 B** |
| Every other step | 2 KB or less |

A package step's layer is the files the packages brought, uncompressed, and it
is three orders of magnitude larger than anything else a build stores. Two
consequences follow, and both are already written down:

- **The cache has to be bounded** ([§13](../../CONTRIBUTING.md)): a machine
  that builds a few configurations a week accumulates these, and a store that
  keeps everything is one somebody eventually deletes by hand.
- **Compressing entries is worth measuring.** Nothing in the store is
  compressed today, and this is the entry where it would pay — the same data
  compresses to 14 MB inside the image.

## What is not in these numbers

**The first build on a machine** also pulls the base image (1.8 s) and, for the
package step, downloads the `.deb` files. Both are cached afterwards — the
layers by digest, the packages not at all, because the package step caches as a
whole and a second build with the same list never runs apt again.

**Reading from a mounted image** is still unmeasured, which is what
[measurement 0005](0005-block-size.md) was about and what the boot test is
where it belongs.

## Related

- [The build sandbox](../build/sandbox.md) — what the boundary is and why it exists
- [decision 0010](../decisions/0010-the-tree-is-data.md) — the copy this measures
- [The cache](../build/cache.md) — what the layer lands in
- [Q-028](../QUESTIONS.md)
