# 0011 — The folded base image, kept

**Date:** 2026-09-28
**Question:** [Measurement 0010](0010-the-manifest-by-digest.md) found that a warm
build spends about 250 ms unpacking and folding a base image it folded last time.
With the folded tree kept in the step store (Q-076), what is left of that, and is
the image the same?
**Answer:** **about 160 ms a warm build: 0.89 s to 0.73 s for the base image,**
and the image is byte-identical whether its base was folded or read back.

---

## Input

The same as 0010: `debian:stable-slim` at `sha256:520c7157b4b1…`, its layer and
manifest already in the store, one machine and one connection. A throwaway
release-mode test called `bootstrap::fetch` six times in a row against one store,
first for the code before the change (built in a separate worktree at the commit
before it) and then for the code after, back to back.

| Series | `bootstrap::fetch`, calls 2–6 |
| --- | --- |
| Before | 0.860, 0.878, 0.877, 0.907, 0.914 s |
| After | 0.758, 0.725, 0.730, 0.729, 0.738 s |

The first call of the "after" series is the one that folded the tree and kept it
(0.97 s before, 0.76 s after — the "after" one found it already kept by an
earlier run).

## Why 160 and not 250

Keeping the tree does not make reading it free. The kept entry is 79 MB — the
layer is 30 MB compressed — and reading it back means reading those bytes,
hashing them against the hash noted when they were kept (about 30 ms,
[0010](0010-the-manifest-by-digest.md)), and putting every path back through the
tree's checks (about 8 ms). What is saved is gzip and tar, about 220 ms, less
that.

## The image

The example built three ways against one cache:

- with all steps run and the base image folded (the first build after the change),
- with the steps from the cache and the base image read back from the store,
- and, from earlier the same day, with the code before the change.

All three `.efi` files are identical (`cmp`). A whole warm build of the example
took 5.3 s, against about 5.8 s before this and [0010](0010-the-manifest-by-digest.md).

## What it costs

79 MB in the step store per base image digest, under the same size ceiling and
the same least-recently-used rule as every step result. A new `stable-slim` is
folded once and the old tree ages out.
