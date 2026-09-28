# Performance — the standing job, and its log

§13 makes speed part of the work rather than a phase after it: in generation, in
the build, in installation and in the tests, including in code that is already
written, with **one large pass once every feature stands**. This page is where a
candidate is written down the moment it is noticed, so that the pass starts from
a list rather than from memory. A gain is measured before and after, or it is not
a gain (§13).

## Done

| What | Measured | Where |
| --- | --- | --- |
| Debian's packages cached across builds, never stale | A full rebuild of the example from ~50 s to ~41 s; image byte-identical | [measurement 0009](../measurements/0009-the-package-cache.md) |
| The base image's layers kept by digest | Already in place before this log: a warm build fetches only the manifest | [the base image](../build/base-image.md) |
| The manifest an index names kept by digest, like a layer | About 170 ms of every warm build: 1.05 s to 0.88 s for the base image | [measurement 0010](../measurements/0010-the-manifest-by-digest.md) |
| The initramfs is not compressed a second time | 28 s of every build for 0.67 % of the image | [measurement 0007](../measurements/0007-the-initramfs-compressor.md) |

## Candidates, not yet measured

| Where | What was noticed | Why it might pay |
| --- | --- | --- |
| The base image | Every build decompresses and folds the base image's layers again, even when the registry answers with the same manifest digest it answered last time | Measured: about 250 ms of a warm build ([0010](../measurements/0010-the-manifest-by-digest.md)). Waiting on [Q-076](../QUESTIONS.md), because a kept tree has no digest anyone else names |
| Packing the image | The squashfs is packed from scratch on every build, even when every step was a cache hit | [Q-028](../QUESTIONS.md), planned: blocks that did not change compress to the same bytes |
| The sandbox | A tree is materialised to disk and read back for every package step, the whole root filesystem each time | The expensive part of a package step is the tree going in and out, not apt ([measurement 0006](../measurements/0006-the-package-step.md)) |
| The VM disk | The ESP is written as a 1 GiB buffer in memory, of which a few hundred megabytes are the UKI | The FAT writer could stream, as the qcow2 writer does; zero pages cost address space rather than memory, so this matters on a small build machine and not here |
| The acceptance tests | Each builds its image from nothing — no step cache, no package cache — so every `merge` run downloads everything twice | A package cache under `target/` shared by the tests would keep them honest (apt still checks every file) and take the downloads out. Waits on [Q-077](../QUESTIONS.md): the tests run in parallel, and two builds sharing a package cache is exactly what that question is about |
| Validation | `atomos validate` resolves variables, which may run commands, every time it is asked | Correct by design (§14b), and noted only because a slow command is a slow `validate` |
