# Measurements

Numbers that were measured rather than assumed, with enough detail that a third
party can reproduce them (CONTRIBUTING.md §13).

A measurement document is not a benchmark blog post. It records what was run, on
what, and what came out, so that the decision built on it can be re-examined
when the hardware, the input, or the tool changes.

## What every document states

| Item | Why |
| --- | --- |
| The question | What decision hangs on this number |
| The input | Exactly what was measured against, and how it was produced |
| The hardware | CPU, core count, memory, storage, kernel |
| The command lines | Verbatim, including every flag and environment variable |
| The raw numbers | Not only the summary — the runs, including the outliers |
| The conclusion | What follows, stated so it can be checked later |

A measurement that cannot be reproduced is an anecdote. If the input cannot be
committed because of its size, say precisely how to regenerate it.

## Index

| Document | Question |
| --- | --- |
| [0001](0001-squashfs-backhand-vs-mksquashfs.md) | Can `backhand` replace `mksquashfs` for writing the root filesystem image? |
| [0002](0002-serde-saphyr-acceptance.md) | Does `serde-saphyr` read the schema 2 design, typed, with source locations? |
| [0003](0003-unprivileged-boot-harness.md) | Can the test harness run unprivileged, and does an image built by our own encoders boot? |
| [0004](0004-squashfs-writer-against-mksquashfs.md) | Is our squashfs writer as fast as `mksquashfs`, and does it reproduce a real tree exactly? |
