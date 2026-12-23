# 0030 — The tree kept from run to run

**Date:** 2026-10-11 · **Question:** Q-117 c — what does keeping the tree on
disk from one package step to the next, laying it under each run as an
overlay's lower layer and reading back only the upper layer, save?

## What changed

Every package step wrote the whole image out as files, ran apt, read the whole
tree back and wrote what it read into a layer — a copy out and a copy back that
grew with the image, not with the step (0.25 s at a small tree, 0.85 s at the
gateway's last package step, [measurement 0027](0027-where-a-package-step-goes.md)).
Now the tree is written out once a build and kept: each run lays it under apt
as an overlay's lower layer with a fresh upper layer, reads back only the upper
layer, folds it into the kept tree, and writes in only what modules changed in
memory since the last run ([the sandbox](../build/sandbox.md#what-it-does)).

The overlay is mounted `volatile`. Taken down, an overlay otherwise syncs the
whole filesystem its upper layer is on; and inside a `volatile` overlay every
`fsync` is a no-op — dpkg's own syncs of its database included, which
`force-unsafe-io` leaves in place. None of it buys anything here: the upper
layer is read back through the page cache moments later, and the kept tree is
a build's scratch copy, cleared after a crash like everything in the sandbox.

## Measured

`examples/office-gateway.atomos.yaml`, release builds of `3b363e3` (before) and
of this change, alternating; each run with a cache of its own holding nothing
but the packages, already downloaded, so that every step runs and nothing is
fetched twice. The machine of [0027](0027-where-a-package-step-goes.md): Ryzen 7
PRO 8700G, 16 threads, NVMe, Linux 6.12; the cache on btrfs, 91 % full.
"Wall" is the whole build; the steps are the engine's own, from its output.
Reading the package indexes (step 12) takes 6.0 s or 11.0 s depending on the
mirror, whichever binary runs, and is left out of the step columns.

| run | wall | first package step | kernel | the nine after | peak memory |
| --- | --- | --- | --- | --- | --- |
| before, 1 | 80.8 s | 2.4 s | 10.5 s | 45.6 s | 1111 MiB |
| before, 2 | 80.8 s | 2.4 s | 10.4 s | 45.7 s | 1111 MiB |
| before, 3 | 76.2 s | 2.4 s | 10.6 s | 45.5 s | 1112 MiB |
| before, 4 | 75.7 s | 2.4 s | 10.4 s | 45.7 s | 1111 MiB |
| kept tree, overlay synced, 1 | 70.7 s | 2.5 s | 11.0 s | 39.3 s | 1121 MiB |
| kept tree, overlay synced, 2 | 70.9 s | 2.5 s | 10.9 s | 39.5 s | 1120 MiB |
| kept tree, overlay synced, 3 | 70.9 s | 2.5 s | 11.0 s | 39.7 s | 1119 MiB |
| **kept tree, `volatile`, 1** | **43.3 s** | **1.2 s** | **6.2 s** | **18.1 s** | 1122 MiB |
| **kept tree, `volatile`, 2** | **42.5 s** | **1.2 s** | **6.2 s** | **17.3 s** | 1127 MiB |
| **kept tree, `volatile`, 3** | **42.5 s** | **1.2 s** | **6.2 s** | **17.4 s** | 1125 MiB |
| **kept tree, `volatile`, 4** | **37.5 s** | **1.2 s** | **6.2 s** | **17.4 s** | 1124 MiB |

The eleven package steps: **58.5 s before, 24.8 s now**; the cold build with
its packages at hand from about 78 s to about 41 s. Every one of the fifteen
images built for this — the runs above, the one that downloaded the packages,
and the verbose and instrumented ones — is the same file, `sha256:8e062e2edeebc714d382d1454b5f71c8328ab8984aee088ba44296d33d9aeebc`:
the boundary changed, what crosses it did not.

**Where the time went inside a step**, from a build instrumented for it and not
kept: bringing the kept tree up to date 1–4 ms, laying the overlay 0.6 ms,
reading the upper layer back 3–70 ms, writing it into the pipe 2–150 ms,
folding it into the tree 4–170 ms, the image taking it in 1–120 ms — the
largest each at the kernel's step, whose modules are most of what it changes.
And **taking the overlay down: 35–410 ms**, which is its sync; a 200 MB write
into an overlay in a user namespace on the same disk took 121 ms and 490 ms to
unmount, and 2 ms twice with `volatile`. Of the 28 s `volatile` saves, that is
under 2 s; the rest is every `fsync` the programs made, which on this disk
waits for btrfs to commit.

**Memory** did not move: the build's peak is the image itself and its packing,
not the tree coming back.

## What it depends on

How much the syncs cost depends on the filesystem the cache is on and how busy
it is: on btrfs at 91 % they were most of a package step. The overlay alone —
measured above as "overlay synced" — saved 6 s of the nine later steps, the
copy out and back that measurement 0027 found.

An edit that runs one package step writes the tree out whole once, as before,
and gains what that step's syncs and its read-back cost.

## Commands

```sh
M=/var/tmp/atomos-q117c
git worktree add --detach $M/old 3b363e3
(cd $M/old && CARGO_TARGET_DIR=$M/old-target cargo build --release -p atomos-cli &&
  CARGO_TARGET_DIR=$M/old-target cargo build --release --target x86_64-unknown-linux-musl -p atomos-init)
cargo build --release -p atomos-cli
cargo build --release --target x86_64-unknown-linux-musl -p atomos-init
# once, to download the packages
atomos build examples/office-gateway.atomos.yaml --cache $M/seed --keys $M/keys-seed \
  --output $M/out/seed --program atomos-init=target/x86_64-unknown-linux-musl/release/atomos-init --yes
# each run: a cache of its own with the packages in it
mkdir -p $M/run && cp -a $M/seed/packages $M/run/packages
python3 timed.py run.log $BINARY build examples/office-gateway.atomos.yaml \
  --cache $M/run --keys $M/keys-run --output $M/out/run --program atomos-init=$INIT --yes
grep -E '\[(1[4-9]|2[0-4])/42\]' run.log    # the eleven package steps
```

`timed.py` runs the build and reports the wall time and the largest resident
set of it and its children (`getrusage(RUSAGE_CHILDREN)`).
