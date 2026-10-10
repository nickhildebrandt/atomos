# 0029 — One index check per build

**Date:** 2026-10-11 · **Question:** Q-117 a — what does refreshing apt's lists
once per build, rather than at every package step, save?

## What changed

Every package step ran `apt-get update` before it installed, so that it
installed from the archive as it is. A build of the office gateway has eleven
package steps; the lists they refreshed were the same lists, a few seconds
apart. Now the first package step that runs in a build refreshes them, and each
later one installs from them as long as the `InRelease` files apt keeps there
still hash to the state this build verified from the archive at its start
(Q-079's digest, decided in Q-117). A file another build put there, of another
state, is refreshed again; a build without the shared package cache keeps no
lists from one step to the next and refreshes at every step, as before.

## Measured

`examples/office-gateway.atomos.yaml`, release build, a cache of its own each
time so that every step runs, the downloads from Debian each time; the
commit before the change against the change, twice each. "Steps" is the
engine's own total over the twenty-one steps, from the build's log.

| | Steps | `apt-get update` runs |
| --- | --- | --- |
| Before | 39.5 s, 35.3 s | 11 |
| After | 31.3 s, 34.7 s | 1 |

Per package step after the first, the step is about 0.4 s shorter — the index
check measurement 0027 found in every step — and over the ten of them that is
**about 4 s per cold gateway build**, as Q-117 estimated. The spread between
runs of one binary is larger than that (a step of 7–8 s in one run of each is a
download that took longer); the per-step difference holds in every pair.

The log says it at every step that skips the refresh, and once where it does
not: *the package indexes are the ones this build refreshed, of the state it
established: not refreshed again*, ten times, and *not known to be of this
build's state: refreshed* once.

## What it does not change

Which packages are installed: the lists are the state the build verified, and
a later step would have refreshed to the same files. And an edit: a build that
runs one package step runs one refresh, as before.
