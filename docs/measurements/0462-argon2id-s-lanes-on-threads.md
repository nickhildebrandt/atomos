# 0462 — Argon2id's lanes on threads

**Date:** 2026-12-27
**Question:** atomos derived a key from a passphrase with its four lanes
computed one after another, because the thread pool OpenSSL computes them
on at once was reached only through `unsafe` code
([measurement 0048](0048-openssls-argon2id.md)). Since decision 0261 that
code is atomos-openssl's (roadmap M4.245). What do the threads win, at the
default cost and at the floor's, and what do they cost on a machine with
fewer processors than lanes?
**Answer:** **The same key, 2.8 times sooner at the default cost (181.3 ms
to 65.5 ms) and 2.6 times at the floor's (90.3 ms to 34.4 ms)** on a build
machine at 0.6 to 0.8 loads a processor; 2.3 to 2.4 times on four
processors; and **nothing lost on one** (199.8 ms against 199.3 ms). The
parameters, and so an attacker's cost, are unchanged
([decision 0001](../decisions/0001-argon2-parameters.md)).

---

## Input

`what_the_lanes_at_once_win` in `crates/atomos-cryptography/src/password.rs`,
an ignored test run in the release build: at `m` = 128 MiB, `t` = 3, `p` = 4
(`Cost::DEFAULT`) and at 64 MiB, 3, 4 (`Cost::FLOOR`), 41 rounds each of

- the lanes one after another on the calling thread -- OpenSSL's
  `ARGON2ID` KDF with `threads` = 1, the call atomos made before M4.245,
  kept in the test as the derivation's oracle; and
- the derivation, `password::derive`, its lanes on four threads of
  OpenSSL's pool,

interleaved, each first in every other round, under a salt of the round's
own; the two keys of a round compared, equal in every round. The time is
the wall clock a person waits on (`Instant`), the median and the quartiles
of the 41.

## Hardware and software

- **Machine:** atomos-build8, an Azure VM of 64 vCPUs of an AMD EPYC 9V45,
  252 GiB; kernel `6.12.122+deb13-cloud-amd64`; OpenSSL 3.5.10
  (`libssl3t64` `3.5.10-1~deb13u1`, Debian 13's), the library the build
  links today.
- **Load:** the VM ran other lanes' work: load average 53 at the start of
  the first set, 38 to 42 after (0.6 to 0.8 a processor); 0.62 a
  processor at the end, as `vm-run.sh` read it.
- **Build:** the workspace's release profile, tree of the block
  argon2lanes (develop b39b29f31d and its staged change).

## Command lines

Through `~/tcc/atomos-coordination/vm-run.sh` (under `nice -n 19`), in the
block's tree on the VM:

    cargo test --locked --release -p atomos-cryptography --lib -- \
      --ignored --exact password::tests::what_the_lanes_at_once_win \
      --nocapture --test-threads=1

once on every processor, then under `taskset -c 0-3` and `taskset -c 0`:
four processors and one, the smallest machines a derivation meets.

## Raw numbers

Median [first quartile - third quartile] of 41 rounds, in milliseconds:

| Processors | Cost | One after another | At once | Gain |
| --- | --- | --- | --- | --- |
| 64 | 128 MiB, 3, 4 | 181.3 [179.4-199.2] | 65.5 [64.6-70.5] | x2.77 |
| 64 | 64 MiB, 3, 4 | 90.3 [87.2-92.9] | 34.4 [33.8-35.7] | x2.63 |
| 4 (`taskset -c 0-3`) | 128 MiB, 3, 4 | 200.9 [190.2-274.6] | 85.1 [81.3-148.2] | x2.36 |
| 4 (`taskset -c 0-3`) | 64 MiB, 3, 4 | 87.5 [87.1-88.7] | 38.6 [36.7-39.6] | x2.26 |
| 1 (`taskset -c 0`) | 128 MiB, 3, 4 | 199.8 [186.1-213.8] | 199.3 [188.6-205.4] | x1.00 |
| 1 (`taskset -c 0`) | 64 MiB, 3, 4 | 105.5 [96.7-128.0] | 101.9 [96.8-133.0] | x1.04 |

A first run on atomos-build3 at 1.5 to 1.7 loads a processor (load average
95 to 110 on 64) gave x2.51 and x2.13 on every processor, x1.30 and x1.25
on two (`taskset -c 0,1`, processors the other work shared) and x1.03 and
x0.99 on one: the same order, the gain smaller where the processors were
busy. The archreview-r77 harness (OpenSSL's KDF called from C, 41 rounds,
atomos-build18 at 0.35 to 0.52 a processor) had measured x2.83 and x2.66.

## What it means

- **Every unlock by a passphrase is about 2.7 times sooner** where four
  processors are free: the keyring's and the early key's at boot, and each
  `atomos` command that opens the project's vault. The lanes are four, so
  four processors are the most the default cost can use; a fifth gains
  nothing.
- **Four lanes on fewer processors lose nothing measurable.** On one
  processor OpenSSL's 48 thread starts of a derivation (four lanes, four
  slices, three passes) are lost in the noise of a 200 ms derivation.
- **Not reached by threads:** the memory, 128 MiB, which the lanes share,
  and an attacker's cost, which is the parameters'. A higher cost to spend
  the time won is decision 0001's question ("one second is the budget, `m`
  is the knob"), not this measurement's.
- **Not measured here:** the test laptop, whose processor has two kinds of
  core ([measurement 0245](0245-argon2id-on-the-test-laptop.md) measured
  its lanes one after another); its next `capture kdf` measures the
  derivation as it now runs.
