# 0245 -- Argon2id on the test laptop

**Date:** 2026-12-23
**Question:** How long does atomos's one password derivation, Argon2id
through `atomos-cryptography::password` (decision 0001), take on the test
laptop, a hybrid processor, at today's cost (`m=128 MiB, t=3, p=4`, Q-245)
and at the floor (`m=64 MiB, t=3, p=4`) -- how widely do the times spread,
and does it matter which kind of core a derivation runs on (roadmap
M19.28)?
**Answer:** **227.0 ms at 128 MiB and 111.1 ms at the floor** (medians of
30), each with a standard deviation of 0.4 % of its mean and a 95th
percentile about 1 % above the median. Not pinned, every one of the 60
counted derivations ran on a performance core: on an idle machine the
scheduler gave the one busy thread a performance core every time, so the
efficient cores' time is not measured here. Decision 0001's "about a fifth
of a second at 128 MiB" holds on this machine; the time is near-linear in
`m` (2.04 times the time for twice the memory).

---

## Input and hardware

- **Hardware:** the test laptop, HP EliteBook 650 G10: Intel Core
  i5-1345U (Raptor Lake-U; the kernel lists `cpu_core` 0-3, two
  performance cores of two threads, and `cpu_atom` 4-11, eight efficient
  cores), 31 GiB; with `aes`, `vaes`, `vpclmulqdq`, `avx2` and `sha_ni`.
- **Software:** the atomos image `20261223T1625Z` (Debian 13), kernel
  `6.12.122+deb13-amd64`, OpenSSL 3.5.10 (`libcrypto.so.3` of the
  image), the derivation OpenSSL's `ARGON2ID` KDF with its lanes computed
  one after another (no thread pool, as `atomos-cryptography` said then).
  **Amended 2026-12-27:** since roadmap M4.245 the lanes are computed at
  once, a thread each ([measurement
  0462](0462-argon2id-s-lanes-on-threads.md)); the times below are of
  the lanes one after another, and the laptop's with threads waits for
  the harness's next `capture kdf`.
- **Program:** `atomos-hardware-harness` built in release on a build
  machine from block laptopcapture2b's fix round 1 (sha256
  `7d9f1a56...8fab9`), the workspace's release profile.
- **Conditions,** recorded by this run's capture beside the times (the
  topic as later built reads no governor, preference or profile: those are
  atomos-power's alone to read, decision 0202): on mains
  (`AC/online` 1); frequency governor `powersave`, energy preference
  `balance_performance`; the firmware
  offers no ACPI platform profile; the package's zone (`x86_pkg_temp`)
  read 27.0 degrees Celsius before and 41.0 after. Nobody was at the
  machine: no keyboard or touchpad interrupt in the 45 s before the run,
  a load average of 0.00; a person's session was logged in on the
  console, untouched.
- **Input:** a passphrase and a 16-byte salt that are the harness's own
  constants (`capture::kdf::PASSPHRASE`, `SALT`), no person's.

## Command

From the developer's machine, in a window the laptop's coordinator agreed
(2026-12-23, 20:05Z):

```
cargo xtask hardware capture --machine root@192.168.1.171 \
  --program target/release/atomos-hardware-harness kdf
```

`capture kdf` (decision 0263, amended 2026-12-23) derives one key of each
cost that is not counted, then 30 of each, the two costs taking turns, so
that a drift of heat or clock falls on both alike; each derivation is
timed by `Instant` around `password::derive` alone, and after each the
harness reads the processor its thread last ran on (`/proc/thread-self/
stat`, field 39). The process is not pinned. The archive passed the
privacy check (66 identifiers of the machine searched for, none found)
and is kept in the private archive
(`20261223T200539Z-kdf.tar`); its tables are reproduced here.

## The numbers

In milliseconds; nearest-rank percentiles; the standard deviation of the
30 times taken.

| Cost | Least | Median | Mean | p95 | Most | Std. dev. | Noise |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `m=128 MiB, t=3, p=4` | 226.417 | 227.031 | 227.587 | 229.260 | 231.561 | 1.070 | 4 per mille |
| `m=64 MiB, t=3, p=4` | 110.800 | 111.066 | 111.228 | 112.208 | 112.920 | 0.458 | 4 per mille |

Every derivation, in the order run (microseconds; the processor it ended
on, every one of kind `cpu_core`):

| Repetition | 128 MiB | CPU | 64 MiB | CPU |
| --- | --- | --- | --- | --- |
| 1 | 227467 | 0 | 111050 | 0 |
| 2 | 231561 | 0 | 110969 | 0 |
| 3 | 227239 | 0 | 111126 | 0 |
| 4 | 227720 | 0 | 112208 | 0 |
| 5 | 228781 | 1 | 111141 | 1 |
| 6 | 227709 | 1 | 111085 | 1 |
| 7 | 228974 | 1 | 111081 | 1 |
| 8 | 226854 | 1 | 110800 | 1 |
| 9 | 226817 | 1 | 111092 | 1 |
| 10 | 226954 | 1 | 111191 | 1 |
| 11 | 229260 | 1 | 110889 | 1 |
| 12 | 226830 | 1 | 110982 | 1 |
| 13 | 226781 | 1 | 111003 | 1 |
| 14 | 228129 | 1 | 110882 | 1 |
| 15 | 226885 | 1 | 110949 | 1 |
| 16 | 228987 | 1 | 111062 | 1 |
| 17 | 228379 | 0 | 111225 | 0 |
| 18 | 226941 | 0 | 110971 | 0 |
| 19 | 226832 | 0 | 111563 | 0 |
| 20 | 226750 | 0 | 110973 | 0 |
| 21 | 226931 | 0 | 110901 | 0 |
| 22 | 227040 | 0 | 112042 | 0 |
| 23 | 227093 | 0 | 111918 | 0 |
| 24 | 226417 | 0 | 111023 | 0 |
| 25 | 228136 | 0 | 111068 | 0 |
| 26 | 226994 | 0 | 111044 | 0 |
| 27 | 226951 | 0 | 111066 | 0 |
| 28 | 226981 | 0 | 112920 | 0 |
| 29 | 227031 | 0 | 111463 | 0 |
| 30 | 228192 | 1 | 111157 | 1 |

No trend over the run: the first ten medians and the last ten differ by
less than a millisecond, though the package warmed by 14 degrees.

## What follows

- **The default holds.** 227 ms is decision 0001's "about a fifth of a
  second" at 128 MiB, well inside its one-second budget; the floor costs
  half. A vault opened or a keyring unlocked early on this laptop waits
  about a quarter of a second for the derivation.
- **The noise is small enough to judge by.** A standard deviation of
  0.4 % and a p95 about 1 % above the median: a later run on this machine
  that moves its median by more than about 2 % moved for a cause.
- **The efficient cores are not measured.** Unpinned, on an idle machine,
  the derivation ran on a performance core every time -- what a person's
  unlock on an idle laptop gets. Under load, or with the scheduler's
  energy preference changed, a derivation could land on an efficient
  core and take longer; how much longer is not known from this run. A
  pinned run on `cpu_atom` would need the harness to pin a thread, which
  it does not.

## Reproducing

The capture is the harness's `kdf` topic; any later image on the same
laptop reproduces it with the command above, its archive's
`capture/kdf/times.tsv` and `distribution.tsv` holding both tables.
