# 0335 — The object seal's cipher and segment

**Date:** 2026-12-24
**Question:** The one seal of an object too large to hold at once
(`atomos_cryptography::object`, archreview-r28 R28-10) seals each object
in segments under a key drawn for it alone. Which AEAD seals the segments
-- AES-256-GCM, the standard's cipher for a one-time key inside a standard
construction, or AES-256-GCM-SIV, the long-lived seal's (`policy::SEAL`,
Q-236) -- and how long is a segment: 64 KiB or 1 MiB?
**Answer:** **AES-256-GCM, in segments of 64 KiB.** Through Debian's
OpenSSL 3.5.10 on the build VMs' AMD EPYC 9V45, AES-256-GCM seals and opens
a segment at 23.7 GB/s on one core, AES-256-GCM-SIV at 0.52 GB/s -- 45
times slower, at either length. A key used for one object alone has no
nonce to repeat, so GCM-SIV's resistance to a repeated nonce buys nothing
here, and the standard's row for a one-time key names GCM already. 1 MiB
segments are 2.5 % faster than 64 KiB ones; 64 KiB keeps a range read to a
sixteenth of the bytes fetched and opened, and a stream's buffer to 64 KiB,
for that 2.5 %. The codec itself, writer and reader around the cipher,
seals at 16.6 GB/s and opens at 11 GB/s on one core.

---

## Input

`what_each_aead_and_segment_length_costs` in
`crates/atomos-cryptography/tests/object.rs`, run with `--release
--ignored --nocapture`. For each cipher and each segment's length, five
rounds of one gibibyte, a segment at a time, through OpenSSL's `EVP`
interface as the codec calls it: one context keyed once, then for each
segment its nonce (the segment's number, big-endian in eleven bytes, and
the final-segment flag), the segment sealed in its place, and its tag
taken; then the same opened, the tag set before the bytes, as GCM-SIV asks.
The opened tags are not the sealed ones (one buffer is sealed over and
over), so each opening does all of its work and refuses at the end, which
adds no more than a comparison of 16 bytes. Then the codec at the policy's
segment: a gibibyte written through `object::Sealer` into `io::sink()`, and
256 MiB sealed into memory and read back through `Unwrapped::open` by
`io::copy`.

## Hardware

Two Azure Spot VMs of the same kind, `atomos-build14` (twice) and
`atomos-build5` (the first round, cut short by a test that did not compile;
its hardware recorded): AMD EPYC 9V45 96-Core Processor, 64 vCPUs, 251 GiB,
the CPU flags `aes`, `vaes`, `vpclmulqdq` and `avx512f`; Linux
6.12.122+deb13-cloud-amd64; Debian's `libssl3t64` 3.5.10-1~deb13u1. The
first full run on `atomos-build14` began at a load of 0.10 per core (the tool's reading as it chose the VM; clippy and the crate's tests ran before it in the same run); the
second at a load average of 22 to 51 on 64 vCPUs (`uptime` before and after),
other lanes' gates beside it.

## Command lines

On the build machine, from the root of the block's tree:

```
bash -c 'cargo test --locked --release -p atomos-cryptography --test object -- --ignored --nocapture what_each'
```

## Raw numbers

GB/s is 10^9 bytes a second, one core, five rounds each.

**Run 1** (`atomos-build14`, 0.10 per core when the run began):

| Cipher | Segment | Seal, GB/s | Open, GB/s |
| --- | --- | --- | --- |
| AES-256-GCM | 64 KiB | 23.78 · 23.72 · 23.70 · 23.71 · 23.69 | 23.80 · 23.81 · 23.83 · 23.79 · 23.82 |
| AES-256-GCM | 1 MiB | 24.32 · 24.33 · 24.34 · 24.34 · 24.36 | 24.16 · 24.17 · 24.18 · 24.17 · 24.16 |
| AES-256-GCM-SIV | 64 KiB | 0.527 · 0.526 · 0.481 · 0.526 · 0.526 | 0.527 · 0.522 · 0.510 · 0.473 · 0.490 |
| AES-256-GCM-SIV | 1 MiB | 0.527 · 0.494 · 0.528 · 0.500 · 0.525 | 0.480 · 0.517 · 0.520 · 0.517 · 0.512 |
| the codec (GCM) | 64 KiB | 16.84 · 16.52 · 16.61 · 16.44 · 16.87 | 10.76 · 11.02 · 11.15 · 10.85 · 11.27 |

**Run 2** (`atomos-build14`, load average 22 to 51):

| Cipher | Segment | Seal, GB/s | Open, GB/s |
| --- | --- | --- | --- |
| AES-256-GCM | 64 KiB | 15.49 · 15.29 · 16.20 · 15.15 · 15.35 | 15.53 · 15.62 · 15.27 · 14.56 · 15.01 |
| AES-256-GCM | 1 MiB | 15.95 · 15.96 · 15.93 · 15.99 · 16.01 | 15.86 · 15.87 · 15.95 · 16.06 · 15.86 |
| AES-256-GCM-SIV | 64 KiB | 0.372 · 0.371 · 0.374 · 0.382 · 0.385 | 0.374 · 0.377 · 0.379 · 0.378 · 0.493 |
| AES-256-GCM-SIV | 1 MiB | 0.473 · 0.375 · 0.519 · 0.492 · 0.527 | 0.389 · 0.430 · 0.496 · 0.504 · 0.508 |
| the codec (GCM) | 64 KiB | 16.80 · 16.32 · 16.39 · 16.80 · 16.06 | 10.70 · 10.85 · 10.78 · 10.94 · 10.57 |

**Amended 2026-12-24** (objectseal, fix round 1): develop moved
`atomos-cryptography` onto `atomos-openssl` (decision 0261), whose cipher
context has no in-place update; the test and the codec now seal from one
buffer into another. Run 3, on the first port, took a fresh, zero-filled
output for each segment (`cipher_update_vec`); run 4 seals into, and opens
into, a buffer made once and kept from segment to segment, which is the
codec as it stands. Both with the command above.

**Run 3** (`atomos-build18`, load average 113 on 64 vCPUs; the first port):

| Cipher | Segment | Seal, GB/s | Open, GB/s |
| --- | --- | --- | --- |
| AES-256-GCM | 64 KiB | 22.55 · 22.46 · 22.69 · 22.75 · 22.57 | 22.24 · 21.55 · 22.43 · 22.32 · 22.23 |
| AES-256-GCM | 1 MiB | 22.23 · 22.93 · 22.94 · 23.33 · 23.33 | 22.61 · 22.80 · 23.41 · 23.01 · 22.89 |
| AES-256-GCM-SIV | 64 KiB | 0.501 · 0.420 · 0.492 · 0.441 · 0.480 | 0.452 · 0.396 · 0.498 · 0.505 · 0.466 |
| AES-256-GCM-SIV | 1 MiB | 0.497 · 0.498 · 0.492 · 0.482 · 0.357 | 0.498 · 0.495 · 0.490 · 0.450 · 0.393 |
| the codec (GCM) | 64 KiB | 10.27 · 10.04 · 9.98 · 10.11 · 9.70 | 6.65 · 8.21 · 8.51 · 8.24 · 8.11 |

**Run 4** (`atomos-build10`, load average 48 falling to 23; the codec as
it stands):

| Cipher | Segment | Seal, GB/s | Open, GB/s |
| --- | --- | --- | --- |
| AES-256-GCM | 64 KiB | 23.44 · 23.44 · 23.45 · 23.50 · 23.51 | 23.54 · 23.55 · 23.52 · 23.44 · 23.49 |
| AES-256-GCM | 1 MiB | 23.49 · 23.68 · 23.68 · 23.68 · 23.71 | 23.97 · 23.97 · 23.94 · 23.98 · 23.98 |
| AES-256-GCM-SIV | 64 KiB | 0.502 · 0.504 · 0.528 · 0.529 · 0.532 | 0.503 · 0.525 · 0.529 · 0.530 · 0.532 |
| AES-256-GCM-SIV | 1 MiB | 0.534 · 0.535 · 0.534 · 0.534 · 0.534 | 0.535 · 0.534 · 0.534 · 0.534 · 0.534 |
| the codec (GCM) | 64 KiB | 17.75 · 17.50 · 17.45 · 17.43 · 17.43 | 11.59 · 11.70 · 11.69 · 11.67 · 11.82 |

## What it means

- **GCM, by a factor of 30 to 45.** OpenSSL 3.5's AES-256-GCM runs on the
  CPU's vector AES and carry-less multiplication (`vaes`, `vpclmulqdq`);
  its AES-256-GCM-SIV provider has no such code path and stays near half a
  gigabyte a second whatever the segment. For the vault's seal, which
  seals a few hundred bytes at a time, that is nothing; for objects of
  gigabytes it is the difference between the network and the cipher being
  the limit. The security argument does not need the speed: each object's
  key is drawn for it alone inside `Sealer::new` and never leaves the
  module unwrapped, so no caller can seal two objects under one key, and
  STREAM numbers the nonces under it -- no nonce repeats, which is all GCM
  asks (NIST SP 800-38D, section 8). The key itself is wrapped by
  `policy::SEAL`, GCM-SIV, where a nonce is random under a long-lived key:
  the one place misuse resistance is worth its cost.
- **64 KiB, not 1 MiB.** The larger segment is 2.5 % faster when the
  machine is quiet, 0.5 to 4 % when it is not -- within what other lanes'
  load moves the numbers by. A range of an object is opened from the
  segments that hold it (`Layout::span`): at 64 KiB a read of a few bytes
  fetches and opens at most 128 KiB, at 1 MiB up to 2 MiB; and every stream
  being sealed or opened holds one segment in memory. The tag's overhead,
  16 bytes a segment, is 0.024 % at 64 KiB. 64 KiB is also what the S3
  gateway's research (own-s3-gateway §II.8) and roadmap M23.8 planned, and
  what age and Tink's streaming AEAD use.
- **The codec's own cost** is the copies around the cipher: the writer
  copies what it is given into the segment it seals in place, and the
  reader reads a segment into its buffer, opens it there and copies out
  what is asked (`io::copy` asks in pieces of 8 KiB). Sealing keeps 70 % of
  the cipher's speed and opening 46 %, at 16.6 and 11 GB/s on one core --
  several times what a disk or a 25 Gbit/s link delivers. Handing the
  opened segment out without the last copy (`BufRead`) is the next step,
  should a caller ever wait on it. **Amended 2026-12-24:** sealed and
  opened from one buffer into another (runs 3 and 4), the codec keeps that
  speed only where the second buffer is made once: zero-filling a fresh one
  for each segment cost it 40 % sealing and 27 % opening (run 3, the cipher
  itself within 5 % of run 1), and with the buffer kept it seals at 17.5 and
  opens at 11.7 GB/s (run 4) -- the cipher not slowed, the copies as
  before.

## Reproducing

The test is in the tree; any VM of `vm-hosts.conf` runs it with the command
above. Run it again when the AEAD or the segment is to be chosen again: on
an OpenSSL whose GCM-SIV gains a vectorised POLYVAL, or on a CPU without
vector AES.
