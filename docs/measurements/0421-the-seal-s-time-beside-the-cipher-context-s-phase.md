# 0421 -- The seal's time beside the cipher context's phase

**Date:** 2026-12-26
**Question:** Block opensslfloor made `atomos-openssl`'s `CipherCtx` keep
its message's phase, so that associated data after the data is refused
(decision 0261's amendment of 2026-12-26; roadmap M4.218): one compare in
each update without an output, one store in each with one and in each
finish. Does the vault's seal, AES-256-GCM-SIV through that context, take
longer for it?
**Answer:** **No: the seal and its opening take as long as before, within
the machine's spread from run to run.** Over three runs of each form on
one VM, the medians were 10.37 µs (before) and 10.49 µs (after) for a seal
of 4 KiB, 10.23 and 10.12 µs for its opening, 2.28 and 1.87 µs for a seal
over nothing and 1.22 and 1.02 µs for its opening -- differences of either
sign, each smaller than the spread of one form's own runs (9.5 to 12.0 µs
for the seal of 4 KiB).

## Setup

- **The harness:** the ignored test
  `seal::tests::a_measurement_of_the_seal_s_time_over_four_kibibytes_and_over_nothing`
  of `atomos-cryptography` (`src/seal.rs`): `seal` and `unseal` under one
  key, bound to `an entry's name`, over 4,096 bytes and over nothing (the
  vault's seal over every line, Q-100); seven rounds of 20,000 of each,
  each round timed on the thread's own time (the clock less what the
  process waited for a processor, `atomos_testkit::own_time::own_time`),
  the median round said per call.
- **Before:** the block's base, `b13c56497519f2b53af0acc438231bb85f09f078`
  (line foldtrainp's pin), with the harness alone added; for the paired
  runs, the block's tree with `crates/atomos-openssl/src/raw/cipher_ctx.rs`
  as the base has it (the harness compiles against either: it calls `seal`
  and `unseal` alone). **After:** the block's tree, the harness unchanged.
- **The order:** one run before (14:14), one after (14:30), then two
  pairs, before and after in turn (14:34 to 14:38), each a fresh `vm-run`
  of its own, which builds what changed and runs the one test.
- **The command**, through `vm-run.sh`, which syncs the tree to the VM and
  runs it there under `nice`:

  ```
  cargo test --locked --release -p atomos-cryptography --lib -- --ignored --exact \
      seal::tests::a_measurement_of_the_seal_s_time_over_four_kibibytes_and_over_nothing --nocapture
  ```

- **The machine:** atomos-build12 for every run, a Standard_D64ads_v7 Spot
  VM (64 vCPU of an AMD EPYC 9V45, 251 GiB of memory as `free` counts
  it, kernel 6.12.122+deb13-cloud-amd64) in spaincentral, Debian 13 with
  its OpenSSL 3.5.10 (`libssl3t64` 3.5.10-1~deb13u1), Rust 1.101.0, shared
  with other lanes' work: its load per core was 0.36 when the first run
  started and 0.80 at its end.

## Results

| Run | Over 4 KiB: seal | opening | Over nothing: seal | opening |
|---|---|---|---|---|
| Before, 14:14 (load per core 0.36 to 0.80) | 10.232 µs | 10.117 µs | 2.656 µs | 1.636 µs |
| After, 14:30 (0.69 to 0.40) | 9.527 µs | 9.187 µs | 1.783 µs | 0.991 µs |
| Before, pair 1, 14:34 (0.52 to 0.26) | 10.374 µs | 10.230 µs | 2.009 µs | 1.096 µs |
| After, pair 1, 14:35 (0.23 to 0.43) | 10.486 µs | 10.121 µs | 1.865 µs | 1.022 µs |
| Before, pair 2, 14:36 (0.42 to 0.88) | 11.999 µs | 11.572 µs | 2.284 µs | 1.223 µs |
| After, pair 2, 14:37 (1.04 to 0.96) | 10.932 µs | 11.469 µs | 2.983 µs | 1.369 µs |
| **Median, before** | 10.374 µs | 10.230 µs | 2.284 µs | 1.223 µs |
| **Median, after** | 10.486 µs | 10.121 µs | 1.865 µs | 1.022 µs |

Each figure is already the median of its run's seven rounds of 20,000
calls. The logs: `opensslfloor-measure-before.log`,
`opensslfloor-measure-after.log` and `opensslfloor-measure-paired.log`
of the block's lane.

## Conclusion

The phase costs nothing a seal can show: the change adds a compare to an
update without an output and a store to one with an output and to a
finish, a few nanoseconds against the seal's 2 to 12 µs, and the runs'
differences go both ways by more than that. The context keeps its phase
without a budget of its own; a later change to its updates runs the
harness again, as its `ignore` reason says.
