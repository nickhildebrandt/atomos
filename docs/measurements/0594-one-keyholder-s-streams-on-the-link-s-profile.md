# 0594 — One keyholder's streams on the link's transport profile

**Date:** 2027-01-01
**Question:** The link's connections ran on the transport defaults every
application gets, under which one keyholder -- anyone holding the contact
key -- may open every stream the answering end grants, fill each to its
window and never let one be read: archreview-r160 measured 325.5 MB of the
answering process held so (R160-10, develop `3bf724a9e80`). With the link's
own profile (`link::profile`, REQ-QUIC-19; decision 0382 item 8 as amended
2027-01-01) -- one bidirectional stream the starting end opens, no
unidirectional one, windows of 16 KiB -- how much does the same keyholder
hold, beside the brief's target of about 20 KB?
**Answer:** **The keyholder gets one stream and 16,384 bytes in, no more.**
Before, in the same form, it opened 200 streams and wrote 250,000,000 bytes
into them, and the process's peak resident memory grew by 320,848 kB
(313 MiB), as archreview-r160 found. After, it opened one stream and wrote
16,384 bytes, and the peak grew by 5,552 kB -- which is the whole world's
cost, both ends' transports, the handshake and the test's own buffers, not
the keyholder's data: the assembler's bound for one stream read in order
with a window of 16 KiB is 27,984 bytes (six blocks of 4,096 bytes with
their bookkeeping, `assembler::bound`), which is the figure beside the
target of about 20 KB. Resident memory is counted in pages and the peak
holds everything the process did before, so it cannot show the 28 KB; the
harness of the fuzz target `drive_quic_connection` holds every connection
to that bound on every input instead (decision 0382 item 7).

---

## Input

No input file: the measurement is the ignored test
`a_keyholder_that_opens_every_stream_it_may_and_never_lets_one_be_read` of
`crates/atomos-quic/tests/link.rs`, archreview-r160's form. Both ends run in
the test's process, each the link's own `link::Transport` (the answering end
with the test's wide budgets, so that no pre-filter bound stops the
keyholder first), over the test's simulated path of 10 ms one way with no
faults (seed 3). Once both ends are connected, the starting end -- the
keyholder -- opens every stream the answering end grants, unidirectional and
bidirectional, and writes 64 KiB at a time into each until every write
takes nothing; the answering end accepts and reads nothing. The run ends
ten seconds of the world's time after the last byte was taken. The test
reads `VmHWM` from `/proc/self/status` before it makes the world and after
the run.

The same test file and the test world's (`tests/common/mod.rs`), copied
unchanged onto the base's tree, measure the base: the test uses nothing the
change added. The world sends what the test's step queued at once, as an
application's connection driver does when woken; both figures were taken
with it.

## Versions

- Before: `2e09ef8e6bc6` (the block's base), whose
  link runs on `TransportConfig::default()`.
- After: the same with roadmap M4.339's change on it.

## Hardware

The build VM atomos-build12: 64 virtual processors of an AMD EPYC 9V45
96-Core Processor, 251 GiB of memory, Linux 6.12.123+deb13-amd64, the tree
on an md RAID of 3.5 TB. The process runs alone; the figures are the
process's own, so the machine's load does not move them.

## Command lines

After, in the block's tree on the VM (by `vm-run.sh`):

```sh
cargo test --release --locked -p atomos-quic --test link -- --ignored --exact \
  a_keyholder_that_opens_every_stream_it_may_and_never_lets_one_be_read --nocapture
```

Before, the base's tree laid beside it with the test file copied in, built
into a target directory of its own:

```sh
git archive 2e09ef8e6bc6 | tar -x -C target/base-tree
cp crates/atomos-quic/tests/link.rs target/base-tree/crates/atomos-quic/tests/link.rs
cp crates/atomos-quic/tests/common/mod.rs target/base-tree/crates/atomos-quic/tests/common/mod.rs
cd target/base-tree && CARGO_TARGET_DIR=../base-target cargo test --release --locked \
  -p atomos-quic --test link -- --ignored --exact \
  a_keyholder_that_opens_every_stream_it_may_and_never_lets_one_be_read --nocapture
```

## Raw numbers

The test's one line each, as it printed it:

```text
before: measurement 0594: 200 streams opened, 250000000 bytes written, 30.7 s of the world's time; VmHWM 5172 kB before, 326020 kB after, 320848 kB more
after:  measurement 0594: 1 streams opened, 16384 bytes written, 30.1 s of the world's time; VmHWM 5128 kB before, 10680 kB after, 5552 kB more
```

| | Before | After |
| --- | ---: | ---: |
| Streams the keyholder opened | 200 | 1 |
| Bytes it wrote, none read | 250,000,000 | 16,384 |
| Peak resident memory before the world, kB | 5,172 | 5,128 |
| Peak resident memory after, kB | 326,020 | 10,680 |
| Growth, kB | 320,848 | 5,552 |
| The assembler's bound for what is held, bytes | -- | 27,984 |

The before figure, 320,848 kB, is archreview-r160's 325.5 MB (333,312 kB)
within 4 %: 200 streams of the default 1.25 MB window, 100 of each kind.

## Conclusion

One keyholder holds one stream's window of the answering end -- 16 KiB of
data, at most 27,984 bytes with the assembler's blocks -- where it held
313 MiB. The profile's lines are each held by a test that fails without it
(`connection::tests::link_profile`), and the fuzz target
`drive_quic_connection` holds every connection's held bytes to the bound of
its windows. Should the link attestation's measured budget call for
another window, `link::WINDOW` is the one constant to
change, and this test the one to run again.
