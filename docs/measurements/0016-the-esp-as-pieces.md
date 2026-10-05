# 0016 — The ESP as pieces

**Date:** 2026-10-05
**Question:** Writing a `vm` disk built the EFI System Partition as one buffer
the size of the partition — a gibibyte at least — copied the UKI into the FAT
writer and from there into that buffer, and the qcow2 encoder then looked at
every byte of it for a cluster that was not zero and copied each cluster out
again. With the FAT writer handing back only the pieces that hold anything, the
UKI borrowed rather than copied, and a cluster inside one piece written straight
from it, what does writing the disk cost?
**Answer:** **a sixth of the time and a third of the memory: 257 ms to 41 ms,
and a peak of 866 MB to 291 MB** — 2 MB above the UKI the caller already holds —
with the same bytes out.

---

## Input

A throwaway release-mode program, built with the workspace's flags, filled 280 MB
with pseudo-random bytes — a UKI is mostly a compressed squashfs, which is as
good as random to a zero check — and called `disk::write` with it and one 8 GiB
data partition, into a writer that only hashed what it was given. It printed the
time, the peak resident size (`VmHWM`), and the hash. Built against the code
before the change (a `git archive` of the commit before it) and after, and run
alternately, three times each.

## Results

| | Time | Peak resident | Output |
| --- | --- | --- | --- |
| Before | 256, 258, 256 ms | 866, 866, 865 MB | 294 846 464 bytes, `8d3ce8c85fa4e44d` |
| After | 41, 41, 41 ms | 291, 291, 291 MB | 294 846 464 bytes, `8d3ce8c85fa4e44d` |

The UKI itself, held before the call, is 289 MB of each peak.

## Where it went

- **Two copies of the UKI.** The FAT writer kept its own copy of every file,
  and laid that copy into the partition's buffer: 560 MB, written twice.
- **The zeros.** A gibibyte allocated, of which only what was written became
  resident — but the qcow2 encoder read all of it, cluster by cluster, to find
  the ones with anything in them, and read the unwritten pages as zeros.
- **A third copy, a cluster at a time,** into the buffer each cluster was
  written from.

Now the partition is its tables, its directories and the caller's UKI, in order;
the encoder is handed those, finds nothing to read between them, and writes a
cluster that lies inside the UKI from the UKI.

## Checked

The output hash is the same before and after, and `mdir`, `mtype`, `minfo`,
`qemu-img check`, `partx` and the boot of a `vm` disk in the acceptance tests
read the result as before.
