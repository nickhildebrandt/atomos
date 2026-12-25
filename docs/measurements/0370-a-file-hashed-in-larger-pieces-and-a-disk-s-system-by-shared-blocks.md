# 0370 -- a file hashed in larger pieces, a disk's system by shared blocks, and a connection raced

**Date:** 2026-12-25
**Question:** What did hashing a file through `std::io::copy`'s 8 KiB cost
against reading it in larger pieces; what does a system streamed into a
disk's file cost placed by shared blocks against read and written, or
copied within the kernel, in time and in disk; and how long does a
connection take to a name one of whose families never answers, raced by
Happy Eyeballs (oldtechnology report §2.11, roadmap M15.121)?
**Answer:**
- **Hashing:** a gibibyte in the page cache took 650 to 653 ms through
  8 KiB reads and takes 582 to 585 ms in pieces of 1 MiB, about 10 % less.
  256 KiB and 4 MiB are within the noise of 1 MiB, and 64 KiB is slower by
  a little. Hashing the same gibibyte where it lies in memory, with no read
  at all, takes 483 ms, so pieces of 1 MiB leave about 100 ms of reading on
  top of the hash. The one helper reads 1 MiB
  (`atomos_cryptography::digest::PIECE`). Two earlier takes, at other
  loads, gave 12 to 16 % less.
- **A disk's system:** on XFS with reflinks (the build machines'
  `/srv/work`), a gibibyte placed by `FICLONERANGE` and read back to be
  hashed takes 587 to 589 ms and **no disk of its own**: none of the disk
  file's extents is unshared (`FS_IOC_FIEMAP`). Read and written, the
  same gibibyte takes 896 to 1159 ms and holds 1.9 GiB of its own while
  the file is open (1 GiB of data, and XFS's speculative preallocation).
  The file system's free blocks, read after `syncfs(2)`, fell by 17 MiB
  and 1984 MiB. Those 17 MiB are not the disk file's; the reading cannot
  tell whether they are XFS's own records or another lane's writes to
  the same file system.
- **No copy within the kernel:** `copy_file_range(2)` and a read back,
  the first design's step, takes 586 to 597 ms on XFS, which answers it by
  sharing (no disk of its own either). On tmpfs, which shares no blocks,
  it takes 1039 to 1101 ms, against 755 to 918 ms read and written with
  each piece hashed on its way. A copy the hash must read again is slower
  than one that hashes as it copies. So the writer shares blocks or reads
  and writes, and never copies within the kernel; on tmpfs the shared way
  is refused and reads and writes (696 to 888 ms).
- **A connection:** with a silent first family, the connection is made in
  250 to 253 ms, the attempt delay, with one address of each family or two
  of each. The step it replaced gave the first of two addresses 2/3 of the
  time to connect, 6.7 s of the OCI client's 10 s. With two of each in the
  resolver's order, it gave the two silent ones 5.3 s and 2.7 s: 8.0 s
  before an address that answers was tried. Those figures are computed
  from its shares, which a silent address waits out whole.

---

## Input and hardware

- **Hardware:** Azure build VM atomos-build19, AMD EPYC 9V45, 64 vCPUs,
  SHA-NI, Linux 6.12.122 (Debian 13 cloud kernel). `/srv/work` is XFS on
  a RAID 0 of NVMe disks (`/dev/md127`); `/tmp` is tmpfs.
- **Load, before and after each series** (`/proc/loadavg`, the
  one-minute average; at most five minutes were waited for it to fall
  under 2 before each series):
  - hashing: 7.0 before, 11.5 after;
  - the disk on XFS: 103.9 before, 95.6 after;
  - the disk on tmpfs: 17.8 before, 65.0 after;
  - the connection: 36.3 before, 76.6 after.
- **No quiet machine.** The coordinator asked for this take on
  atomos-build9 at a load under 2. The VM tools keep atomos-build9 for
  QA's landing gates and refuse it to a lane. They picked atomos-build19
  as the least loaded of the others, and other lanes' work kept it above
  2 throughout. So this take, like the two before it, departs from §5d
  rule 45's quiet machine. The comparisons are within each run, the ways
  taken in turn, and the loads are said. The hash's floor in memory, the
  space taken and the connection's 250 ms bound do not depend on the
  load.
- **Space:** `/srv/work` is one file system for every lane on the VM,
  so its free blocks also fall by what other lanes write during a round,
  and XFS frees a removed file in the background. So the disk file's own
  space is read from its extents: the bytes of its unshared extents
  (`FS_IOC_FIEMAP`, after the file reached its disk), which no other
  writer changes. The free blocks are given beside them, signed, each
  reading after `syncfs(2)`, which makes XFS finish what it frees.
- **Toolchain:** rustc 1.101.0, the workspace's release profile.
- **Hashing:** a file of 1 GiB written by the test (`tempfile`, in `/tmp`),
  in the page cache. Seven rounds, the five ways taken in turn, the one
  first changing every round:
  - `std::io::copy` into a writer that feeds the digest: the former way of
    `atomos-engine`'s pool, the manifest's digest and the device writer;
  - pieces of 64 KiB, 256 KiB, 1 MiB and 4 MiB through
    `atomos_cryptography::digest::in_pieces`.

  The fastest and the median of the seven. Then the same gibibyte in
  memory hashed at once, seven times.
- **A disk's system:** a system file of 1 GiB written and synced, held as
  `atomos install` holds a build's file (`Held::opened`, hashed once). It
  is then streamed into a new disk file at 1 MiB. Nine rounds, the three
  ways in turn, each first three times:
  - `streamed`: blocks shared where the file system can, the rest of a
    block written, then read back and hashed;
  - `by_reading`: read and written in pieces of 1 MiB, each hashed on a
    thread of its own while it is written (as measured here; each piece is
    hashed in turn since 2026-12-27, until roadmap M15.142 measures the
    thread on a quiet host);
  - `copy_file_range(2)` to its end, then read back and hashed. This way
    is kept in the test alone, so that its rows can be taken again.

  Each way is made to reach its disk (`sync_all`) and timed. Its space is
  the bytes of the disk file's unshared extents, and the fall of
  `statvfs(2)`'s free blocks between two readings each after `syncfs(2)`;
  `du` counts a shared block in every file it is in.
- **A connection:** two loopback listeners.
  - The silent family: a listener whose queue of one is full (two
    connections taken, Linux's backlog and one more), so that the kernel
    drops every SYN after them, as a network that swallows a family does.
  - The answering family: a listener that answers.

  21 runs each of `raced`, with the attempt delay of 250 ms and a bound of
  10 s.

## Command lines

Two runs on atomos-build19, each through `VM_HOST=atomos-build19
vm-run.sh <worktree> -- bash -c '...'` in the lane filehashing's tree.
Both begin with these lines, which wait at most five minutes for a
one-minute load under 2 and write the load before and after each series:

```
set -u
M=/srv/work/blocks/atomos-filehashing-0370
quiet() {
  for i in $(seq 1 20); do
    read -r one rest < /proc/loadavg
    if awk -v l="$one" 'BEGIN { exit !(l < 2) }'; then echo "== load before $1: $one $rest"; return 0; fi
    sleep 15
  done
  echo "== not under 2 in 5 minutes, before $1: $(cat /proc/loadavg)"
}
after() { echo "== load after $1: $(cat /proc/loadavg)"; }
nproc; uname -r; findmnt -no FSTYPE,SOURCE /srv/work; findmnt -no FSTYPE /tmp
```

The hashing and the connection (the first run, `VM_RUN_TIMEOUT=3600`;
its disk series, taken before the space was read from the extents, are
replaced by the second run's):

```
cargo test --release --locked -p atomos-cryptography -p atomos-cli -p atomos-https --lib --no-run 2>&1 | tail -3 || exit 1
quiet hashing; cargo test --release --locked -p atomos-cryptography --lib -- --ignored --nocapture --test-threads 1 a_gibibyte_hashed_through_8_kib_and_through_larger_pieces; after hashing
quiet connection; cargo test --release --locked -p atomos-https --lib -- --ignored --nocapture --test-threads 1 a_connection_where_one_family_never_answers; after connection
```

(The `|| exit 1` there never fires: the pipe's status is `tail`'s. A
failed build would have failed each series' own `cargo test` instead.)

The disk (the second run, `VM_RUN_TIMEOUT=2400`):

```
cargo test --release --locked -p atomos-cli --lib --no-run || exit 1
mkdir -p "$M"
quiet disk-xfs; TMPDIR="$M" cargo test --release --locked -p atomos-cli --lib -- --ignored --nocapture --test-threads 1 a_gibibyte_system_streamed_by_shared_blocks_and_read_and_written; after disk-xfs
quiet disk-tmpfs; TMPDIR=/tmp cargo test --release --locked -p atomos-cli --lib -- --ignored --nocapture --test-threads 1 a_gibibyte_system_streamed_by_shared_blocks_and_read_and_written; after disk-tmpfs
rmdir "$M"
```

## Results

Hashing a gibibyte (ms, fastest and median of seven, load 7.0 to 11.5):

| Way | This take | Earlier takes (load 5.5; 6 to 16) |
|---|---|---|
| `std::io::copy`, 8 KiB | 649.9, 652.8 | 638.8, 639.5; 645.6, 646.8 |
| pieces of 64 KiB | 587.6, 588.6 | 548.4, 550.6; 572.6, 574.6 |
| pieces of 256 KiB | 579.5, 581.7 | 537.4, 538.5; 567.5, 577.0 |
| pieces of 1 MiB | 581.7, 584.6 | 536.1, 537.8; 565.3, 567.6 |
| pieces of 4 MiB | 583.7, 586.6 | 537.6, 538.9; 563.9, 591.1 |
| in memory, no read | 482.7, 483.7 | --; 485.2, 486.7 |

A gibibyte's system into a disk's file (ms, fastest and median of nine;
the disk file's own MiB by its unshared extents, median, "--" where the
file system maps none; MiB the free blocks fell, median):

| File system (load) | Shared, read back | Read and written, hashed on its way | `copy_file_range`, read back |
|---|---|---|---|
| XFS (95.6 to 103.9) | 586.6, 589.4; own 0; fell 17 | 896.0, 1159.0; own 1923; fell 1984 | 586.1, 596.6; own 0; fell 0 |
| tmpfs (17.8 to 65.0) | 695.8, 887.6; own --; fell 1024 (refused: read and written) | 755.3, 917.5; own --; fell 1024 | 1038.8, 1100.8; own --; fell 1024 |

The earlier takes, six and five rounds with the free blocks' fall
clamped at nought and read without `syncfs(2)`, agree in time:
- XFS: shared 571 to 693 ms, `copy_file_range` 569 to 602 ms, read and
  written 863 to 1219 ms;
- tmpfs: `copy_file_range` 993 to 1036 ms against 684 to 726 ms read and
  written.

A connection whose first family never answers (ms, of 21; fastest,
median, slowest; load 36 to 77):
- one silent and one answering: 250.6, 251.5, 252.7;
- two silent, then two answering: 250.3, 251.5, 253.0.

The earlier takes gave 250.2 to 251.4.

## What was not measured

- **A cold read from disk.** The hash's input in these runs is in the
  page cache, as it is right after a build or a verification. A cold read
  is bound by the disk and its readahead, which the piece's size does not
  change beyond 256 KiB.
- **The example runner's virtual machine disk** (`atomos installer write
  runner.img`). It does not stream its system from a held file. The
  writer of a virtual machine's disk, `atomos install` and a test's disk
  read the system into memory and write it among the layout's extents
  (`atomos_image::disk::System`), so they neither share blocks nor change
  with this block. An installer medium written into a file, and the image
  laid out beside a device before it is written onto it, stream the
  system and share. Making every disk stream its system from the build's
  files, then measuring the example runner's raw disk time and `du`, is
  the part of roadmap M15.121 still waiting.
- **The step that raced no connections.** It is removed, and its wait for
  a silent address is its share by construction: a blocking `connect`
  with a timeout waits it out whole.
