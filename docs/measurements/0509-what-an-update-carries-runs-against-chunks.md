# 0509 -- What an update carries: the packs' runs against chunks of the image

**Date:** 2026-12-29
**Question:** On real update pairs, does content-defined chunking of the
system image carry less than the packs' per-file runs (the pack format,
roadmap M2.23) -- the runs of the new release a machine lacks (roadmap
M9.74) -- on the wire, or apply faster on the machine, by more than a
fifth (chunking below four fifths of the runs' figure, over the pairs
together)? And how long does the build's verity step take, hashed in
parallel by block range (roadmap M15.109; primitivesplan R4 and F-C (a),
the coordinator's; the check of
artifactformat-report section 3.1's figure, on which 04-pieceformat marks
roadmap M9.62's FastCDC chunks absorbed by M9.74)? The packs are
04-pieceformat's, with the decision it writes, not yet landed: measured as
its brief and that report describe them.
**Answer:** **Chunking does not beat the runs by a fifth, on the wire or
in applying.** Over the ten pairs together, the best chunking measured --
FastCDC at 16 KiB over the image of the packs' runs, the same bytes the runs
build -- carries **1.00** of the runs' bytes; over the images as shipped,
chunks carry 1.86 to 1.98 of the runs, 1.00 to 1.08 without the one pair
whose writer changed its block size between the versions. A pair alone
goes from 0.92 (a three-day update, four package upgrades) to 1.96 (one
night of the laptop's nightlies; Bluetooth added to a configuration):
chunks carry up to 8 % less where hundreds of megabytes change, and up to
twice as much where little does, because the index of the whole image
travels with every update (0.67 MB at 64 KiB, 10.7 MB at 4 KiB for a
1 GB image) and a change anywhere in a compressed block changes all its
bytes, so the chunks over it carry at least the whole block. Three of the
ten pairs are compositions of three others (v1..v3, v2..v4, v1..v4); over
the seven that share no update the best chunks carry 1.01 of the runs.
Applying, over the ten pairs on twelve processors of a build VM (not the
device class: see Not measured), takes 1.04 (64 KiB) and 1.12 (16 KiB)
of the runs' time where the machine keeps its running image's chunk
index, and 1.52 and 1.62 where it cuts the running image again. The runs
themselves, timed twice by the same method, took 11.17 and 10.10 s; set
against the other of the two, a kept index is 0.94 (64 KiB) and 1.24
(16 KiB) of the runs, so it cannot be told apart from the runs here, while cutting the image
again (1.37 to 1.79 either way) is slower by more than that spread.
**The packs' figure is checked**: one night (v3 to v4) is 9.35 MB by
runs (artifactformat: 7.7 MB per file, 7.8 to 8.0 MB estimated for the
runs; the difference is the squashfs tables and the packs' tables of
contents, which it left out) against 31.87 MB by 64 KiB chunks of the
shipped image (artifactformat: 30.9 MB). Naming each compressed block of a
run by its own digest would carry 0.97 of the runs. **The build's verity
step takes a third of a second on twelve threads:** on a 1 GB image, its
parity included, 0.35 s (0.34 to 0.45) on twelve, the test laptop's
count, 2.09 s on one and 0.15 to 0.20 s on sixty-four. The build's
critical path it is a share of was not measured (roadmap M0.322).

**Not reproducible:** the laptop's nightlies are the test laptop's images, and
N4's archive state is read from that machine's lock list, a person's machine's,
which is not public; the lab's scripts of runs 2 to 7, which carry that lock
list, and the runs' raw output, which names the measuring account, are not in
the repository.

## Input

Two sets of images, each pair an older and a newer version of one
machine's system image (the slot's squashfs, without the UKI, which both
methods would carry apart).

**The laptop's nightlies**, the test laptop's own release history before
its images were built on it: the root squashfs of four builds of its
configuration (`laptop`), the files artifactformat measured (SHA-256
beginning 82bf36e5d38fc83a, 3b540b31d229a2ff, a7e4635fb8508c04 and
6b95a99e5a6a530d). Written by atomos's writer of the time: 128 KiB blocks,
zstd 15, fragments.

| Version | Built | Files | Image |
| --- | --- | ---: | ---: |
| v1 | 2026-12-09 | 29,112 | 743.1 MB |
| v2 | 2026-12-12 16:55Z | 31,085 | 757.2 MB |
| v3 | 2026-12-12 19:42Z | 33,933 | 794.2 MB |
| v4 | 2026-12-13 08:11Z | 34,825 | 800.7 MB |

**The laptop-desktop example**, built for this measurement on a build VM
by each version's `atomos build`, with one pair of keys for every build
(`atomos key create pcr-policy` and `secure-boot-db`) and one build cache.

| Image | Version | Writer | What it is |
| --- | --- | --- | --- |
| N0 | develop fb96b963e0 (2026-12-28 23:05) | 64 KiB blocks | the example as it is; its lock list made by the build: Debian's archive of 2026-12-29, kernel 6.12.122 |
| N1 | fb96b963e0 | 64 KiB | N0's project and lock list, `retention.security_evidence` 90d made 180d |
| N2 | fb96b963e0 | 64 KiB | N0's, `hardware` with `bluetooth` added and its `state-in-memory` warning acknowledged |
| N3 | develop 8e9f68344f (2026-12-28 01:53) | 128 KiB | the example as that version has it (its comments alone differ), N0's lock list in that version's form |
| N4 | fb96b963e0 | 64 KiB | the example with the archive's state of 2026-12-12 (the release files and indexes of the laptop's lock list of that day, no package): kernel 6.12.121 |

Every N image is zstd 15 with fragments. The pairs, and what changed
(packages from each tree's `var/lib/dpkg/status`, files by content):

| Pair | Kind | Packages | Files changed or new |
| --- | --- | --- | ---: |
| v1..v2 | atomos update and package update, three days | 4 upgraded, 16 added | 2,018 |
| v2..v3 | configuration edit (PostgreSQL added) and atomos update, three hours | 12 added | 2,867 |
| v3..v4 | one night: atomos update, the image's rules for documentation changed | 2 added | 917 |
| v1..v3 | two of the above | 4 upgraded, 28 added | 4,881 |
| v2..v4 | two of the above | 14 added | 3,772 |
| v1..v4 | four days | 4 upgraded, 30 added | 5,786 |
| N0..N1 | configuration edit, a setting | none | 2 |
| N0..N2 | configuration edit, Bluetooth | 5 added | 187 |
| N3..N0 | atomos update, one day of develop, the writer's block size changed (e928c355090) | 2 added | 1,364 |
| N4..N0 | package update with a kernel update, 2026-12-12 to 2026-12-29 | 13 upgraded, 1 added, 1 removed; kernel 6.12.121 to 6.12.122 | 4,518 |

The laptop's nightlies hold no kernel update (6.12.121 in all four); N4..N0
is the one.

## Hardware

An Azure build VM: AMD EPYC 9V45, 64 logical processors, 251 GiB of
memory, four NVMe disks as one RAID 0 with XFS (`dd if=/dev/zero bs=4M
count=256 oflag=direct conv=fsync`: 4.4 GB/s), Debian 13, kernel
6.12.122+deb13-cloud-amd64, libzstd 1.5.7 (Debian's), unsquashfs 4.6.1.
Shared with other lanes: the load average was 8 to 69 during the first
runs and 37 to 119 during the last (run 8), as each line of the raw output
says. The apply runs were confined to twelve processors (`taskset -c
0-11`), the test laptop's count; the times are this machine's under that
load, not the laptop's.

## Method

A prototype in Rust, scratch and not part of the workspace (`deltalab`,
built in a checkout of this tree against its `atomos-image`,
`atomos-openssl` and `atomos-syscall` and the workspace's `zstd`), run on
the build machine from a checkout of the tree. The lab's files lie in
[0509-what-an-update-carries-runs-against-chunks/](0509-what-an-update-carries-runs-against-chunks/),
as they ran with the paths made the repository's: the prototype as
[`lab/Cargo.toml.txt`](0509-what-an-update-carries-runs-against-chunks/lab/Cargo.toml.txt)
and
[`lab/src/main.rs.txt`](0509-what-an-update-carries-runs-against-chunks/lab/src/main.rs.txt),
laid in the checkout as `lab-deltaupdates/Cargo.toml` and
`lab-deltaupdates/src/main.rs` (named `.txt` here so that no rule of the
workspace's reads them), the first build's script
[`build1.sh`](0509-what-an-update-carries-runs-against-chunks/build1.sh),
the last run's
[`run8.sh`](0509-what-an-update-carries-runs-against-chunks/run8.sh) and
the tables' reader
[`table.py`](0509-what-an-update-carries-runs-against-chunks/table.py).

- **Trees.** Each image unpacked by `unsquashfs -q -n -no-xattrs -d <tree>
  <image>` (a reference tool on the VM, to read the shipped images; nothing
  of atomos asks it), every regular file read.
- **Runs (the pack format, roadmap M2.23; what an update carries,
  M9.74).** Each file's content named by its SHA-256 and stored as
  04-pieceformat's item 2 says: every 64 KiB block compressed alone at
  zstd level 19 (stored raw where that is not smaller, as squashfs does),
  no fragment;
  one run per distinct content. An update carries every run of the new
  image whose content the old one lacks; the new image's squashfs tables
  (the shipped image's `inode_table_start` to `bytes_used`, zstd 19 again:
  an estimate of the tables a no-fragment image has); and the table of
  contents of every pack whose entries changed, a pack per Debian package
  (`var/lib/dpkg/info/*.list`, merged `/usr` folded; files of no package
  one pack), each entry its path, its mode, an owner (root's: the unpacked
  tree does not keep owners), both digests, its length and every block's
  size, the pack zstd 19.
- **Blocks.** The same, but each compressed block of a run named by its
  own digest and carried only where the old image lacks it: what naming
  the packs' runs by block rather than by file would carry.
- **Chunks.** FastCDC (Xia et al., USENIX ATC 2016), normalised chunking
  at level 2 -- a gear hash cut where its top bits are zero, two bits
  harder before the average and two easier after it, between a quarter and
  four times the average -- at averages of 4, 16 and 64 KiB, each chunk
  named by its SHA-256. An update carries every distinct chunk of the new
  image the old one lacks, each zstd 19, and the new image's index at 48
  bytes a chunk (desync's: digest, start, size). Over two images each:
  **image**, the image as shipped; **model**, the image of the packs' runs
  (the superblock, every distinct run in path order, the tables), the
  same bytes the runs build.
- **Apply.** On twelve processors, three rounds each, the page cache of
  the running image and of the fetched data dropped before each
  (`posix_fadvise(POSIX_FADV_DONTNEED)`): the new model image assembled
  from the old one and the fetched data, every fetched run or chunk held to
  its digest, every 4 KiB block read from the running image hashed with
  the salt as dm-verity hashes it on a read, the image written and
  `fdatasync`ed, and its verity partition made by
  `atomos_image::verity::write` and its root held to the release's --
  equal in every round. **runs**: the runs the old image holds, read where
  its tables say; **cdc-chunk-seed**: the running image read whole, cut
  and hashed (desync with a seed and no index); **cdc-kept-index**: the
  old image's chunk index kept, the needed chunks alone read. Chunks at 16
  and at 64 KiB.
- **The build's verity step.** `atomos_image::verity::write` (tree and
  parity) over a shipped image, three rounds on one, twelve and every
  processor.

The command lines, as the scripts run them (`$S` the slot's directory on
the VM, `$L` the prototype):

```sh
# the release programs of each version, then its image
cargo xtask release programs && . ci/release-flags.sh && release_lay "$PWD" target    # fb96b963e0
. ci/release-flags.sh && mapfile -t cfg < <(release_build_config "$PWD") &&
  cargo build --release --workspace --bins "${cfg[@]}" && release_lay "$PWD" target "${cfg[@]}"   # 8e9f68344f
atomos key create pcr-policy --project <project> --machine kq7zvx --keys $S/keys
atomos key create secure-boot-db --project <project> --machine kq7zvx --keys $S/keys
atomos build kq7zvx.atomos.yaml --programs <checkout>/target/release --cache $S/cache \
  --keys $S/keys --output $S/img/<image>/kq7zvx      # 8e9f68344f's takes no --programs
# N1: sed 's/security_evidence: 90d/security_evidence: 180d/' atomos.project.yaml
# N2: hardware: [intel_graphics, audio, wifi, bluetooth], and under acknowledge:
#       - warning: state-in-memory
#         digest: 9ab33ad5c78133d6e09152eb78bcf272e5ce8f5aa5fde7e12eec7b8560c28608
# N3: N0's lock list without its `account` lines, `http://deb.debian.org/` before
#     each archive path, and the `archive` digest that version computes of it
#     (033415ab50ff589067cbf4499ff8896f72b7c87defbef64e9fd057142c8f9a4a)
# N4: N0's lock list's comment, the `release` and `index` lines of
#     the test laptop's atomos.project.lock (2026-12-12), no package, and the
#     `archive` digest today's atomos computes of them
#     (e81ea39b3d9be266096f2808319415144cf5496688e5694e47356452fd54bafc)
# the measurement
unsquashfs -q -n -no-xattrs -d $S/trees/<image> <image file>
$L catalog $S/trees/<image> <image file> $S/cat/<image> 19 65536
$L pair $S/cat/<old> $S/cat/<new> <old image file> <new image file> <old>..<new> $S/trees/<new> chunks
taskset -c 0-11 $L apply $S/cat/<old> $S/cat/<new> $S/slot <old>..<new> 3 <16384|65536>
taskset -c <0|0-11> $L verity <image file> 3      # and without taskset
```

## Results

Bytes on the wire, MB (10^6), the root image alone (runs and blocks from
run 8, chunks from runs 2, 3, 5 and 7):

| Pair | Runs | Blocks | Image 4 KiB | Image 16 KiB | Image 64 KiB | Model 4 KiB | Model 16 KiB | Model 64 KiB | Best chunks / runs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1..v2 | 161.33 | 154.03 | 148.63 | 148.70 | 160.85 | 150.98 | 149.96 | 160.88 | 0.92 |
| v2..v3 | 41.49 | 41.38 | 50.18 | 46.07 | 51.09 | 49.74 | 44.47 | 47.26 | 1.07 |
| v3..v4 | 9.35 | 9.05 | 25.57 | 24.43 | 31.87 | 19.74 | 18.24 | 25.60 | 1.95 |
| v1..v3 | 201.50 | 194.18 | 188.52 | 188.99 | 205.42 | 191.71 | 191.21 | 205.19 | 0.94 |
| v2..v4 | 48.25 | 48.17 | 63.77 | 63.24 | 74.59 | 58.97 | 57.97 | 68.25 | 1.20 |
| v1..v4 | 208.26 | 200.89 | 199.82 | 201.86 | 219.53 | 200.06 | 202.09 | 219.66 | 0.96 |
| N0..N1 | 1.08 | 1.08 | 11.44 | 3.48 | 1.61 | 11.39 | 3.47 | 1.57 | 1.45 |
| N0..N2 | 4.30 | 4.27 | 16.49 | 10.54 | 12.63 | 15.22 | 8.42 | 11.94 | 1.96 |
| N3..N0 | 48.77 | 48.66 | 867.18 | 888.01 | 927.22 | 59.98 | 59.41 | 73.17 | 1.22 |
| N4..N0 | 248.84 | 239.81 | 238.73 | 237.02 | 245.32 | 238.37 | 236.90 | 247.04 | 0.95 |
| **All ten** | 973.17 | 941.52 (0.97) | 1,810.32 (1.86) | 1,812.33 (1.86) | 1,930.14 (1.98) | 996.17 (1.02) | 972.14 (1.00) | 1,060.56 (1.09) |  |
| **All but N3..N0** | 924.41 | 892.86 (0.97) | 943.13 (1.02) | 924.32 (1.00) | 1,002.91 (1.08) | 936.19 (1.01) | 912.73 (0.99) | 987.39 (1.07) |  |
| **The seven that share no update** | 515.16 | 498.28 (0.97) | 1,358.22 (2.64) | 1,358.25 (2.64) | 1,430.59 (2.78) | 545.42 (1.06) | 520.87 (1.01) | 567.46 (1.10) |  |
| **The seven but N3..N0** | 466.39 | 449.62 (0.96) | 491.04 (1.05) | 470.24 (1.01) | 503.37 (1.08) | 485.44 (1.04) | 461.46 (0.99) | 494.29 (1.06) |  |

v1..v3, v2..v4 and v1..v4 are compositions of v1..v2, v2..v3 and v3..v4:
they hold 458.01 of the ten pairs' 973.17 MB by runs, so the rows over
all ten count those updates two or three times and lean towards large
updates, where chunks do best. The rows over the seven count each update
once.

Of the runs' figure, the squashfs tables are 0.73 to 0.81 MB and the
changed packs' tables of contents 0.34 to 0.80 MB a pair; of the chunks',
the index is 0.49 to 0.67 MB at 64 KiB, 1.9 to 2.7 MB at 16 KiB and 7.8 to
10.7 MB at 4 KiB. N3..N0's shipped images differ in their block size: the
version a day before wrote 128 KiB blocks, develop 64 KiB (e928c355090),
so every compressed block of the image is new; its model rows, both
written at 64 KiB, are the update as it is once the format holds still.
The tables of contents first measured with every mode and block size
written as zeros (runs 2 to 7) were 3 to 6 % smaller; run 8's are the
ones above.

Apply, seconds, run 8 (load 37 to 119), three rounds and their median:

| Pair | runs (16 KiB pass) | cdc-chunk-seed 16 KiB | cdc-kept-index 16 KiB | runs (64 KiB pass) | cdc-chunk-seed 64 KiB | cdc-kept-index 64 KiB |
| --- | --- | --- | --- | --- | --- | --- |
| v1..v2 | 1.47, 1.44, 1.65 (1.47) | 2.75, 2.58, 2.27 (2.58) | 1.71, 1.60, 1.53 (1.60) | 0.99, 0.99, 0.82 (0.99) | 1.41, 1.32, 1.29 (1.32) | 1.02, 0.94, 0.88 (0.94) |
| v2..v3 | 1.21, 1.40, 1.26 (1.26) | 2.24, 1.72, 1.93 (1.93) | 1.56, 1.47, 1.49 (1.49) | 0.83, 0.82, 0.89 (0.83) | 1.26, 1.37, 1.63 (1.37) | 0.89, 0.97, 0.89 (0.89) |
| v3..v4 | 0.82, 0.84, 0.81 (0.82) | 1.25, 1.29, 1.46 (1.29) | 0.89, 0.86, 1.02 (0.89) | 0.77, 0.83, 0.80 (0.80) | 1.45, 1.26, 1.11 (1.26) | 0.78, 0.76, 1.01 (0.78) |
| v1..v3 | 1.01, 0.91, 0.82 (0.91) | 1.65, 1.36, 1.29 (1.36) | 1.11, 0.97, 1.17 (1.11) | 0.95, 0.77, 0.89 (0.89) | 1.47, 1.38, 1.30 (1.38) | 0.96, 0.92, 1.06 (0.96) |
| v2..v4 | 1.29, 0.96, 0.85 (0.96) | 2.08, 1.76, 1.63 (1.76) | 1.22, 1.12, 1.04 (1.12) | 1.45, 1.18, 1.05 (1.18) | 1.62, 1.77, 1.50 (1.62) | 1.16, 1.18, 1.03 (1.16) |
| v1..v4 | 0.84, 1.10, 1.09 (1.09) | 1.74, 1.60, 1.84 (1.74) | 1.21, 1.20, 1.32 (1.21) | 1.03, 1.05, 1.09 (1.05) | 1.67, 1.69, 1.62 (1.67) | 1.22, 1.16, 1.13 (1.16) |
| N0..N1 | 1.06, 1.21, 1.25 (1.21) | 1.86, 2.21, 1.94 (1.94) | 1.55, 1.34, 1.33 (1.34) | 1.01, 0.98, 0.99 (0.99) | 1.51, 1.34, 1.42 (1.42) | 0.95, 0.92, 0.94 (0.94) |
| N0..N2 | 1.08, 1.25, 1.36 (1.25) | 2.03, 2.21, 1.71 (2.03) | 1.08, 1.36, 1.13 (1.13) | 1.04, 1.26, 0.89 (1.04) | 1.45, 1.63, 1.46 (1.46) | 0.94, 0.99, 0.85 (0.94) |
| N3..N0 | 1.26, 1.05, 1.07 (1.07) | 1.64, 1.49, 1.47 (1.49) | 1.06, 1.11, 1.09 (1.09) | 1.15, 1.25, 1.04 (1.15) | 1.98, 2.36, 1.94 (1.98) | 1.31, 1.07, 1.58 (1.31) |
| N4..N0 | 1.08, 1.12, 1.42 (1.12) | 1.88, 2.02, 1.93 (1.93) | 1.92, 1.38, 1.54 (1.54) | 1.02, 1.17, 1.18 (1.17) | 1.82, 1.90, 1.82 (1.82) | 1.33, 1.38, 1.43 (1.38) |
| **Sum of medians** | 11.17 | 18.06 (1.62) | 12.51 (1.12) | 10.10 | 15.30 (1.52) | 10.46 (1.04) |
| **The seven that share no update** | 8.20 | 13.19 (1.61) | 9.08 (1.11) | 6.97 | 10.63 (1.53) | 7.18 (1.03) |

The two runs columns are the same method on the same pairs, timed in two
passes of run 8: their sums differ by 10 % (11.17 and 10.10 s), the
spread this machine gives under its load. Set against the other pass, the
chunk methods are 1.79 and 1.24 (16 KiB) and 1.37 and 0.94 (64 KiB) of the
runs. A kept index (0.94 to 1.24) cannot be told apart from the runs;
cutting the running image again (1.37 to 1.79) is slower by more than the
spread.

The parts of every round of run 8, in seconds: the seed read 0.11 to 0.57,
its verification 0.03 to 0.15, the seed's chunking (cdc-chunk-seed) 0.31
to 0.61 and its copy 0.06 to 0.47, the fetched data 0.002 to 0.37, the
write with its `fdatasync` 0.19 to 0.65, the verity partition 0.26 to
0.87. Bytes read from the running image, median: by runs 619 MB (v1..v2,
v1..v3, v1..v4) to 1,034 MB (N0..N1); by cutting it again always the whole
image, 764 to 1,035 MB; with a kept index 616 to 1,034 MB; for N4..N0 786,
1,034 and 794 MB. Earlier apply runs of eight pairs at 64 KiB alone (runs
2, 3, 5 and 7, load 8 to 69) give the same order: sums of medians 7.47
(runs), 11.26 (1.51) and 7.66 (1.03); and run 6, N4..N0 at load 68 to 71,
1.34 to 1.56 s by runs, 2.25 to 2.91 cut again, 1.44 to 1.71 with a kept
index.

The build's verity step, seconds:

| Image | 1 thread | 12 threads | 64 threads |
| --- | --- | --- | --- |
| v4 (800.7 MB) | 1.625, 1.617, 1.614 | 0.250, 0.250, 0.250 | 0.062, 0.063, 0.060 |
| N0 (1,037.8 MB) | 2.094, 2.099, 2.095 | 0.354, 0.336, 0.452 | 0.195, 0.151, 0.161 |

## Reading

- **Small updates, runs by far.** One night of the laptop (v3..v4), a
  setting (N0..N1) and Bluetooth (N0..N2) carry 9.35, 1.08 and 4.30 MB by
  runs, 1.45 to 1.96 times as much by the best chunks. What the runs carry
  there is mostly not runs: the squashfs tables (0.74 to 0.81 MB) and the
  changed packs' tables of contents (0.34 to 0.52 MB) are all but 1.5 kB
  of a setting's 1.08 MB. Chunks carry their index of the whole image
  every time: at 4 KiB the index alone (10.6 and 10.7 MB) is ten times a
  setting's runs and more than twice Bluetooth's, and nearly a night's
  (8.2 against 9.35 MB).
- **Large updates, chunks a little.** Where hundreds of megabytes change
  (v1..v2, v1..v3, v1..v4, N4..N0) chunks at 4 to 16 KiB carry 4 to 8 %
  less. Naming each compressed block by its digest (**blocks**) takes back
  most of it (v1..v2: runs 161.33, blocks 154.03, best chunks 148.63): the
  rest is where a changed file keeps whole compressed blocks of its old
  self at other offsets. Over all pairs, blocks carry 0.97 of the runs.
- **A changed format is a whole image for both.** Where the writer changed
  its block size between the versions (N3..N0), chunks of the shipped image
  carry 84 to 89 % of it. Runs named by their uncompressed content
  recognise what a machine holds, but their stored bytes are new as well:
  an image bit for bit the release's needs the release's blocks, which is
  why the pack format pins the compressor and changes it only on purpose. The model
  rows, both at 64 KiB, are the day's update with the format held still.
- **A kernel update is its modules.** N4..N0, Debian's kernel 6.12.121 to
  6.12.122 among seventeen days of the archive, carries 248.84 MB by runs
  and 236.90 MB by the best chunks: every module is built anew and lies
  under another directory, named by the kernel's release. Both find by
  content what kept its bytes; a delta matched by path (`zstd --patch-from`
  of the same path) would find none of the modules (artifactformat section
  3.1).
- **Applying is about a second here for runs and a kept index, and half as
  much again where the running image is cut anew.** The write and the
  verity partition are the same bytes for every method. Cutting the
  running image again adds its chunking (0.31 to 0.61 s), the copy of its
  chunks, and a read of the whole image where runs and a kept index read
  what the new image keeps of it (for N4..N0, 1,034 MB against 786 and 794
  MB): on a slower disk than this machine's, that read grows the gap.
- **Not measured:** the UKI (both would carry its changed sections apart,
  M2.23 and M9.74); a `zstd --patch-from` against the running image, the
  other shift-tolerant delta the study named (primitivesplan section 4.8);
  the build's critical path, of which the verity step is a share; and
  apply time on the device class the brief names -- the test laptop, or a
  VM with its disk's rate. The times above are a build VM's RAID 0 of four
  NVMe disks (4.4 GB/s) and twelve of its sixty-four processors under
  other lanes' load. Lanes put nothing on the test laptop, no figure of its
  USB disk's rate is recorded, and on the build VMs a lane's user units
  can bound processors and memory but not I/O (the user manager on
  atomos-build20 delegates `cpu memory pids`, no `io`, read 2026-12-29).
  The apply on the device class stays open in roadmap M15.109.
