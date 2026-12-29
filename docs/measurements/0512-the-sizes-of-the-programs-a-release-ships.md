# 0512 -- the sizes of the programs a release ships

**Date:** 2026-12-29
**Question:** How many bytes is each program a release ships -- the 43
programs an image carries, the Desktop's and those beside it, and the
`atomos` command line -- as the release builds it, and to what bound does
each program's row of `ci/budgets.tsv` hold it, so that the `package`
stage's `package/hardening` (`atomos_ci::hardening`, roadmap M0.298)
fails a program that grows past it? The sizes were budgets each crate
declared until the coordinator's ruling of 2026-12-29 (foldtrainb4): they
are rows of the one table of budgets (decision 0279 section 4,
C-BUDGETS-1 to C-BUDGETS-3), and eleven of the programs had no budget at
all.
**Answer:** **44 programs, 96,880,264 bytes together**, from 361,136 bytes
(`atomos-connection-table`) to 24,774,656 (`atomos`); each row a count
gate of bytes, `<=` its size and 10 %, rounded up to 64 KiB -- 10.0 % to
27.0 % above the size, the most for small programs, where the 64 KiB
step is the larger part. The bound is the one M0.298 first set
(2026-12-26): room for the ordinary work between two measurements, while
a program grown by a tenth is seen, its growth mended or granted by the
owner (C-BUDGETS-2).
Built again on another build VM of the same kind into a fresh target
directory, every one of the 44 is the same size to the byte.

## Input

The tree of block programhardening on develop fb96b963e0 (2026-12-29),
roadmap M0.298 laid on it, which changes of what the programs compile
the table of programs alone: its `size_budget` field taken out, its
command lines added. The programs are those of
the release set, `crates/atomos-epoch/data/release-set.tsv`, of the kinds
`command-line`, `beside` and `desktop`; its kind `release-tool` is a tool
the release is made with and ships nothing.

## Hardware

Two Azure build VMs of one kind: AMD EPYC 9V45, 64 logical processors,
251 GiB of memory, Debian 13, kernel 6.12.122+deb13-cloud-amd64; rustc
1.101.0 (4fe83d837 2026-12-22) and cargo 1.101.0 (6b5fa4792 2026-12-16),
the pinned toolchain. A program's bytes follow from its source, its
dependencies' locked versions, the toolchain and the release profile; the
two machines built every program to the same size.

## Command lines

From the block's directory, on the VM:

```sh
nice -n 19 cargo xtask release programs --target-dir "$PWD/target"
```

the one build of a release (decision 0318): every program of the release
set in its profile -- `release`, the compositor `release-compositor` --
its features unified, the revision stated, its source paths written
neutrally, into `target/<profile>/<program>`, the files the `package`
stage reads. Then, for each program of the three kinds:

```sh
stat -c %s "target/$profile/$name"
sha256sum "target/$profile/$name"
```

Each bound is `ceil(size * 1.1 / 65536) * 65536`.

The build was run again on a second build VM, into a target directory
of its own that no build had used (`--target-dir "$PWD/target-repeat-ph"`,
removed after), and each program's size read there alike.

## Results

| Program | Profile | Bytes | Bound | Headroom |
| --- | --- | --- | --- | --- |
| `atomos` | release | 24,774,656 | 27,262,976 | 10.0 % |
| `atomos-archive-manager` | release | 2,288,920 | 2,555,904 | 11.7 % |
| `atomos-archive-reader` | release | 645,880 | 720,896 | 11.6 % |
| `atomos-calculator` | release | 2,937,896 | 3,276,800 | 11.5 % |
| `atomos-calculator-answers` | release | 742,032 | 851,968 | 14.8 % |
| `atomos-camera` | release | 1,807,536 | 2,031,616 | 12.4 % |
| `atomos-clipboard-history` | release | 554,408 | 655,360 | 18.2 % |
| `atomos-clocks` | release | 4,841,752 | 5,373,952 | 11.0 % |
| `atomos-clocks-alarms` | release | 2,850,984 | 3,145,728 | 10.3 % |
| `atomos-compositor` | release-compositor | 4,876,264 | 5,373,952 | 10.2 % |
| `atomos-connection-table` | release | 361,136 | 458,752 | 27.0 % |
| `atomos-console` | release | 1,399,592 | 1,572,864 | 12.4 % |
| `atomos-console-host` | release | 655,176 | 720,896 | 10.0 % |
| `atomos-dyndns` | release | 1,610,960 | 1,835,008 | 13.9 % |
| `atomos-feeds` | release | 1,626,640 | 1,835,008 | 12.8 % |
| `atomos-files` | release | 2,680,224 | 2,949,120 | 10.0 % |
| `atomos-files-thumbnailer` | release | 924,080 | 1,048,576 | 13.5 % |
| `atomos-greeter` | release | 775,712 | 917,504 | 18.3 % |
| `atomos-ingress` | release | 1,402,408 | 1,572,864 | 12.2 % |
| `atomos-init` | release | 669,256 | 786,432 | 17.5 % |
| `atomos-keyring` | release | 1,090,088 | 1,245,184 | 14.2 % |
| `atomos-login` | release | 2,952,240 | 3,276,800 | 11.0 % |
| `atomos-node` | release | 2,410,720 | 2,686,976 | 11.5 % |
| `atomos-node-health` | release | 515,120 | 589,824 | 14.5 % |
| `atomos-picture-loader` | release | 1,484,632 | 1,638,400 | 10.4 % |
| `atomos-pools` | release | 473,808 | 524,288 | 10.7 % |
| `atomos-power` | release | 840,480 | 983,040 | 17.0 % |
| `atomos-realtime` | release | 688,632 | 786,432 | 14.2 % |
| `atomos-reflect` | release | 728,024 | 851,968 | 17.0 % |
| `atomos-search` | release | 1,149,176 | 1,310,720 | 14.1 % |
| `atomos-search-feed` | release | 563,152 | 655,360 | 16.4 % |
| `atomos-secret-service` | release | 876,824 | 983,040 | 12.1 % |
| `atomos-session-manager` | release | 667,960 | 786,432 | 17.7 % |
| `atomos-setup` | release | 1,391,120 | 1,572,864 | 13.1 % |
| `atomos-shell` | release | 2,217,648 | 2,490,368 | 12.3 % |
| `atomos-sound-recorder` | release | 1,787,104 | 1,966,080 | 10.0 % |
| `atomos-system-monitor` | release | 1,730,656 | 1,966,080 | 13.6 % |
| `atomos-system-settings` | release | 2,187,552 | 2,424,832 | 10.8 % |
| `atomos-test-setup` | release | 707,712 | 786,432 | 11.1 % |
| `atomos-testd` | release | 5,924,856 | 6,553,600 | 10.6 % |
| `atomos-text-editor` | release | 3,107,840 | 3,473,408 | 11.8 % |
| `atomos-time` | release | 2,208,072 | 2,490,368 | 12.8 % |
| `atomos-trial-generator` | release | 370,184 | 458,752 | 23.9 % |
| `atomos-update` | release | 2,638,656 | 2,949,120 | 11.8 % |
| `atomos-wake` | release | 450,208 | 524,288 | 16.5 % |

## Reading

A program's size is a count: the same tree and toolchain build the same
bytes, so a row's bound needs no room for noise, and its headroom is a
choice, not a margin of error. Ten per cent is the room M0.298 gave the
crates' own budgets on 2026-12-26: a change of ordinary size passes, a
program grown by a tenth fails the `package` stage, naming both sizes and
the row. A looser bound is the owner's grant (C-BUDGETS-2); a
program a release ships with no row fails as well, so that the eleven
without a budget before -- `atomos-calculator-answers`,
`atomos-clipboard-history`, `atomos-console-host`, `atomos-greeter`,
`atomos-login`, `atomos-node-health`, `atomos-picture-loader`,
`atomos-power`, `atomos-search`, `atomos-search-feed` and `atomos-setup`
-- are held from now as the others. Ruling 4(b) of 2026-12-27 -- growth
against the last release refused unless accepted, `ci/size-accepted.tsv`
-- is withdrawn: a bound moves only as C-BUDGETS-2 says.

## Added at the fold (2026-12-29, train foldtrainb4p3)

`atomos-test-setup` reached the release set on develop after fb96b963e0,
so the table above had no row of it and the test that holds the release
set to the table failed. Its size was read as above, by the same command
on the train's tree on develop 302e55f72db (build5, the pinned
toolchain): 707,712 bytes, sha256
9ce95dfaeea1914ea4df01962226402bf189d051a42fd0391a5a8522a670e1a7; its row
is the same rule's, 786,432.

## Measured again at the fold (2026-12-29, train foldtrainb4p3)

Six programs had grown past their rows of the table above by the time the train was laid on
2a2baa79218f, and the test that holds the release set to the table failed. Each was read again
by the same command on the train's tree (build5, the pinned toolchain), and its cause by the
program built stripped of nothing, its sections (`size -A`) and its symbols by crate
(`nm -S`), on fb96b963e0, on 2a2baa79218f and on the train. Each row is the same rule's,
the size and 10 %, rounded up to 64 KiB, and says why the program grew:

| Program | Profile | Bytes at fb96b963e0 | Bytes now | Bound now | Headroom | Why it grew |
|---|---|---|---|---|---|---|
| `atomos-keyring` | release | 1,090,088 | 1,412,984 | 1,572,864 | 11.3 % | Past fb96b963e0's row by develop's growth: the TPM context's tss-esapi 7.7 links regex for the emulator's TCTI, which only tests use (NetworkTPMConfig::from_str; finding b4p3-1), until tpmemulatorout puts the emulator behind a test-only feature and the row is measured again |
| `atomos-pools` | release | 473,808 | 802,368 | 917,504 | 14.3 % | Past fb96b963e0's row by develop's growth in function: the pools program took over the units' shell work (atomos-pools-model, atomos-zfs-model, atomos-zfs) |
| `atomos-power` | release | 840,480 | 986,072 | 1,114,112 | 13.0 % | Past fb96b963e0's row by develop's growth in function: one accept loop for every socket service (atomos-serving and atomos-event-loop linked) and one typed rule of who may call (atomos-peer), +136,080 bytes stripped on develop, +9,344 by this train |
| `atomos-secret-service` | release | 876,824 | 1,020,848 | 1,179,648 | 15.6 % | Past fb96b963e0's row by develop's growth in function: one accept loop for every socket service (atomos-serving and atomos-event-loop linked) and one typed rule of who may call (atomos-peer), +134,960 bytes stripped on develop, +8,864 by this train |
| `atomos-setup` | release | 1,391,120 | 1,581,320 | 1,769,472 | 11.9 % | Past fb96b963e0's row by growth in function: this train's driverlessdevices (roadmap M8.46, a used device without a driver said before installing; atomos-hardware's devices and drivers) +114,512 bytes stripped, develop's atomos-hardware and atomos-image +75,232 |
| `atomos-update` | release | 2,638,656 | 4,230,000 | 4,653,056 | 10.0 % | Past fb96b963e0's row by develop's growth: the TPM context's tss-esapi 7.7 links regex for the emulator's TCTI, which only tests use (NetworkTPMConfig::from_str; finding b4p3-1), until tpmemulatorout puts the emulator behind a test-only feature and the row is measured again |

The rows of `atomos-keyring` and `atomos-update` are measured again once the TPM emulator is
behind a test-only feature; the growth of the others is function the programs gained.

## Two programs new on develop (2026-12-31, train foldtrainb4p3)

`atomos-network-manager` and `atomos-operations` came to the release set on develop after the
table above, and the test that holds the release set to the table failed on the train laid on
e5c1bdebbbc. Each was read on the train's tree (atomos-build7, the pinned toolchain), built by
`cargo build --locked --release`, the profile the release builds them with. Each row is the same
rule's, the size and 10 %, rounded up to 64 KiB:

| Program | Profile | Bytes | Bound | Headroom |
|---|---|---|---|---|
| `atomos-network-manager` | release | 4,118,128 | 4,587,520 | 11.4 % |
| `atomos-operations` | release | 1,229,680 | 1,376,256 | 11.9 % |

## Two programs new on cut 7 (2026-12-31, train foldtrainb4p3)

`atomos-lease-names` and `atomos-unbound-reload` came to the release set with cut 7, and the
test that holds the release set to the table failed on the train laid on lj-cut7 1e482aeb1c7.
Each was read on the train's tree (atomos-build14, the pinned toolchain), built by
`cargo xtask release programs`, the profile the release builds them with. Each row is the same
rule's, the size and 10 %, rounded up to 64 KiB:

| Program | Profile | Bytes | Bound | Headroom |
|---|---|---|---|---|
| `atomos-lease-names` | release | 686,360 | 786,432 | 14.6 % |
| `atomos-unbound-reload` | release | 381,128 | 458,752 | 20.4 % |
