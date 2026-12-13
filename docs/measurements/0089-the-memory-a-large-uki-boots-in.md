# 0089 -- The memory a large UKI boots in

**Date:** 2026-12-12

> **Changed 2026-12-13** (Q-403, [decision
> 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)): the
> system left the UKI for a slot of its own, and a UKI that starts from one is
> a kernel, a small initramfs and a command line, about forty megabytes. The
> memory rule below held only for a UKI that still carried its system -- a
> machine's booted over the network, which had no slot (Q-404). **Changed
> again 2026-12-13** (decision 0063): there is no network boot, no UKI
> carries its system, and the rule and `large-boot-image` are gone (roadmap
> M20.2); this measurement is kept as a record. A machine that reads its
> system from its slot gets what it needs, as Q-289 had it: the boot image
> three times and a gibibyte to run in (`testing::plan::memory`). The
> measurement stands as it was taken.
>
> **Changed again 2026-12-13** (Q-404, [decision
> 0063](../decisions/0063-one-machine-type.md)): there is no network boot,
> so no UKI carries its system; the memory rule and `large-boot-image` go
> with it (roadmap M20.2).
**Question:** `atomos test` gave an image three times its UKI and a
gibibyte. A laptop's UKI of 834 MB got 3584 MiB, where QEMU's PC puts 3 GiB
below 4 GiB and half of one above; it booted once and, on the breaking run's
boot, its EFI stub said `Failed to load initrd: 0x8000000000000009` (out of
resources) and the firmware went on to the network. What has to fit below
4 GiB, what else does a boot need, which machine type holds up, and can
Debian trixie's kernel, loaded by systemd's stub, place the initrd above
4 GiB?
**Answer:** **Below 4 GiB go the firmware's copy of the UKI and systemd-stub's
copy of the initrd: on x86 the stub allocates below 4 GiB, whatever lies
above. The kernel's EFI stub then places the kernel at random (KASLR) and
copies the initrd once more, into one piece anywhere -- above 4 GiB too,
which it does where nothing fits below. Where the kernel broke the only
piece large enough, the boot fails: on one boot and not the next, which is
the second boot QA saw.** With `nokaslr` every boot of a cell is the same,
and boots. `memory` is now 3.5 GiB and the UKI twice, in quarters of a
gibibyte: on QEMU's PC always 3 GiB below 4 GiB -- the line never moves --
and above it room for two copies of the initrd and the kernel, so that one
piece is left whichever the kernel broke. 850 MB and 1.0 GB UKIs booted 40
of 40 times at it. `pc` stays `atomos test`'s machine: `q35` puts only
2 GiB below 4 GiB from 2.75 GiB on. **From 1 GiB on, OVMF does not load a UKI
at all**, whatever the memory.

---

## Method

Develop 68a326b7 with the measurement test of this change,
`a_large_uki_boots_where_its_initrd_finds_room_and_says_where` in
`crates/atomos-testkit/tests/qemu.rs`. It builds each UKI the way the
acceptance tests build theirs (`uki_of`): Debian's `linux-image-amd64`
(6.12.121-1) and `systemd-boot-efi` (257.13-1~deb13u1) out of the archive,
a busybox guest whose `/init` says where the kernel found the initrd
(`RAMDISK:` in its log) and the memory below 4 GiB (`System RAM` in
`/proc/iomem`), and zeros after it in the initrd to reach the size. The disk
is the one the `vm` target writes (`atomos_image::disk::write`), booted as
`atomos test` starts a machine -- its `MACHINE` arguments with `-machine`
varied, `-m`, OVMF and a fresh copy of its variables, the disk on
`virtio-blk-pci` with `snapshot=on` -- each boot a QEMU of its own, one at a
time, under `nice -n 19`, to `Timeout::Boot`:

```
timeout 7200 nice -n 19 cargo test -p atomos-testkit --features qemu,network \
  --test qemu -- --ignored --exact \
  a_large_uki_boots_where_its_initrd_finds_room_and_says_where --nocapture
```

`ATOMOS_MEASURED_UKIS`, `ATOMOS_MEASURED_MACHINES`, `ATOMOS_MEASURED_TOTALS`
(MiB) and `ATOMOS_MEASURED_BOOTS` set the cells of the two further runs:

```
ATOMOS_MEASURED_UKIS=500000000,600000000,700000000 ATOMOS_MEASURED_MACHINES=pc \
  ATOMOS_MEASURED_TOTALS=3584 ATOMOS_MEASURED_BOOTS=10 <the command above>
ATOMOS_MEASURED_UKIS=850000000,1000000000 ATOMOS_MEASURED_MACHINES=pc \
  ATOMOS_MEASURED_TOTALS=5376,5632 ATOMOS_MEASURED_BOOTS=10 <the command above>
```

Before them, UKIs of the same kernel and stub made by `ukify build
--linux=/boot/vmlinuz-6.12.121+deb13-amd64 --initrd=<cpio> --cmdline="console=ttyS0
panic=1"`, on a FAT32 disk of their own, were booted the same way to find
the effects: the same matrix, then the failing cells again with `nokaslr` on
the command line, and one boot with `nokaslr efi=debug`, whose kernel logs
the firmware's memory map as it found it.

**Machine:** AMD Ryzen 7 PRO 8700G (16 threads), 60 GiB, Debian 13, kernel
6.12.121+deb13-amd64, KVM; QEMU 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1);
OVMF 2025.02-8+deb13u1, `OVMF_CODE_4M.fd`.

## Results

### Every UKI on both machines

Boots of five; where it boots, where the initrd lay -- *low* below 4 GiB,
*high* above -- and the memory below 4 GiB the kernel was given. A refused
boot is the EFI stub's `Failed to load initrd: 0x8000000000000009`;
*unloaded* is the firmware's `BdsDxe: failed to load Boot0001 ... Not Found`.

| UKI (bytes) | Machine | MiB | Booted | Initrd | Below 4 GiB |
| --- | --- | --- | --- | --- | --- |
| 849,999,872 | pc | 3072 | 4/5, 1 refused | 4 low | 3065 MiB |
| 849,999,872 | pc | 3584 | 4/5, 1 refused | 4 low | 3065 MiB |
| 849,999,872 | pc | 4096 | 5/5 | 4 low, 1 high | 3065 MiB |
| 849,999,872 | pc | 6144 | 5/5 | 5 low | 3065 MiB |
| 849,999,872 | pc | 8192 | 5/5 | 5 low | 3065 MiB |
| 849,999,872 | q35 | 3072 | 2/5, 3 refused | 2 high | 2041 MiB |
| 849,999,872 | q35 | 3584 | 5/5 | 5 high | 2041 MiB |
| 849,999,872 | q35 | 4096 | 5/5 | 5 high | 2041 MiB |
| 849,999,872 | q35 | 6144 | 5/5 | 1 high, 4 low | 2041 MiB |
| 849,999,872 | q35 | 8192 | 5/5 | 3 high, 2 low | 2041 MiB |
| 1,000,000,000 | pc | 3072 | 0/5, 5 refused | -- | -- |
| 1,000,000,000 | pc | 3584 | 2/5, 3 refused | 2 low | 3065 MiB |
| 1,000,000,000 | pc | 4096 | 5/5 | 2 high, 3 low | 3065 MiB |
| 1,000,000,000 | pc | 6144 | 5/5 | 5 low | 3065 MiB |
| 1,000,000,000 | pc | 8192 | 5/5 | 5 low | 3065 MiB |
| 1,000,000,000 | q35 | 3072 | 1/5, 4 refused | 1 high | 2041 MiB |
| 1,000,000,000 | q35 | 3584 | 2/5, 3 refused | 2 high | 2041 MiB |
| 1,000,000,000 | q35 | 4096 | 5/5 | 5 high | 2041 MiB |
| 1,000,000,000 | q35 | 6144 | 5/5 | 4 low, 1 high | 2041 MiB |
| 1,000,000,000 | q35 | 8192 | 5/5 | 5 low | 2041 MiB |
| 1,200,000,000 | pc, q35 | every total | 0/5 each, unloaded | -- | -- |

The `ukify` UKIs of 850 MB and 1.2 GB did the same: 850 MB refused on 1, 3,
3 and 1 of five boots on pc at 3072 and 3584 and q35 at 3072 and 3584, and
booted on every other cell; 1.2 GB was never loaded.

QEMU's PC puts all of a machine's memory below 4 GiB under 3.5 GiB, and
from 3.5 GiB on 3 GiB below and the rest above; `q35` puts all of it below
under 2.75 GiB, and from there 2 GiB below. The column says both: the
kernel is given 3065 MiB below 4 GiB at 3072 MiB and at every total above.

### Where the copies are

The `ukify` UKI of 850 MB with `nokaslr efi=debug`, pc, 3072 MiB -- the
firmware's memory map as the kernel found it, the loader's regions:

| Region | Size | What it is |
| --- | --- | --- |
| `0x01800000-0x04ffffff`, loader code | 56 MB | the kernel, decompressed: `init_size` 0x37ee000, on 2 MiB |
| `0x249d7000-0x5690bfff`, loader data | 799 MB | the kernel's EFI stub's copy of the initrd: `RAMDISK:` says the same |
| `0x5690c000-0x89400fff`, loader code | 810 MB | the firmware's copy of the UKI |
| `0x89fb9000-0xbbeedfff`, loader data | 799 MB | systemd-stub's copy of the initrd, below 4 GiB |
| `0xbd8a3000-0xbe4a9fff`, loader code | 12 MB | the kernel's PE image, loaded by systemd-stub |

### Without KASLR

The failing cells again, the `ukify` UKI of 850 MB with `nokaslr`, five
boots each:

| Machine | MiB | Booted | Initrd, every boot |
| --- | --- | --- | --- |
| pc | 3072 | 5/5 | `0x249d7000-0x5690bfff` |
| pc | 3584 | 5/5 | `0x249d7000-0x5690bfff` |
| q35 | 3072 | 5/5 | `0x10e0cb000-0x13fffffff` |
| q35 | 3584 | 5/5 | `0x12e0cb000-0x15fffffff` |

With KASLR the initrd lay somewhere else on nearly every boot of the same
cell, and where it failed, it failed for that.

### Where the firmware stops loading

`ukify` UKIs on pc at 8192 MiB, once each: 1,000,315,904, 1,060,315,648 and
1,073,315,840 bytes booted; 1,074,315,776, 1,080,315,904, 1,100,315,648 and
1,200,315,904 were not loaded (`Not Found`). The line is 1 GiB,
1,073,741,824 bytes.

### A machine with 3 GiB below 4 GiB and half of one above

pc at 3584 MiB, ten boots each: 499,999,744, 600,000,000 and 699,999,744
bytes booted 10/10. 849,999,872 booted 4/5 above, and 2/5 in the `ukify`
run.

### The rule

pc, ten boots each, at the totals the rule gives the two UKIs -- 5376 MiB
for 850 MB (and for the laptop's 834 MB), 5632 MiB for 1.0 GB -- and each at
the other's:

| UKI (bytes) | 5376 MiB | 5632 MiB |
| --- | --- | --- |
| 849,999,872 | 10/10 | 10/10 |
| 1,000,000,000 | 10/10 | 10/10 |

## What the code says

The kernel side, Linux 6.12: `efi_stub_entry` in
`drivers/firmware/efi/libstub/x86-stub.c` calls `efi_load_initrd(image,
hdr->initrd_addr_max, ULONG_MAX, &initrd)`; the initrd of the
`LINUX_EFI_INITRD_MEDIA_GUID` device path takes the hard limit,
`efi_load_initrd_dev_path(&initrd, hard_limit)`, and `efi_allocate_pages`
caps it at `EFI_ALLOC_LIMIT`, which is `ULONG_MAX` for 64-bit firmware
(`arch/x86/include/asm/efi.h`, with `CONFIG_EFI_MIXED`). So **the kernel
can take its initrd above 4 GiB, and does** -- the `high` rows. Where it goes
is the firmware's choice of a free piece: OVMF gives one below 4 GiB first.
The kernel itself goes where `efi_random_alloc` picks, with
`CONFIG_RANDOMIZE_BASE=y`: anywhere in free memory, on 2 MiB.

The limit is systemd's. `xmalloc_initrd_pages` in systemd 257's
`src/boot/util.h` allocates the initrds it combines with
`AllocateMaxAddress` at `UINT32_MAX`, "below the 4G boundary on x86", for
the old boot protocol; it combines them whenever there is more than one
(`n_all_initrds > 1` in `src/boot/stub.c`), and the initrds it makes itself
-- of the `.osrel` section among them -- make that every boot of an atomos
UKI. So below 4 GiB there has to be room for the firmware's copy of the UKI
and the stub's copy of its initrd, each in one piece, and then -- as the
kernel lands at random -- the kernel's copy somewhere.

## What follows

- **`memory` is 3.5 GiB and the UKI twice, rounded up to a quarter of a
  gibibyte** (`crates/atomos-cli/src/testing/plan.rs`). On QEMU's PC that is
  always 3 GiB below 4 GiB -- for the firmware, its copy of the UKI and the
  stub's of the initrd: two gibibytes at the most, as the firmware loads
  nothing larger -- and above it half a gibibyte and the UKI twice. The
  kernel breaks at most one piece; twice the initrd above 4 GiB leaves one
  whole for it, and the half gibibyte holds the kernel, 56 MiB, and what
  the firmware keeps there, nine times over. Never below 3.5 GiB, the line
  sits where it always is; the old rule put the 834 MB UKI on it, with half
  a gibibyte above.
- **`pc` stays**, for `atomos test` and the acceptance tests alike: `q35`
  puts 2 GiB below 4 GiB from 2.75 GiB on, a third less for the two copies
  that must be there, and its own devices take the slot `0x1f` the image's
  bindings name. `max-ram-below-4g` would only pin what `pc` does already.
- A small machine is affected as well as a virtual one: on 3 GiB below
  4 GiB and little above, 700 MB booted every time and 850 MB did not --
  four times the UKI and the kernel have to fit. A build whose boot image is
  more than 640 MiB said so, as `large-boot-image` (gone with decision
  0063), and one of 1 GiB
  or more says that OVMF does not load it at all.
- Decision [0002](../decisions/0002-efi-size-limit.md) sizes the ESP for a
  UKI of up to 4 GiB, FAT32's largest file. OVMF loads none of 1 GiB or more;
  whether real firmware does is not measured here.
