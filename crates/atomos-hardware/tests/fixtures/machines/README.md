# Real machines' kernel files

Each directory here is the part of a real machine's `/sys` that `Parts::of`
(`src/parts/kernel.rs`) reads, captured on 2026-12-23 at the same relative
paths as under `/`. They are the oracle for the parts reader beside the
invented fixtures of its unit tests: what the kernel really writes, not what
a test's author expected it to.

Only the files the collectors read were taken, each byte for byte (`cat` for
text, `base64` for binary), and a file absent on the machine is absent here.
Symbolic links (`driver`, `device/driver`) are no files here: the repository
holds no link, which the compiler would follow and the rules do not read
(CONTRIBUTING.md §3). `links.tsv` records each -- the machine, its path, the
kernel's relative target -- and the test lays them in a copy of the machine
before reading it, where they dangle; the reader takes only the last
component. The directories
the kernel links (`sys/bus/pci/devices/<address>`, `sys/block/<disk>`, a
disk's `device`, `sys/class/tpm/tpm<n>`) are plain directories here.

## The machines

- `azure-build-vm/`: an Azure build VM (Hyper-V UEFI), 64 processors, one
  MANA network function, the 32 GiB NVMe accelerator disk and four local
  NVMe direct disks, a TPM 2.0
  through `tpm_crb`, Secure Boot enforced with Microsoft's PK, KEK, db and
  dbx. No USB, no battery, no ESRT. Read by an unprivileged user.
- `router/`: a physical Supermicro M11SDV-4C-LN4F (AMD, eight processors), one WD Red SN700 NVMe disk, two Seagate IronWolf SATA disks
  through AHCI, eight Intel ports (`igb`, `e1000e`), two memory modules in
  four slots, an ESRT with one system firmware entry. Secure Boot is in setup
  mode: no PK, KEK, db or dbx is enrolled. No TPM, no battery. Read by root,
  read only.

- `workstation/`: a physical ASUS PRIME B850M-A with an AMD Ryzen,
  Debian 13's kernel 6.12: only the processor's flaws
  (`sys/devices/system/cpu/vulnerabilities`) and the firmware's names
  (`sys/class/dmi/id`), read by an unprivileged user on 2026-12-24. Nothing
  there is a serial.
- `laptop/`: the test laptop, an HP EliteBook 650 G10 (Intel Core
  i5-1345U): the processor's flaws and the firmware's maker and product,
  taken from QA's read-only capture as root of 2026-12-24 01:42 UTC
  (`hardwarefitness-laptop-capture.txt`), byte for byte but the line's end
  the capture's `path:value` form dropped. Beside them, the files `Parts::of`
  reads, taken from the hardware harness's captures as root of 2026-12-22
  and 2026-12-23 (`capture firmware`, `devices`, `variables`, `tpm`,
  `power`, and `AC/type` from `kdf`), read only, each already scrubbed by
  the harness's privacy check before it left the laptop: the firmware's
  names, 22 PCI functions (their drivers from the capture's `pci.tsv`, laid
  as `links.tsv` rows at the kernel's depth for each), the USB devices
  (the mouse and the USB SSD, plugged, by their `removable` alone), the
  processor's microcode, a TPM 2.0 (its driver's link was not captured),
  the battery `BAT0`, four ESRT entries, and the PK, KEK, db and dbx with
  Secure Boot off and out of setup mode. And the firmware's SMBIOS table
  whole (`sys/firmware/dmi/tables/DMI`, 53 structures, and its 31-byte
  `_SM_` entry point, SMBIOS 3.4), from `capture smbios` of 2026-12-31
  14:41 (`20261231T134107Z-smbios.tar`, the harness of the lane's pin
  778857e0a9e1): the QEMU `-smbios file=` fixture of roadmap M22.795 item
  4, and its two Memory Devices laid as the kernel's dmi-sysfs hands each
  over (`sys/firmware/dmi/entries/17-0/raw`, `17-1/raw`, each structure
  with its strings, byte for byte as in the table), the memory modules
  the inventory reads. The capture had written its serials over by the
  privacy check's search; before the files were laid, every field the
  harness now writes over by its place (decision 0263, amended
  2026-12-31, "What these do not catch") was written over the same way --
  the battery's serial number and date of make in the Smart Battery Data
  Specification's form, words the search had missed, and the serials and
  asset tags too short to search for (`0`s for a string, noughts for a
  number) -- and each structure read by hand. What stays is the model's:
  its names, SKU, family, firmware version and date, HP's OEM strings of
  the model's build (type 11), the processor's CPUID signature, the
  modules' maker and part number, the battery's maker and model. No disk: no capture holds a disk's `size`, without which the
  reader marks a disk unread.

The build VM's processor's flaws were read on 2026-12-24 on atomos-build10,
an Azure VM of the same kind, by the lane's own user (`grep -r -H ''` over
the directory, read only), and laid beside the 2026-12-23 capture: its
kernel says three of them `Vulnerable`, two of them "no microcode", since
Hyper-V does not show its guests the microcode's revision. These four
machines are the oracle of `src/vulnerability.rs`'s tests: the ground truth
of each is its platform -- the workstation, the laptop and the router are
machines of their own, the build VM a Hyper-V guest.

The router's two SATA disks say `removable` `1` in `sys/block/sd?/removable`,
as the kernel wrote it; a reader that leaves out removable disks leaves them
out.

Neither machine has firmware attributes (`sys/class/firmware-attributes`).

## What was masked

No serial number, UUID or MAC address is kept. Every value below was masked
on the machine itself, in the capturing script's memory, before any byte left
it.

- `product_serial`, `board_serial`, `chassis_serial`, `board_asset_tag`,
  `chassis_asset_tag`, a USB device's `serial` and a battery's
  `serial_number`: each character `X` but whitespace, so that the length and
  the trailing newline stay.
- `product_uuid`: `00000000-0000-0000-0000-000000000000`.
- A disk's `serial` and `device/serial`: each letter and digit `X`, but the
  last, which is the serial's ordinal in that capture (`0`, `1`, ...), so
  that two disks never share a masked serial and the namespaces of one
  controller still share theirs.
- A disk's `wwid`, `nguid` and `eui`: the designator's prefix (`eui.`,
  `nvme.`, `t10.`, `naa.`) and every separator kept, the hex digits replaced
  by `0123456789abcdef` repeated, any other letter `X`.
- `device/vpd_pg80`: the 4-byte header kept, each byte of the serial but its
  space padding `X`, the last one the serial's ordinal as above.
- A Memory Device's `raw` (SMBIOS type 17): the strings named by its Serial
  Number (offset 0x18) and Asset Tag (offset 0x19) overwritten with `X` of
  the same length; every other byte is the firmware's.

Kept as they are: the efivars `PK`, `KEK`, `db` and `dbx` (public
certificate lists), `SecureBoot` and `SetupMode`, the ESRT entry (its class
GUID is the firmware's all-zero one), and every model, vendor, firmware and
size.

After the capture both trees were searched (`grep -rI`, and `strings` over
the binary files) for MAC-shaped and UUID-shaped values and for any run of
eight or more letters and digits; none is a serial, a UUID or an address.

The laptop's captures hold no identifier to mask: the harness's privacy
check left out its `product_serial`, `product_uuid`, `board_serial`,
`chassis_serial`, both asset tags and the battery's serial, and its USB
devices have no `serial` there, so these files are absent from `laptop/`,
not masked. Its tree was searched as above: its only UUID-shaped values
are the four ESRT classes (the firmware's, one per kind of device), its
PK is HP's (`HP UEFI Secure Boot PK 2017`), and its longest runs are PCI
classes, ESRT versions and model words.

Two kinds of the laptop's files were not captured as files but as the
kernel's other spelling of the same value, and are written here as the
kernel writes the file: the battery's `type`, `present`, `manufacturer`,
`model_name`, `technology` and `energy_full_design`, each its
`POWER_SUPPLY_<NAME>=` value in the captured `BAT0/uevent` and a newline
(the kernel writes the uevent from the file's own text, its newline cut:
`drivers/power/supply/power_supply_sysfs.c`); and `cpu0/topology/
physical_package_id`, the `physical id` of the captured `cpuinfo` and a
newline (both `topology_physical_package_id()`, `%d`).

## What could not be read

The build VM was read by an unprivileged user, who may not read the files
the kernel makes root's alone (mode 0400). They are absent from
`azure-build-vm/`:

- `sys/class/dmi/id/product_serial`, `board_serial`, `chassis_serial`;
- `sys/firmware/dmi/entries/17-0/raw`, `17-1/raw`, `17-2/raw`: so the tree
  has no memory modules.

`product_uuid` was readable there; it is masked as above. The VM has no ESRT, so nothing of it was refused. On the router,
read by root, every file was read.

The build VM's processors have no `microcode/version` (the hypervisor does
not expose it), and neither machine has PCI `removable` files; these are
absent on the machines themselves, not refused.
