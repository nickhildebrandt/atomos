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
  the capture's `path:value` form dropped.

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
