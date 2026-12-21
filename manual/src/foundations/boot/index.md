---
type: overview
---

# Boot and platform trust

How a computer starts, and how it can prove to itself that what it started
is what its owner signed: the firmware and the boot loader, Secure Boot's
keys, the TPM's measurements and seals, the one signed file that holds the
kernel, a file system checked block by block, and two system slots that let
an update fail without harm.

| Page | What it explains |
| --- | --- |
| [How a PC starts](how-a-pc-starts.md) | the firmware, the EFI System Partition, the boot loader and the hand-over to the kernel |
| [UEFI Secure Boot](uefi-secure-boot.md) | the firmware's keys, PK, KEK, db and dbx, and how it checks what it starts |
| [TPM 2.0 and measured boot](tpm.md) | measurements into the PCRs, the event log, and secrets sealed to a policy |
| [Unified kernel images](unified-kernel-images.md) | kernel, initial file system and command line in one signed file |
| [dm-verity](dm-verity.md) | a read-only file system checked block by block against a hash tree |
| [A/B updates and boot counting](ab-updates.md) | two system slots, a counter of tries, and falling back on its own |
