# 0536 — DMA kept from memory before and after the IOMMU

**Date:** 2026-12-29
**Question:** REQ-PERIPHERAL-101 asks every image to boot with
`efi=disable_early_pci_dma` and the IOMMU on in strict mode, `intel_iommu=on`
beside `iommu.strict=1`, its cost measured per hardware (roadmap M4.99).
What does each word do on Debian's kernel, on Intel's machines and AMD's, as the images carry it -- which
device does the line without them leave untranslated, and does the stub's
word do anything a running machine can be held to -- and what does it cost
the test laptop's integrated GPU?
**Answer:** **Without `intel_iommu=on`, the test laptop's integrated GPU is
the one device of its 22 the IOMMU does not translate** (group 0,
`identity`); the word gives it the domain every other device has, as
Debian's 6.12 source says (`intel_iommu_setup` sets `dmar_map_intgpu`).
**The stub's word clears the bus master bit of a PCIe root port before the
kernel runs**, which QEMU's trace of the configuration space shows as the
one write the two boots differ by; the stub says nothing, and the kernel
never reads the word. **On AMD's machines the driver leaves every device that can take a PASID
untranslated the same way**, by the source; a device behind a port facing
outward is translated there all the same, and the image's line leaves the
rest open until an AMD machine is measured. **The GPU's cost is not measured yet:** the laptop's
frame claims with and without the words are QA's run, its second half
outstanding (below).

---

## Source

Debian's `linux-source-6.12` 6.12.122-1 on a build VM, the kernel the images
carry (`crates/atomos-base-line/data/configurations/debian-6.12.122-1-amd64.config`):

- `drivers/firmware/efi/libstub/efi-stub-helper.c`: `efi_disable_pci_dma`
  starts as `CONFIG_EFI_DISABLE_PCI_DMA` (not set) and is set by
  `efi=disable_early_pci_dma`; `efi_exit_boot_services` calls
  `efi_pci_disable_bridge_busmaster` before it asks for the memory map.
- `drivers/firmware/efi/libstub/pci.c`: it disconnects every device off bus 0
  that is not a VGA controller from its firmware driver, then clears
  `PCI_COMMAND_MASTER` on every PCI-to-PCI bridge that has it. It prints
  only `Failed to locate PCI I/O handles` and `Failed to disable PCI
  busmastering`: no message says it worked.
- `drivers/firmware/efi/efi.c`: the kernel's `efi=` reads `debug`,
  `noruntime`, `runtime` and `nosoftreserve`, nothing else.
- `drivers/iommu/intel/iommu.c` and `Kconfig`: Debian chose
  `INTEL_IOMMU_DEFAULT_ON_INTGPU_OFF` of three; then `dmar_map_intgpu` is 0
  and `device_def_domain_type` gives an integrated GPU -- display class,
  vendor 0x8086, on the root bus -- the identity domain. `intel_iommu=on`
  sets `dmar_map_intgpu` to 1 and says `DMAR: IOMMU enabled`.
- `drivers/iommu/amd/iommu.c` and Debian's config (`CONFIG_AMD_IOMMU=y`):
  AMD's IOMMU is on by default, and `amd_iommu_def_domain_type` gives every
  device that can take a PASID -- an integrated Radeon is one -- the
  identity domain unless memory encryption or SNP is on. An untrusted
  device -- one behind a port facing outward, Thunderbolt or USB4 -- is
  given `DMA` before that test, so what comes in through a port is
  translated on AMD's machines without a word. An integrated device that
  can take a PASID is not: that is Intel's hole on AMD's machines.
  `amd_iommu=force_isolation` is the candidate word -- it keeps
  `iommu_init_device` from reading the device's capabilities, ATS, PRI and
  PASID among them, so it gets the domain every device gets, and loses
  those features -- and the images do not carry it until it is measured on
  an AMD machine (REQ-PERIPHERAL-101). `intel_iommu=` and `amd_iommu=` are
  each read by their own driver alone.
- `drivers/thunderbolt/nhi.c`: `iommu_dma_protection` is 1 where a port
  facing outward is behind an IOMMU capable of pre-boot protection: the
  firmware's protection before the kernel, which no word sets.

## QEMU, on a build VM

QEMU 10.0.13 with KVM, Debian's OVMF (`OVMF_CODE_4M.fd`), Q35 with
`intel-iommu,intremap=on` (`kernel-irqchip=split`) and a virtio disk behind a
`pcie-root-port`; Debian's 6.12.122 kernel started by OVMF as an EFI
program, a busybox `/init` reading sysfs; `-trace pci_cfg_write`. One run a
line, 2026-12-29 (atomos-build17), each as

```
qemu-system-x86_64 -accel kvm -cpu host -m 1024 -smp 2 -nodefaults -no-user-config -display none \
  -machine q35,smm=on,kernel-irqchip=split \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,unit=1,file=vars.fd \
  -kernel /boot/vmlinuz-6.12.122+deb13-amd64 -initrd initrd.cpio -append "console=ttyS0 panic=-1 <line>" \
  -device intel-iommu,intremap=on \
  -device pcie-root-port,id=rp1,chassis=1,addr=0x10 \
  -drive if=none,id=d0,format=raw,file=data.img -device virtio-blk-pci,drive=d0,bus=rp1 \
  -trace pci_cfg_write -D trace.log -serial file:serial.log -no-reboot
```

and the last row without `-device intel-iommu,intremap=on`:

| Line | `/sys/class/iommu` | Every group's domain |
| --- | --- | --- |
| `efi=disable_early_pci_dma intel_iommu=on iommu.passthrough=0 iommu.strict=1` | `dmar0` | `DMA` (6 devices, 4 groups) |
| the same without `efi=` | `dmar0` | `DMA` |
| `iommu.passthrough=1` | `dmar0` | `identity` |
| `iommu.strict=0` | `dmar0` | `DMA-FQ` |
| the first line, no `intel-iommu` device | empty | no device in a group |

The traces of the first two lines differ by one write and what follows from
it: with the word, `pcie-root-port 00:10.0 @0x4 <- 0x3` after the
firmware's last `0x7`, and the kernel's first write to the port's command
register is `0x403` -- its toggle of INTx disable over the `0x3` it found
(`pci_intx_mask_broken`, `drivers/pci/probe.c`) --; without it, `0x407`. The
port is let reach memory again (`0x7`) when its driver binds, after the
IOMMU is set up. The port was in slot `0x10` here; the QEMU test's machine
puts it in the first slot free, and reads the trace the same way. So the
stub's work is read in QEMU's trace, by the QEMU test `dma::every_device_is_translated_and_the_stub_keeps_a_bridged_device_from_memory`
of `atomos-testkit`, and on a running machine only the word on the line is
(`hardening:kernel/command_line`).

## The test laptop, without the words

HP EliteBook 650 G10 (Raptor Lake), image 20261228T2118Z (develop, neither
word), read by QA on 2026-12-29 at 14:08, as root: `/proc/cmdline`,
`/sys/class/iommu`, each PCI device's class, `iommu_group` and its group's
`type`, Thunderbolt's `iommu_dma_protection`, and `journalctl -k -b`'s
lines of `DMAR`, `iommu` and `i915`:

- `/sys/class/iommu`: `dmar0`, `dmar1`. 22 PCI devices; 21 in groups of
  the domain `DMA`; **`0000:00:02.0`, class `0x030000`, the integrated GPU,
  in group 0, `identity`**. The kernel says `DMAR: Skip IOMMU disabling for
  graphics` and an RMRR at 0x70000000.
- Thunderbolt's `domain0` says `1` in `iommu_dma_protection`: the firmware
  keeps its outward port behind the IOMMU before the kernel. That is the
  firmware's, not the image's, so no claim of the image asks it: where it is
  `0`, the machine's posture is to say so (REQ-PERIPHERAL-103).
- i915: GuC 70.36.0 and HuC 7.9.3 loaded and authenticated, GuC submission,
  SLPC and RC6 on, no `wedged` line: the GPU draws, so its frame times
  measure something.

## Not measured yet

The laptop with the words (half B: an image of the tree that adds them), the
same facts read again -- the GPU's group expected `DMA` -- and the hardware
harness's frame claims `overview`, `window-switcher`, `files-resize`, `gpu`
and `renderer`, unchanged, on both images, side by side. There is no claim
of a browser page's frames on hardware; none was built for this. QA runs
both halves before 2027-01-02; until its figures are here the GPU's cost of
`intel_iommu=on` is open, as roadmap M4.99 says. `amd_iommu=force_isolation`
is a candidate only, waiting for an AMD machine to be measured on.
