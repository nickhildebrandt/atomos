---
type: reference
---

# Requirements

atomos runs on one machine type: an x86-64 PC that starts in UEFI, with
Secure Boot under your project's keys and a TPM 2.0. A virtual machine's
vTPM counts as a TPM 2.0. Every boot disk holds at least 20 GB.

Its processor has x86-64-v3, the instruction sets AVX2, BMI1 and BMI2,
FMA and MOVBE, which every program of atomos is built for. That is Intel's Core from Haswell
(2013), its Pentium and Celeron from Tiger Lake (2020), its small
processors from the N100 (2023), and AMD's Excavator (2015) and Zen.
Many older small boxes, router boards and mini PCs with a TPM 2.0 lack
it -- Intel's Pentium and Celeron up to Jasper Lake, such as the Celeron
N5105, and AMD's embedded G-series of Jaguar and Puma cores, such as the
GX-412TC -- and atomos does not run on them. On such a processor
`atomos` and every program of an image end at an illegal instruction
before their first line, and a machine stops at its start, without a word
of atomos's: the check that would say why is compiled for x86-64-v3
itself. Only a virtual machine whose hypervisor presents an older
processor than its host's is told why, in one sentence, before anything
changes. So check a machine's processor against this page before you
install atomos on it.

## What one image needs

Beyond the machine type, each image needs what its configuration asks of
the hardware:

| Dimension | What is counted |
| --- | --- |
| Memory | The memory to start and to run, in quarters of a gibibyte |
| Processors | The logical processors online |
| Capabilities | x86-64-v3, AES-NI, VT-x or AMD-V, an IOMMU, TPM 2.0, UEFI and Secure Boot, and, for a desktop or a kiosk on a screen, a graphics card other than NVIDIA's or none at all, each where the image needs it |
| Disks | How many, and how large each is |
| Network ports | The wired ports the configuration names |

Every build works these out at two levels and shows both in its summary.
The **minimum** is what the image does not run below. The **recommended**
level is what it runs well on. The build records both beside the image,
and every update carries them under its signature.

## Where a machine is checked

The same comparison runs in three places:

- `atomos install` checks the machine before it writes anything. Below the
  minimum it stops. Below the recommended level it stops unless the
  machine's configuration acknowledges each warning, `below-recommended-*`,
  with a reason.
- Every update is checked on the machine before it is written to a slot.
  A version the machine falls short of is refused, the refusal goes to the
  journal, and the running version stays.
- `atomos doctor --image <uki>` shows what the machine has beside what the
  image needs, and exits with 4 where the machine falls short of the
  minimum.
