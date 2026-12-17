---
type: reference
---

# Requirements

atomos runs on one machine type: an x86-64 PC that starts in UEFI, with
Secure Boot under your project's keys and a TPM 2.0. A virtual machine's
vTPM counts as a TPM 2.0. Every boot disk holds at least 20 GB.

## What one image needs

Beyond the machine type, each image needs what its configuration asks of
the hardware:

| Dimension | What is counted |
| --- | --- |
| Memory | The memory to start and to run, in quarters of a gibibyte |
| Processors | The logical processors online |
| Capabilities | x86-64-v3, AES-NI, the SHA extensions, VT-x or AMD-V, an IOMMU, TPM 2.0, UEFI and Secure Boot, each where the image needs it |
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
