# graphics-refused-by-memory-encryption

**The graphics' driver refuses the GPU while memory is encrypted.** ·
Category: the hardware · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the machine's file;
`atomos install` writes nothing until it is.

## What it says

Every image's command line asks the kernel to encrypt memory with AMD's
Secure Memory Encryption (`mem_encrypt=on`, [hardening](../modules/hardening.md)),
which it does where the processor has it and the firmware allows it. The
kernel's driver of AMD's GPUs, amdgpu, refuses the Raven family's graphics
while it does, and the screen stays on the firmware's picture, without its
driver:

```text
warning[graphics-refused-by-memory-encryption]: the kernel encrypts memory with AMD's SME, and amdgpu refuses AMD's card 1002:15dd at 0000:05:00.0, of AMD's Raven family: the screen stays on the firmware's picture, without its driver -- switch Secure Memory Encryption off and Transparent SME on in the firmware's settings, where it offers TSME: memory stays encrypted, and amdgpu takes the graphics; where it does not, SME off leaves memory unencrypted (memory-readable-after-reset); or acknowledge it
```

It is raised where the machine's hardware is known: by `atomos install`
before it writes anything, and by `atomos doctor --image` -- never by a
build, which knows no machine's hardware ([decision
0099](../decisions/0099-hardware-requirements-per-image.md)).

## When it is raised, and when not

- **Where the kernel encrypts memory with SME** -- it keeps its feature
  `sme` in its CPU modalias, corroborated by the processor's answer: the
  kernel's use of SME, a fact of its own beside
  [`memory-readable-after-reset`](memory-readable-after-reset.md)'s -- **and
  a graphics card is of the Raven family**: a PCI
  function of the display class whose identifiers amdgpu's table marks
  `CHIP_RAVEN`, `1002:15dd` and `1002:15d8` (Linux 7.3.10,
  `drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c`:2094-2095). The driver's own
  words: "SME is not compatible with RAVEN" (`amdgpu_drv.c`:2419-2428), as
  Raven's display needs a one-to-one IOMMU mapping and SME an indirect one.
  The driver asks `cc_platform_has(CC_ATTR_MEM_ENCRYPT)`, which is the
  kernel's SME mask alone (`arch/x86/coco/core.c`:78-79): TSME, which the
  firmware switches on unseen by the kernel, sets no mask, and the driver
  takes the GPU under it.
- **Not judged where another system runs** and the processor has SME, or
  where the kernel's use of SME is not known, and a Raven is there:
  said once, neutrally, naming `atomos doctor --image`, which judges it on
  the image.
- **Never** where memory is not encrypted by SME -- Intel's TME, AMD's TSME
  alone, no encryption -- nor in a virtual machine, whose kernel never
  switches SME on.
- **Never for an image that carries no session on the machine's own
  screen** -- no `desktop:`, and no kiosk on a graphical display, as the
  capability `graphics` is asked: nothing of it draws on the card, and its
  console, all such an image shows, works on the firmware's picture.

## Why it is held

The machine works, but its GPU does not: no acceleration, no change of
resolution, no second screen. A person decides whether
memory encrypted is worth that on this machine.

## What to do

Where the firmware offers Transparent SME (on some machines "Memory
Guard"), switch Secure Memory Encryption off and Transparent SME on: memory
stays encrypted, by the firmware, and the driver takes the GPU. Where it
does not, switching SME off gives the driver its GPU and leaves memory
unencrypted -- which
[`memory-readable-after-reset`](memory-readable-after-reset.md) holds in
turn. Or acknowledge this finding, keeping memory encrypted and the screen
on the firmware's picture. The acknowledgement is the machine's
configuration's:

```yaml
acknowledge:
  - warning: graphics-refused-by-memory-encryption
    because: <why this machine is right anyway>
```

`atomos install` writes nothing until the warning is acknowledged. The
build's record carries the acknowledgement, so `atomos doctor` says it as
the installer does.
