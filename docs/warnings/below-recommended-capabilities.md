# below-recommended-capabilities

**The machine lacks a capability its image recommends.** · Category: the
hardware · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file; `atomos install` writes nothing until it is.

## What it says

The machine has less of its capabilities than the image recommends, saying what the image recommends and what the machine has. Where it is raised, why nothing is raised below the image's minimum and what its acknowledgement does are said once for the five findings below the recommendation: [the catalogue's section](README.md#below-the-recommendation).

## Why it is held

The machine lacks a capability the image recommends and does not need at its minimum. No image recommends one beyond its minimum yet: AES-NI with PCLMULQDQ is every image's minimum, and VT-x or AMD-V and an IOMMU are recommended by an image that runs virtual machines once that is built (M11.1).

## What to do

Use a machine that has it, or acknowledge the warning with why this machine is right anyway. The acknowledgement is the machine's configuration's:

```yaml
acknowledge:
  - warning: below-recommended-capabilities
    because: <why this machine is right anyway>
```
