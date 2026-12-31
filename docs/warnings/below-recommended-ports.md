# below-recommended-ports

**The machine has fewer network ports than its image recommends.** ·
Category: the hardware · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file; `atomos install` writes nothing until it is.

## What it says

The machine has less of its ports than the image recommends, saying what the image recommends and what the machine has. Where it is raised, why nothing is raised below the image's minimum and what its acknowledgement does are said once for the five findings below the recommendation: [the catalogue's section](README.md#below-the-recommendation).

## Why it is held

The machine has the wired network ports its image needs at the minimum, and fewer than it recommends.

## What to do

Give the machine the ports the image recommends, or acknowledge the warning with why this machine is right anyway. The acknowledgement is the machine's configuration's:

```yaml
acknowledge:
  - warning: below-recommended-ports
    because: <why this machine is right anyway>
```
