# below-recommended-capabilities

**The machine lacks a capability its image recommends.** · Category: the
hardware · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file; `atomos install` writes nothing until it is.

## What it says

The machine has less of its capabilities than the image recommends, saying what the
image recommends and what the machine has. It is raised where the machine's
hardware is known: by `atomos install` before it writes anything, by
`atomos doctor`, and on the machine before an update is written -- never by
a build, which knows no machine's hardware ([the
requirements](../requirements.md), [decision
0099](../decisions/0099-hardware-requirements-per-image.md)).

## Why it is held

The machine lacks a capability the image recommends and does not need at its minimum. No image recommends one beyond its minimum yet: AES-NI with PCLMULQDQ is every image's minimum, and VT-x or AMD-V and an IOMMU are recommended by an image that runs virtual machines once that is built (M11.1).

Below the image's *minimum* no finding is raised: the installer refuses the
machine, and the machine refuses an update that needs more than the version
it runs, as the image would not run there.

## What to do

Use a machine that has it, or acknowledge the warning with why this machine is right anyway. The acknowledgement is the machine's configuration's:

```yaml
acknowledge:
  - warning: below-recommended-capabilities
    because: <why this machine is right anyway>
```

`atomos install` writes nothing until the warning is acknowledged. The
build's record carries the acknowledgement, so `atomos doctor` says it as the
installer does. On the machine, an update below the recommended level is
written all the same and each shortfall said in the journal --
unacknowledged where the new version raises its recommended level, since the
acknowledgements are those of the configuration the machine was installed
from.
