# below-recommended-memory

**The machine has less memory than its image recommends.** · Category: the
hardware · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file; `atomos install` writes nothing until it is.

## What it says

The machine has less of its memory than the image recommends, saying what the
image recommends and what the machine has. It is raised where the machine's
hardware is known: by `atomos install` before it writes anything, by
`atomos doctor`, and on the machine before an update is written -- never by
a build, which knows no machine's hardware ([the
requirements](../requirements.md), [decision
0099](../decisions/0099-hardware-requirements-per-image.md)).

## Why it is held

The machine has the memory its image needs at the minimum and less than it recommends: it runs, with less room for what grows -- caches, the ARC, the journal kept in memory before its pool is mounted.

Below the image's *minimum* no finding is raised: the installer refuses the
machine, and the machine refuses an update that needs more than the version
it runs, as the image would not run there.

## What to do

Give the machine the memory the image recommends, or acknowledge the warning with why this machine is right anyway -- a load measured to fit, a machine to be replaced. The acknowledgement is the machine's configuration's:

```yaml
acknowledge:
  - warning: below-recommended-memory
    because: <why this machine is right anyway>
```

`atomos install` writes nothing until the warning is acknowledged. The
build's record carries the acknowledgement, so `atomos doctor` says it as the
installer does. On the machine, an update below the recommended level is
written all the same and each shortfall said in the journal --
unacknowledged where the new version raises its recommended level, since the
acknowledgements are those of the configuration the machine was installed
from.
