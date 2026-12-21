# archive-not-asked

**The archive could not be asked: security updates since may be missing.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: it is about one build, not about the
configuration.

## What it says

The build could not reach Debian's archive, and took the steps that install
packages from the cache, as of the archive's last answer on this machine.

## Why it warns

Packages are installed as the archive's signed indexes named them on that day
([decision 0034](../decisions/0034-apt-reaches-no-network.md)). Security
updates Debian published since are not in this image.

## What to do

Build again once the archive can be reached — the warning says why it could
not — or with `--fresh` to install today's packages. It is never
acknowledged: an acknowledgement answers what the configuration describes,
and this is about one build; the build's record keeps it.
