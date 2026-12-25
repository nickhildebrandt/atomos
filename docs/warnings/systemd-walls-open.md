# systemd-walls-open

**The image's systemd leaves /run writable to the services it confines.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: it is about the systemd the image is built
with, not about the configuration.

## What it says

The image's systemd is older than 263 -- Debian's 257 on every image built
from Debian's packages -- and the build says which. Until 263, a unit
confined by `ProtectSystem=strict` is left a writable `/run` wherever it
also mounts the kernel's file systems of its own (`MountAPIVFS=`, which
`ProtectKernelTunables=`, `ProtectControlGroups=` and `ProtectProc=` imply,
as atomos's unit baseline sets them): the host's `/run` itself where the unit
shares it (systemd's v263 release notes, "/run/ is now correctly read-only
under ProtectSystem=strict", a bug since v248); and `/sys` is writable to
a unit that has no `PrivateNetwork=`. Said once for the image, for the one
cause.

## Why it warns

Who could use it: whoever takes over a service of the image -- a flaw in a
daemon the network reaches, a file it parses. What it would gain them: what
the service's account may write below the host's `/run` outlives the
service and reaches others -- another service's socket or lock file put in
place of its own, a runtime file another program trusts. A service of
root's that is taken over gains most: a unit written to
`/run/systemd/system` is loaded by the service manager at its next reload
and runs outside every confinement, until the machine restarts. Each
service still writes only as its own account, and no service of atomos's
is known to be open to anybody today; the wall its unit says it has is not
there, and nothing else tells.

## What to do

Nothing in the configuration: atomos's units declare what they write below
`/run` (`RuntimeDirectory=`, `ReadWritePaths=`), so the wall closes once
the image runs systemd 263, which
atomos builds from its own recipe ([the recipes](../build/recipes.md),
"systemd"; roadmap M24.78). Until then, keep services the network reaches
to the ones the machine needs.
