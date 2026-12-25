# mirror-behind

**The mirror of Debian's archive the build machine names is more than a week
behind.** · Category: security · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged: it is about one mirror on one day,
not about the configuration.

## What it says

The build machine names its own mirror of Debian's archive in `ATOMOS_MIRROR`
([the mirror](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)),
and the newest of that archive's release files this build verified from it --
trixie's, and trixie-updates' where a module asks it -- was signed by Debian
more than a week before the build. The warning names the mirror and that
date.

## Why it warns

A mirror that stopped following Debian still serves files Debian signed, so
every check of a signature passes, and the build takes what it serves: an
older system than the one Debian publishes. The owner bounds how long a
stuck mirror may hold back an update that is not a security update to a week
(D-20261221-0750). A raced mirror is held to Debian's own network and cannot
win behind it; a named one stands alone -- a builder behind a firewall may
reach nothing else -- so this warning is what says it fell behind. Security
updates never wait on it: the security archive is always taken from Debian
itself.

## What to do

Tell whoever runs the mirror, or name another: a mirror that follows again
ends the warning at the next build. Debian signs trixie-updates' release file
at least every week; trixie's own changes only at a point release, so a build
whose modules ask trixie alone may warn of an honest mirror between point
releases -- the date it names says which.
