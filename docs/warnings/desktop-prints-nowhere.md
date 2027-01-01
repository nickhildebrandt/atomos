# desktop-prints-nowhere

**A desktop's programs print to no printer yet.** · Category: configuration
sense · Kind: [operational](README.md#four-kinds) -- said at every build,
never acknowledged.

## What it says

This machine runs a desktop session and provides no print service of its
own (`hardcopy_devices`): the print service its programs print through
names no printer, and so a print dialog lists none.

## Why it warns

A printer is reached only through the machine of the site that provides
the print service, which names each device, where it is and its key, and
reaches those devices alone (the owner, D-20261224-1340-2, -1431). A
desktop's own print service is bound to that service by nothing yet: the
binding -- the site's print service answering the desktops over IPPS, and
each desktop's service handing its jobs on to it -- is roadmap M12.72's,
not built. Until it is, the desktop's service reaches no network at all,
and its programs print nowhere. Nothing in the configuration is wrong;
the machine lacks what a person would expect of it, and is said so rather
than left silent.

## What to do

Nothing in the configuration answers it. Print from the machine that
provides the print service, or by USB, until roadmap M12.72 is built;
this warning goes with it.
