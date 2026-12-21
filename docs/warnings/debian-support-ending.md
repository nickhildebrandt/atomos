# debian-support-ending

**The Debian this atomos builds on nears the end of its security support.** ·
Category: the run · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: it is about the atomos building, not about the
configuration.

## What it says

This atomos builds on one Debian, trixie (round 15's 3.5, [decision
0044](../decisions/0044-one-debian-trixie.md)), and Debian's support for it
changes on a day near or past: on 2028-08-09 Debian's security team hands it
over to LTS, which keeps fewer of its packages, and on 2030-06-30 LTS ends,
and with it every security update. Said from 180 days before each, and once
it is past.

## Why it warns

An image built on a Debian whose security support ends is an image whose
packages stop being fixed. The pin to one Debian is deliberate; a pin with no
end said would be a trap nobody sees close.

## What to do

Build with the atomos that builds on the Debian after trixie, once there is
one.
