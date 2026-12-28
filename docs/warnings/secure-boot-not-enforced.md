# secure-boot-not-enforced

**Secure Boot does not hold the machine to signed images.** · Category:
the hardware · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

The machine's firmware has Secure Boot and does not enforce it: it is off,
or in setup mode, holding no platform key. `atomos doctor` says it,
whatever image it is given or none, and exits with 4:

```text
error[secure-boot-not-enforced]: Secure Boot is off: the firmware starts whatever it is given, with whatever command line a boot entry hands it, and nothing holds the machine to atomos's signed images -- turn it on in the firmware settings
```

On an installed machine the unit that reads its hardware at every start
says it at the highest priority too, and fails, an alarm ([decision
0099](../decisions/0099-hardware-requirements-per-image.md)). A firmware
without Secure Boot at all is not this error: the image's minimum, which
asks for Secure Boot, says that machine is short
([`below-image-minimum`](below-image-minimum.md)).

## Why it is refused

A machine whose firmware starts anything it is given is not the one atomos
runs on: whoever reaches its disk or its boot entries starts their own
system, or atomos's with a command line of their own, and the vault's
seal, the signed image and the measured boot no longer say what runs. In
setup mode anybody may enrol their own keys. Updates are not refused for
it -- that would leave an exposed machine on an old version as well (the
owner, 2026-12-17) -- so it is said as an error and an alarm instead,
never silently.

## What to do

Turn Secure Boot on in the firmware settings. In setup mode, enrol the
project's keys -- `atomos install` says how -- or leave setup mode in the
firmware settings.
