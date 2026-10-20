# timezone

## Summary

What time the machine thinks it is. One symbolic link, and deliberately only
one: `/etc/localtime` points at a compiled zone under `/usr/share/zoneinfo`,
which is what the C library reads and therefore what every process on the
machine sees. The zone is checked against the image before the link is made,
because a link to nothing is a machine that quietly runs on UTC.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `system.timezone` | string | `UTC` | no | An IANA zone, spelled the way the zone directory spells it: `Europe/Berlin`, `America/Sao_Paulo`, `UTC`. Letters, digits, `/`, `_`, `-` and `+`; no leading slash and no `..` |

The check step looks at the **shape** of the name only. Whether the zone exists
is decided at build time, against the image's own zone directory, because that
is the only list that matters.

The link is absolute — `/usr/share/zoneinfo/Europe/Berlin` — which is what the
base image's own link is and what every tool that rewrites it writes. Without a
`system.timezone`, it points at `/usr/share/zoneinfo/UTC`, replacing the base
image's `Etc/UTC`.

## Prerequisites

[`system-file`](system-file.md), through which the link is made. The compiled
zone has to be in the image when the step runs; the module does not install
anything.

## Declared ports

None. Keeping the clock in step is the [time](time.md) module's work; this one
only says which zone the clock is read in.

## Hardening

Nothing to harden: one link, made through [system-file](system-file.md).

What is deliberately **not** written is `/etc/timezone`, though Debian has one.
It holds the same fact in a different notation, and two places are one to
change and one to forget ([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)).
What reads it is `dpkg-reconfigure tzdata`, which an image that is replaced
rather than administered never runs.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:timezone/link` | L1 | `/etc/localtime` is a link whose target ends with the zone | That the link says it |
| `system:timezone/live` | L3 | `date '+%z %Z'` as the machine sees it, against the same with `TZ=<zone>` | Every program on the machine reads this zone. The C library is asked rather than `timedatectl`: that answers over D-Bus, which is not installed, and would report what a daemon was told rather than what programs read. Comparing the two answers is right in every season and needs no table of abbreviations |

The module's own tests (`crates/atomos-modules/tests/settings.rs`) are L1: the
link is the absolute path the C library follows, the default is UTC and
replaces what the base image had, `/etc/timezone` is not written, and a zone
the image does not have is refused with a message naming it.

**The program that reads it** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`the_c_library_reads_the_zone_the_link_names` gives the C library the zone the
link names — the build machine's zone data at the same path — and asks `date`
for a moment in summer and one in winter: `CEST+0200` and `CET+0100` for
`Europe/Berlin`, `-03-0300` twice for `America/Sao_Paulo`, which keeps no
summer time since 2019. The `mechanism` stage runs it.

## Pitfalls

**A misspelt zone is noted by the check and refused by the build.**
`Europe/Berln` has the shape of a zone name, so the check step accepts it — and
says, as a note, that it is not a zone the copy of tzdata in `atomos-config`
has. It is not refused there, because a zone newer than that copy is real
(Q-105). This module then finds no compiled zone at
`/usr/share/zoneinfo/Europe/Berln` and stops the build rather than make a
dangling link: the image's own zoneinfo is what decides. The same goes for
case: the zone directory is case-sensitive, so `europe/berlin` is a different,
missing zone.

**A path is not a zone name.**

```yaml refused system.timezone
name: gw
system:
  timezone: /usr/share/zoneinfo/Europe/Berlin
```

**Copying `/etc/localtime` in with `files`** is refused: two writers for one
path, and which one survived would depend on the order of the steps.

**The zone may also decide the radio's country.** When `system.country` is not
written, the wireless regulatory domain is derived from the timezone first
([which country the radio is in](../schema/README.md#which-country-the-radio-is-in)).
Changing the zone on a machine with a `wifi` driver can change which channels
it may use.

## Example

The minimum. The machine keeps UTC:

```yaml
name: gw
```

A machine in an office in Berlin:

```yaml
name: office_gateway
system:
  hostname: gw01
  timezone: Europe/Berlin
```

## See also

- [time](time.md) — keeping the clock right, rather than saying which zone it is read in
- [locale](locale.md), [keyboard](keyboard.md), [hostname](hostname.md) — the rest of the `system` block
- [system-file](system-file.md) — through which the link is made
