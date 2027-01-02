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
| `timezone` of the machine's site, in `atomos.project.yaml` | string | — | yes | An IANA zone, spelled the way the zone directory spells it: `Europe/Berlin`, `America/Sao_Paulo`, `UTC`. Letters, digits, `/`, `_`, `-` and `+`; no leading slash and no `..` |

A machine's clock is its site's: the project says it once for every machine
at the site, and a machine's file does not write `timezone` — it is
refused there ([projects](../planning/projects.md#the-project-file)). A
machine that keeps UTC is at a site whose zone is `UTC`.

**What is decided beyond this module** ([decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
point 5; the owner's D-20261227-1555-3, "either dynamic or fixed"): the
zone stays the machine's, one per machine, and becomes the installation's
choice among the project's `timezones` (M3.180), which may hold
`automatic` beside IANA names. `automatic` is valid only where the image
has a desktop session, and the machine
follows its place only while a person signed in at it has allowed that use
of their place. atomos recommends `automatic` where it is valid and the
machine provides nothing others depend on; the computer's zone where the
image has a desktop session, `automatic` is not valid and the machine
provides nothing; the zone of its site for a machine with a desktop
session that also provides something, `validate` saying both reasons (a
person's clock is not a log; a machine that provides services keeps a
fixed zone); and `UTC` for a machine without a desktop session. The
automatic zone is built by its own block (04-zoneautomatic); this module
writes a fixed zone.

**The zone, a machine setting** ([decision
0410](../decisions/0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
point 12, amended 2027-01-02; the owner's D-20261227-2253-14 and
D-20261228-0305-9; decided, not built yet). The zone becomes one of the
machine's two machine settings. The project's `timezones` is its offer,
and the project presets it with `presets.machine` or fixes it with
`locked.machine` (03-yamlchoices, 03-presetsyaml). Where the offer holds
more than one zone and nothing locks it, the machine's zone may be
selected: at installation, or later at the machine by an administrator
with the command line's `preference set` on the zone's name at the
machine's level (05-preferencenoun); the selections' one writer
(04-selectionsservice) writes the selection into the machine record on
the ESP. There it is kept over every restart, update and fallback, and
atomos-init projects it into `/etc/localtime` at every start. The zone
in force is shown with its source: the project's preset, the only zone
offered, the selection with who made it, when and through what, or the
lock "Set by" its holder; a selection the image no longer offers, or one
under a lock, is kept unread and said as a warning. A selection of
`automatic` is kept as such; the zone it then follows is observed state,
applied by the same writer and never kept in the record. systemd's
timedated stays and reads the link, and `timedatectl set-timezone` is to
refuse with its own "Read-only file system" (D-20261231-0818-2). Until
those blocks land, the zone is its site's `timezone`, as above, and
`timedatectl set-timezone` run as root still moves the link until the
next start, which lays the image's link again.

The check step looks at the **shape** of the name only. Whether the zone exists
is decided at build time, against the image's own zone directory, because that
is the only list that matters.

The link is absolute — `/usr/share/zoneinfo/Europe/Berlin` — which is what
`tzdata`'s own link is and what every tool that rewrites it writes. For a
site on `UTC` it points at `/usr/share/zoneinfo/UTC`, replacing `tzdata`'s
`Etc/UTC`.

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
| `system:timezone/live` | L3 | `date '+%z %Z'` as the machine sees it, against the same with `TZ=<zone>` | Every program on the machine reads this zone. The C library is asked rather than `timedatectl`: that asks systemd-timedated over D-Bus, a second program's reading of the link, and would report what a daemon read rather than what programs read. Comparing the two answers is right in every season and needs no table of abbreviations |

The module's own tests (`crates/atomos-modules/tests/settings.rs`) are L1: the
link is the absolute path the C library follows, the default is UTC and
replaces what `tzdata` made, `/etc/timezone` is not written, and a zone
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

```yaml refused sites.timezone
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: /usr/share/zoneinfo/Europe/Berlin
    people: 8
machines:
  - name: gw01
    instances: one
```

**A machine's file has no zone of its own.** Two machines at one site are on
one clock; one written in a machine's file would be the site's said twice:

```yaml refused syntax
# gw01.atomos.yaml
timezone: Europe/Berlin
```

**Copying `/etc/localtime` in with `files`** is refused: two writers for one
path, and which one survived would depend on the order of the steps.

**The zone may also decide the radio's country.** When the site has no
`country`, the wireless regulatory domain is derived from its timezone first
([which country the radio is in](../schema/README.md#which-country-the-radio-is-in)).
Changing the zone on a machine with a `wifi` driver can change which channels
it may use.

## Example

A machine that keeps UTC, at a site whose zone is UTC:

```yaml
# atomos.project.yaml
name: lab
sites:
  - name: rack
    timezone: UTC
    people: 8
machines:
  - name: gw01
    instances: one
```

A machine in an office in Berlin, and every other machine there with it:

```yaml
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
machines:
  - name: gw01
    instances: one
  - name: files
    instances: one
```

## See also

- [time](time.md) — keeping the clock right, rather than saying which zone it is read in
- [locale](locale.md), [keyboard](keyboard.md), [hostname](hostname.md) — the rest of the machine's identity fields
- [system-file](system-file.md) — through which the link is made
