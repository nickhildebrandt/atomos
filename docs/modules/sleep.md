# sleep

## Summary

Whether the machine may sleep. A machine that must keep working while nobody
uses it -- one that runs a network, one running tests with its lid shut, a
kiosk nobody touches -- must not suspend because its lid closed, a key was
pressed or nothing happened for a while. `sleep: never` tells the two programs that decide it, each
in its own drop-in: logind ignores the lid, the sleep keys and idling, and
systemd's sleep configuration allows no kind of sleep, so whatever asks anyway
is told it is not available.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `sleep` | `allowed` \| `never` | none: a choice | on a machine that provides nothing; refused on one that provides something -- a network, a service of its own, a link's end, its site's backups, SSH it serves to a person it holds no desktop session for (root's and its own desktop session's person's SSH serve nobody else) -- which never sleeps | `never`: the lid, the sleep keys and idling are ignored, and the machine refuses every kind of sleep. `allowed`: as the system it is built from does. `allowed` is recommended ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What `never` writes, below the header every system file carries --
`/etc/systemd/logind.conf.d/atomos.conf`:

```
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleSuspendKeyLongPress=ignore
HandleHibernateKey=ignore
HandleHibernateKeyLongPress=ignore
IdleAction=ignore
```

and `/etc/systemd/sleep.conf.d/atomos.conf`:

```
[Sleep]
AllowSuspend=no
AllowHibernation=no
AllowSuspendThenHibernate=no
AllowHybridSleep=no
```

The refusal is systemd's own sleep configuration, not masked sleep targets.
`AllowSuspend=` and its kin are the setting systemd documents for a machine
that must not sleep. logind reads them before it answers anyone, and
`systemd-sleep` reads them before it acts, so one file covers every way in.
They are also a file the build writes and a claim can read back, beside the
live question `system:sleep/refused` asks. Masking the sleep targets would
refuse too, but as a unit that cannot be started rather than as the
machine's stated policy.

The power key is left as it is: a person pressing it wants the machine off,
which is not sleeping. `allowed` writes nothing: there is nothing of atomos's
to say about the system's own behaviour, and whether a machine can sleep at
all is its hardware's.

## Prerequisites

None of its own: logind and the sleep configuration are systemd's, in every
image. It writes through [system-file](system-file.md).

## Declared ports

None.

## Hardening

No directive of its own. Both files are drop-ins, read after systemd's own
defaults, in the directories atomos writes and a `files:` copy may not
([what a copy may not replace](files.md#pitfalls)).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:sleep/lid-file` | L1 | `/etc/systemd/logind.conf.d/atomos.conf` contains `HandleLidSwitch=ignore` | That logind's drop-in says it |
| `system:sleep/never-file` | L1 | `/etc/systemd/sleep.conf.d/atomos.conf` contains `AllowSuspend=no` | That the sleep configuration says it |
| `system:sleep/lid` | L3 | logind's `HandleLidSwitch` property, asked over D-Bus (`busctl get-property`) | logind holds it: closing the lid does nothing. Broken by moving the drop-in aside and reloading logind |
| `system:sleep/refused` | L3 | logind's `CanSuspend`, called over D-Bus | Asked by root whether it can suspend, the machine answers `no`: forbidden by the configuration, to a caller that may otherwise (`na` would be hardware that cannot). The same question decides for a key, a desktop and `systemctl suspend`. Broken by moving the sleep drop-in aside, which logind reads at every question |

Nothing is claimed of `allowed`. The golden case `sleep/never` holds both
files; `allowed`, written or not, writes nothing. The office gateway, which a
router is, never sleeps, so the boot test of the flagship asks both live
claims.

There is no oracle beside the claims: logind and systemd read these files only
when they run, and the two live claims ask them on the running machine.

## Example

A machine with a lid that runs through the night with it shut:

```yaml
# runner.atomos.yaml
sleep: never
```

## Pitfalls

**The power key still turns the machine off**: `never` is about sleep. A
power key pressed by accident ends a night's run as before; a machine whose
key must do nothing says so in a logind drop-in of its own.

**`never` is not a guarantee against the firmware**: a battery that runs
flat, or firmware that suspends on its own lid sensor, is outside what logind
decides. The claims say what systemd will do, not what the hardware does.

**Taking it out does not ask for sleep**: going back to `allowed` removes the
two drop-ins with the next image, and the system's own behaviour returns --
on a machine with a lid, a shut lid suspends again.

## See also

- [keyboard](keyboard.md), [locale](locale.md), [timezone](timezone.md) -- the rest of the machine's identity fields
- [system-file](system-file.md) -- how the drop-ins are written
