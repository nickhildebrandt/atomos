# systemd-timer

Declarative scheduled triggers. Generates a `.timer` unit and
composes onto [`systemd-units`](systemd-units.md) to install + enable
it. Pair with a [`systemd-service`](systemd-service.md) (or any unit
named the same) to define what the timer runs.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | `string` | step id | Unit filename without `.timer`. The suffix is appended automatically. |
| `description` | `string` | `""` | One-line `Description=`. |
| `unit` | `string` | `<timer-name>.service` | The unit the timer activates. Set explicitly when the service name differs from the timer name. |
| `onCalendar` | `string` | `""` | Calendar expression: `daily`, `hourly`, `*:0/15`, `Mon..Fri 09:00`, etc. |
| `onBootSec` | `string` | `""` | Delay after boot before first activation, e.g. `5min`. |
| `onUnitActiveSec` | `string` | `""` | Delay between activations after the unit was last active, e.g. `1h`. |
| `persistent` | `bool` | `false` | When `true` and a calendar event was missed (machine was off), runs immediately on the next boot. |
| `wantedBy` | `[]string` | `[timers.target]` | Where the install symlinks point. |
| `enable` | `bool` | `true` | Runs `systemctl enable` after install. |

At least one of `onCalendar`, `onBootSec`, `onUnitActiveSec` is
required.

## Example

A nightly maintenance job:

```yaml
- id: maintenance
  module: systemd-service
  with:
    description: Nightly maintenance
    type: oneshot
    execStart: /usr/local/bin/maintenance.sh

- id: nightly
  module: systemd-timer
  with:
    description: Trigger maintenance every night
    unit: maintenance.service
    onCalendar: daily
    persistent: true
```

This generates one `.service` unit (hardened, oneshot) and one
`.timer` unit that triggers it every day. If the machine is off at
trigger time, the timer fires on the next boot.

## Composition

This module is a `Composer`. Like `systemd-service`, it does not
write any rootfs file directly: at plan time it generates the
`.timer` body and emits one sub-step:

```
nightly          systemd-timer       (no-op Run, schedule-presence assertions)
nightly.unit     systemd-units       (writes file, runs systemctl enable, file+is-enabled assertions)
```

## Auto-derived tests

**What is verified:** the schedule directives the user requested
actually appear in the generated body (so a renderer regression
cannot silently produce a timer that never fires), AND — via the
composed `systemd-units` sub-step — the timer is installed where
systemd loads it from and is enabled.

This module:

- `systemd-timer:onCalendar` (level 1, when set) — generated body
  contains `OnCalendar=<value>`.
- `systemd-timer:onBootSec` (level 1, when set) — generated body contains
  `OnBootSec=<value>`.

The composed `systemd-units` sub-step adds the standard
`systemd-units:file/<timer>` and `systemd-units:enabled/<timer>`
assertions.

## See also

- [systemd-service](systemd-service.md) — the typical target of a
  timer.
- [systemd-units](systemd-units.md) — low-level primitive this module
  composes onto.
