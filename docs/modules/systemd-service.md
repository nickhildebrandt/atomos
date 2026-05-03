# systemd-service

Declarative "I want this command to run as a service". Generates a
systemd unit file with a hardened, secure-by-default `[Service]`
section and composes onto [`systemd-units`](systemd-units.md) to
install + enable it.

This is the module to reach for whenever you need a long-running or
oneshot service. `systemd-units` (which actually writes the unit
file) is the low-level primitive; you only drop to it when this
module's typed fields are too restrictive.

## Why this shape

Atomos' YAML describes desired state. A service is a verb-like
desire ("run /usr/bin/foo as user bar"); the user should not have to
write a 30-line `.service` file with the right hardening boilerplate.
The cloud-provider analogue is "managed service": the user supplies
the image + invocation; the platform supplies the hardening and
restart policy.

## Parameters

### Identity

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | `string` | step id | Unit filename without `.service`. The `.service` suffix is appended automatically. |

### `[Unit]`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `description` | `string` | `""` | One-line `Description=`. |
| `after` | `[]string` | `[]` | One `After=` per entry. |
| `wants` | `[]string` | `[]` | One `Wants=` per entry. |
| `requires` | `[]string` | `[]` | One `Requires=` per entry. |

### `[Service]`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `type` | `string` | `simple` | One of `simple`, `exec`, `oneshot`, `forking`, `notify`, `idle`. |
| `execStart` | `string` | — | **Required.** The command line systemd runs. |
| `execStartPre` | `[]string` | `[]` | One `ExecStartPre=` per entry. |
| `execStartPost` | `[]string` | `[]` | One `ExecStartPost=` per entry. |
| `execStopPost` | `[]string` | `[]` | One `ExecStopPost=` per entry. |
| `user` | `string` | (root) | `User=`. |
| `group` | `string` | (root) | `Group=`. |
| `workingDirectory` | `string` | `""` | `WorkingDirectory=`. |
| `environment` | `[]string` | `[]` | `KEY=VALUE` pairs. |
| `restart` | `string` | `no` | One of `no`, `on-success`, `on-failure`, `on-abnormal`, `on-watchdog`, `on-abort`, `always`. |
| `restartSec` | `int` | `0` | Seconds to wait before restart. Zero means systemd's default. |

### `[Install]`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `wantedBy` | `[]string` | `[multi-user.target]` | One `WantedBy=` per entry. Empty list = unit is installed but not auto-started. |
| `enable` | `bool` | `true` | When `true`, runs `systemctl enable` after install. |

## Hardening (always applied)

Every generated unit carries:

```ini
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
```

These are systemd's recommended baseline; they do not break ~99% of
normal services. There are intentionally **no toggles to disable
them** — services that legitimately need any of these relaxed should
drop to [`systemd-units`](systemd-units.md) and write a custom unit.

## Example

```yaml
- id: my-app
  module: systemd-service
  with:
    description: My App
    execStart: /usr/local/bin/my-app --serve
    user: myapp
    group: myapp
    after:    [network-online.target]
    wants:    [network-online.target]
    restart:  on-failure
    restartSec: 5
    environment:
      - APP_HOME=/var/lib/my-app
```

## Composition

This module is a `Composer`: it does not write any rootfs file
directly. At plan time it generates the unit body and emits one
sub-step:

```
my-app          systemd-service     (no-op Run, hardening assertions)
my-app.unit     systemd-units       (writes file, runs systemctl enable, file+is-enabled assertions)
```

Both layers contribute auto-derived tests under
`atomos build --test`; see
[contributing-modules.md#composition](../contributing-modules.md#composition).

## Auto-derived tests

**What is verified:** the security baseline survives unit-body
generation (so a refactor cannot silently drop a hardening
directive), AND — via the composed `systemd-units` sub-step — the
generated unit ends up where systemd loads it from, in the requested
enable state. The composition delivers both layers of the
assertion stack from one YAML step.

This module:

- For each hardening directive in the baseline:
  `systemd-service:hardening/<directive>` (level 1, body assertion)
  — verifies the generated body contains the directive. (A
  regression in body generation that silently drops a hardening flag
  would fail this test.)

The composed `systemd-units` sub-step adds the per-instance assertions:

- `systemd-units:file/<unit>` — file at `/etc/systemd/system/<unit>`
  equals the generated body.
- `systemd-units:enabled/<unit>` (when `enable: true`) —
  `systemctl is-enabled` reports `enabled`.

## See also

- [systemd-units](systemd-units.md) — low-level primitive this
  module composes onto. Reach for it directly when you have an exotic
  unit body that the typed fields above can't express.
- [systemd-timer](systemd-timer.md) — companion module for scheduled
  triggers.
- [tests](tests.md) — the manual escape hatch when "must be running
  right now" is a real assertion you want.
