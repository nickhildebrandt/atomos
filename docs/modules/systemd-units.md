# systemd-units

Manages systemd unit files inside the rootfs: installs new units from
host-side files (rendered through atomos' Go-template helper), and
toggles the enabled / disabled / masked state of any unit.

State changes use `systemctl enable/disable/mask` inside the build
chroot. systemctl in offline mode (no PID 1) only manipulates the
unit symlinks under `/etc/systemd/system`, which is exactly the
scope of changes this module is responsible for.

Unit files are deliberately referenced by host path, not inlined into
the YAML. This keeps unit files in their native format (with editor
syntax highlighting) and lets the template engine render
build-time variables into them.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `units` | `[]Unit` | `[]` | Install new unit files. |
| `enable` | `[]string` | `[]` | `systemctl enable` for already-present unit names. |
| `disable` | `[]string` | `[]` | `systemctl disable`. |
| `mask` | `[]string` | `[]` | `systemctl mask`. |

At least one of these four lists must be non-empty.

### Unit

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | `string` | — | Required. Filename inside `/etc/systemd/system`, e.g. `my-app.service`. |
| `src` | `string` | — | Required. Host path to the unit file. Rendered through Go `text/template`. |
| `enable` | `bool` | `false` | When true, also runs `systemctl enable <name>` after install. |

## Example

```yaml
- id: app
  module: systemd-units
  with:
    units:
      - name: my-app.service
        src: ./units/my-app.service
        enable: true
    disable: [apt-daily.timer, apt-daily-upgrade.timer]
    mask:    [systemd-resolved.service]
```

A `./units/my-app.service` file referenced from this YAML supports
Go template syntax (e.g. `{{ .Hostname }}`); the data set is
currently empty, so files without `{{ ... }}` actions pass through
verbatim. Variables referenced against the empty set produce a build
error so typos are loud, not silent.

## Auto-derived tests

For each entry in `units[]`:

- `systemd-units:file/<name>` — file at
  `/etc/systemd/system/<name>` equals the rendered content of
  `<src>`.
- `systemd-units:enabled/<name>` (only when `enable: true`) —
  `systemctl is-enabled <name>` reports `enabled`.

For each name in the explicit lists:

- `systemd-units:enabled/<name>` — `is-enabled` reports `enabled`.
- `systemd-units:disabled/<name>` — `is-enabled` reports `disabled`.
- `systemd-units:masked/<name>` — `is-enabled` reports `masked`.

Atomos does **not** auto-assert that enabled units are currently
active: a unit installed with `enable: true` may legitimately fire
later (oneshot timer payload, network-dependent service, …). For
"unit must be running right now" assertions, use a manual
[tests](tests.md) module step:

```yaml
- module: tests
  with:
    checks:
      - name: my-app responds
        check: command
        argv: [systemctl, is-active, my-app.service]
        stdoutEquals: active
```

## See also

- [file-copy](file-copy.md) — for arbitrary files that are not
  systemd units.
- [tests](tests.md) — for runtime invariants beyond what this module
  auto-derives.
