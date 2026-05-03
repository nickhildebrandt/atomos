# systemd-units

> **Low-level primitive.** Most users want
> [`systemd-service`](systemd-service.md) or
> [`systemd-timer`](systemd-timer.md) instead — those generate
> hardened unit bodies from typed YAML fields and compose onto this
> module under the hood. Reach for `systemd-units` directly only when
> you have an exotic unit (custom `.mount`, `.path`, `.socket`, a
> service that legitimately needs the security baseline relaxed) that
> the high-level modules cannot express.

Manages systemd unit files inside the rootfs: installs new units
either from a host-side file (rendered through atomos' Go-template
helper) or from an inline string body, and toggles the enabled /
disabled / masked state of any unit known to the system.

State changes use `systemctl enable/disable/mask` inside the build
chroot. systemctl in offline mode (no PID 1) only manipulates the
unit symlinks under `/etc/systemd/system`, which is exactly the
scope of changes this module is responsible for.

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
| `src` | `string` | — | Host path to the unit file. Rendered through Go `text/template`. Mutually exclusive with `contents`. |
| `contents` | `string` | — | Inline unit body, written verbatim. Used by composer modules (`systemd-service`, `systemd-timer`) that generate the body in Go. Mutually exclusive with `src`. |
| `enable` | `bool` | `false` | When true, also runs `systemctl enable <name>` after install. |

Exactly one of `src` or `contents` must be provided per unit.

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

**What is verified:** every unit landed at the path systemd actually
loads from (`/etc/systemd/system/<name>`) and is in the enable state
the user asked for, queried through systemctl rather than by reading
the symlink farm under `/etc/systemd/system/*.wants/`. A bad unit
file or a botched enable would pass a file-existence check and fail
these.

For each entry in `units[]`:

- `systemd-units:file/<name>` (level 1) — file at
  `/etc/systemd/system/<name>` equals the rendered content of
  `<src>`.
- `systemd-units:enabled/<name>` (level 2, only when `enable: true`) —
  `systemctl is-enabled <name>` reports `enabled`.

For each name in the explicit lists:

- `systemd-units:enabled/<name>` (level 2) — `is-enabled` reports `enabled`.
- `systemd-units:disabled/<name>` (level 2) — `is-enabled` reports `disabled`.
- `systemd-units:masked/<name>` (level 2) — `is-enabled` reports `masked`.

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
