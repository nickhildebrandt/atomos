# keyboard

Sets the system XKB layout by writing `/etc/default/keyboard` and
running `dpkg-reconfigure keyboard-configuration` so the change is
applied to the systemd-managed console at boot.

The module pulls in `keyboard-configuration`, `console-setup`, and
`xkb-data` if they are not already installed.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `layout` | `string` | — | Required. XKB layout code (`us`, `de`, `gb`, …). |
| `variant` | `string` | `""` | Optional XKB variant (`nodeadkeys`, `dvorak`, …). |
| `model` | `string` | `pc105` | Keyboard model code. |
| `options` | `[]string` | `[]` | XKB options; joined by `,` in the file. |

## Example

```yaml
- id: kbd
  module: keyboard
  with:
    layout: de
    variant: nodeadkeys
    options: ["compose:ralt", "ctrl:nocaps"]
```

The module auto-injects with `layout: us` when the YAML omits it.

## Auto-derived tests

- `keyboard:XKBLAYOUT` — `/etc/default/keyboard` contains
  `XKBLAYOUT="<layout>"`.
- `keyboard:XKBVARIANT` (only when `variant` is set) — file contains
  `XKBVARIANT="<variant>"`.
- `keyboard:XKBOPTIONS` (only when `options` is non-empty) — file
  contains `XKBOPTIONS="<comma-joined>"`.

Atomos does not auto-assert via `localectl status` because that
requires DBus + `systemd-localed` which is not part of every minimal
test image.

## See also

- [locale](locale.md) — for `LANG` / locale generation, which is a
  separate concern from the keyboard layout.
