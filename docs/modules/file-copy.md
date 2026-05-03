# file-copy

Copies host-side files into the rootfs at chosen destinations with
explicit modes. Source files are read at build time; their contents
are also hashed and recorded as cache `AuxInputs` so changes invalidate
the layer even when the YAML referencing them is unchanged.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `entries` | `[]Entry` | — | Required. Each Entry is one copy. |

### Entry

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `src` | `string` | — | Required. Absolute or relative host path. |
| `dst` | `string` | — | Required. Path inside the rootfs (leading `/` allowed). |
| `mode` | `int (octal)` | `0o644` | YAML accepts `0o644` literal form. |
| `owner` | `string` | `root` | Reserved for future use. |
| `group` | `string` | `root` | Reserved for future use. |

## Example

```yaml
- id: drop-config
  module: file-copy
  with:
    entries:
      - {src: ./files/sshd_config, dst: /etc/ssh/sshd_config, mode: 0o600}
      - {src: ./files/motd, dst: /etc/motd}
```

## Auto-derived tests

**What is verified:** every requested destination in the booted
image has the byte-exact content of the host source AND the
configured mode. A renderer that wrote the file but corrupted the
content, or wrote the right content but with the wrong permissions,
fails this check.

For each entry:

- `file-copy:<dst>` (level 1) — runs against the booted image:
  - reads the file at `dst`,
  - asserts `Equals` matches the host file's content,
  - asserts the file's mode matches (`0o644` if not specified).

The host file is read at test-derivation time, so editing the source
file between two `atomos build --test` runs is detected as a content
mismatch — the test catches the difference even though the YAML did
not change.

## See also

- [systemd-units](systemd-units.md) — for unit files specifically;
  installs at the right path and supports enable/disable.
- [contributing-modules.md](../contributing-modules.md) — `AuxInputs`
  pattern this module uses for content-based cache invalidation.
