# btrfsmount

Mounts a btrfs subvolume at a configured path inside the running
system. The module writes an `/etc/fstab` entry (or systemd `.mount`
unit) and ensures the mountpoint directory exists so the kernel will
attach the subvolume at boot.

## Parameters

See `internal/modules/btrfsmount/btrfsmount.go` for the current schema
(this module is intentionally lightweight; the source is
self-explanatory and unlikely to grow). Typical fields:

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `device` | `string` | — | Block device or `LABEL=` / `UUID=` form. |
| `subvol` | `string` | — | Subvolume name. |
| `mountpoint` | `string` | — | Absolute path inside the rootfs. |
| `options` | `string` | `defaults` | Mount options. |

## Example

```yaml
- id: home
  module: btrfsmount
  with:
    device: LABEL=DATA
    subvol: '@home'
    mountpoint: /home
    options: defaults,compress=zstd
```

## Auto-derived tests

This module does **not** currently expose auto-derived tests: the
mounted filesystem only appears at runtime (the build chroot has no
btrfs device to inspect), so the assertion belongs in a manual
[tests](tests.md) step against a known-present file under the
mountpoint or a `findmnt` command.

```yaml
- id: home-mount-asserts
  module: tests
  with:
    checks:
      - name: home is a btrfs mount
        check: command
        argv: [findmnt, -n, -o, FSTYPE, /home]
        stdoutEquals: btrfs
```

## See also

- [tests](tests.md) — for runtime mount assertions.
