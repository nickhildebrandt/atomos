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

**What would be verified:** the configured subvolume is mounted at
the requested path with the requested options. We do not expose any
auto-derived tests because the only sound assertion runs against a
real btrfs device that the build chroot does not have, and a level-1
file check on `/etc/fstab` would only prove the line was written —
not that the kernel honours it. The recommended pattern is a manual
[tests](tests.md) step using `findmnt`:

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
