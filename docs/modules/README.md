# Modules

Atomos pipeline steps are implemented as modules. Each module is a Go
package under `internal/modules/<id>/` that registers itself at
init-time and is referenced from YAML by its `module:` id. This
directory documents every built-in module: what it does, the YAML
schema it accepts, and the runtime assertions it exposes to
`atomos build --test`.

| Module | Purpose | Auto-derived tests |
| --- | --- | --- |
| [apt-install](apt-install.md) | Install Debian packages | `dpkg -s` per package |
| [btrfsmount](btrfsmount.md) | Mount a btrfs subvolume at boot | (none) |
| [file-copy](file-copy.md) | Copy host files into the rootfs | exact content + mode per entry |
| [hostname](hostname.md) | Set hostname and `/etc/hosts` | file + live `hostname` |
| [kernel-install](kernel-install.md) | Install the kernel and systemd | dpkg + vmlinuz + UKI stub |
| [keyboard](keyboard.md) | Set the XKB console layout | XKB fields in `/etc/default/keyboard` |
| [locale](locale.md) | Generate locales and set the default | `LANG=` + `locale -a` |
| [systemd-units](systemd-units.md) | Install / enable / disable / mask units | unit file + `is-enabled` state |
| [tests](tests.md) | User-authored manual assertions | the user's checks |
| [timezone](timezone.md) | Set the system timezone | `/etc/timezone` + `/etc/localtime` |
| [users](users.md) | Create users and groups | `getent passwd / group / shadow` |

To add a new module, see
[../contributing-modules.md](../contributing-modules.md).
