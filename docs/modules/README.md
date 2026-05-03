# Modules

Atomos pipeline steps are implemented as modules. Each module is a Go
package under `internal/modules/<id>/` that registers itself at
init-time and is referenced from YAML by its `module:` id. This
directory documents every built-in module: what it does, the YAML
schema it accepts, and the runtime assertions it exposes to
`atomos build --test`.

## Testing philosophy in one paragraph

Every built-in module produces auto-derived tests, and every page in
this directory describes them under **Auto-derived tests**. The
goal is to verify the *concept* the user wrote down, not the
mechanic the module ran: if a module configures a hostname, the test
must confirm the system identifies as that hostname — not merely
that `/etc/hostname` was written. A test that reads back the file
the module just wrote is a tautology and is not enough on its own.
Each module page leads with one sentence stating the concept being
verified, and annotates each assertion with its level (1 = file
exists, 2 = system reflects the change, 3 = a program reports the
setting correctly, 4 = the dependent program behaves correctly). The
hierarchy and the engineering reasoning are in
[../contributing-modules.md#writing-tests-for-a-module](../contributing-modules.md#writing-tests-for-a-module).

High-level (composers — recommended for most users):

| Module | Purpose | Auto-derived tests |
| --- | --- | --- |
| [systemd-service](systemd-service.md) | Run a command as a hardened systemd service | hardening directives present + composed `systemd-units` checks |
| [systemd-timer](systemd-timer.md) | Schedule a timer that triggers a service | schedule directives present + composed `systemd-units` checks |

Primitives (low-level building blocks):

| Module | Purpose | Auto-derived tests |
| --- | --- | --- |
| [apt-install](apt-install.md) | Install Debian packages | `dpkg -s` per package |
| [btrfsmount](btrfsmount.md) | Mount a btrfs subvolume at boot | (none) |
| [file-copy](file-copy.md) | Copy host files into the rootfs | exact content + mode per entry |
| [hostname](hostname.md) | Set hostname and `/etc/hosts` | file + live `hostname` |
| [kernel-install](kernel-install.md) | Install the kernel and systemd | dpkg + vmlinuz + UKI stub |
| [keyboard](keyboard.md) | Set the XKB console layout | XKB fields in `/etc/default/keyboard` |
| [locale](locale.md) | Generate locales and set the default | `LANG=` + `locale -a` |
| [systemd-units](systemd-units.md) | Install / enable / disable / mask units (used by the systemd-* composers above) | unit file + `is-enabled` state |
| [timezone](timezone.md) | Set the system timezone | `/etc/timezone` + `/etc/localtime` |
| [users](users.md) | Create users and groups | `getent passwd / group / shadow` |

Manual escape hatch:

| Module | Purpose | Auto-derived tests |
| --- | --- | --- |
| [tests](tests.md) | User-authored manual assertions for the rare cases auto-inference cannot cover | the user's checks |

To add a new module, see
[../contributing-modules.md](../contributing-modules.md).
