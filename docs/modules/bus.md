# bus

## Summary

The system bus, on every image (Q-165). NetworkManager, logind, the
[keyring](keyring.md) and `systemctl` talk over D-Bus, and until now an image
had it only where a package that needs it happened to pull it in — a bus that
is there because something else is, which is a dependency made in the shadow
([§6a](../../CONTRIBUTING.md)). This module installs Debian's own `dbus`, the
reference daemon, on every image, as one step: one bus, one way.

With it, the bus's limits (`/etc/dbus-1/system.d/atomos-limits.conf`): the
bus stands on the [protected list](../boot/exhaustion-attacks.md#the-protected-list),
out of the kernel's out-of-memory killer's reach, so what it keeps for others
is bounded by its limits or by nothing. A connection's queue, what is read
from it and a message are 1 MiB each, twice the most measured for any
connection (measurement 0171); an account holds at most 96 connections and
the bus 192, 1.6 and 2.2 times what a desktop's system bus held. A
connection so holds at most 4 MiB of the bus, an account 384 MiB.

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)): a
machine without the bus its services talk over is not one this project builds.

## Prerequisites

[`apt`](apt.md): the package is installed through the package module like
every other ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).

## Declared ports

None: the system bus is a Unix socket, `/run/dbus/system_bus_socket`, and no
network reaches it.

## Hardening

The daemon is Debian's, under Debian's unit, as shipped
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)): what it lets
whom say is its policy files', which the packages that use it bring.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `bus:running` | L3 | its manager says `dbus.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) | The daemon runs. Not broken: stopped, every service on the machine would lose the bus with it |
| `bus:answers` | L3 | `busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetId`, within three seconds, answers a string | The bus answers on the running machine, asked over the bus as every service on it asks. Broken by holding the daemon still for a moment — every caller waits it out — and letting it go |

Both are made about every image, from no field ("from bus (default)"); so
is [`memory:bus_bounded`](memory.md#tests), which holds the limits.

## Pitfalls

**There is no block to turn it off**, and writing one is an unknown field:

```yaml refused syntax
# gw01.atomos.yaml
bus: false
```

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [networkmanager](networkmanager.md), [keyring](keyring.md) — what talks over it
- [what every image has](../build/what-every-image-has.md)
