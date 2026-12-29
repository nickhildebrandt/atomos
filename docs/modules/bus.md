# bus

## Summary

The system bus, on every image (Q-165). NetworkManager, logind, the
[keyring](keyring.md) and `systemctl` talk over D-Bus, and until now an image
had it only where a package that needs it happened to pull it in — a bus that
is there because something else is, which is a dependency made in the shadow
([§6a](../../CONTRIBUTING.md)). This module installs Debian's own `dbus`, the
reference daemon, on every image, as one step: one bus, one way. The same step
writes atomos's policy of a session's control, which every image's bus reads.

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)): a
machine without the bus its services talk over is not one this project builds.

## Prerequisites

[`apt`](apt.md): the package is installed through the package module like
every other ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).
[`system-file`](system-file.md): the policy of a session's control is written
through it.

## Declared ports

None: the system bus is a Unix socket, `/run/dbus/system_bus_socket`, and no
network reaches it.

## Hardening

The daemon is Debian's, under Debian's unit, as shipped
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)): what it lets
whom say is its policy files', which the packages that use it bring, and
atomos's own that modules write -- this one's, below, on every image.

### A session's control, by the session itself

`/etc/dbus-1/system.d/atomos-session-control.conf` lets logind's
`TakeControl` reach logind on one object alone,
`/org/freedesktop/login1/session/self`: the caller's own session, which logind
finds from the caller's control group
([decision 0365](../decisions/0365-the-lock-s-record-is-reached-by-its-compositor-alone.md),
amended 2026-12-28). It is read after logind's own file, which lets everybody
send it, as `/etc/dbus-1/system.d/` comes after `/usr/share/dbus-1/system.d/`
and the last rule that matches decides -- in `dbus-daemon` today and in
atomos's broker, which compiles the same file, tomorrow.

Why: logind lets any process of a session's person take control of a session
nobody controls. When a session's compositor is started again, its session is
a new one, and a program of the person's that watches logind's `SessionNew`
asked for it first -- 0.4 s after it killed the compositor, before the
successor could -- and took the seat, the card with it, with no lock's record
at all. The compositor runs in its session's scope (`session-<id>.scope`,
where pam_systemd puts it), which no other process of the person's can enter,
so `self` is its session and no one else's. `auto` is not let through: to a
caller in no session -- an app's unit, a service of the person's -- it is the
person's graphical session. Every other method of a session's control
(`ReleaseControl`, `TakeDevice`, `SetType` and the rest) logind answers the
session's controller alone, which the bus need not judge.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `bus:running` | L3 | its manager says `dbus.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) | The daemon runs. Not broken: stopped, every service on the machine would lose the bus with it |
| `bus:answers` | L3 | `busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetId`, within three seconds, answers a string | The bus answers on the running machine, asked over the bus as every service on it asks. Broken by holding the daemon still for a moment — every caller waits it out — and letting it go |
| `bus:session_control` | L3 | `setpriv --reuid=65534 --regid=65534 --clear-groups busctl --system call org.freedesktop.login1 /org/freedesktop/login1/session/c0 org.freedesktop.login1.Session TakeControl b false` says `Call failed: Access denied` | No account takes a session's control but from inside it: the bus refuses `TakeControl` on any session's object but `self` before logind hears of it (decision 0365, amended 2026-12-28; REQ-LOGIN-170). `c0` is no session's -- logind counts its own from `c1` -- so logind would answer it as an unknown object, never `Access denied`, which it says of a real session's control asked by another account: the refusal is the bus's alone. Broken by the file moved out of `/etc/dbus-1/system.d/` and the bus's configuration read again (`systemctl reload dbus.service`), where logind hears the call |

All three are made about every image, from no field ("from bus (default)").

The session-control file is held by `tests/session_control.rs`: built into an
image and read back, on Debian's `dbus-daemon` and on atomos's broker,
`TakeControl` reaches a logind of the test's own on `self` and is refused
`AccessDenied` on another session's path and on `auto`, over systemd's rules
of a session's control as every image's compiled policy holds them (the
approved copies under `tests/golden/bus-policy/`). `tests/bus_policies.rs`
judges each example image's own system bus, compiled from its own files: a
person's `TakeControl` reaches logind on `self` alone, and with the module's
file left out (the breaker) it reaches logind on another's session, as
systemd's own file lets it. On a desktop machine, the
QEMU test
`desktop_seat::a_desktop_session_s_seat_at_its_compositor_s_restart_is_the_compositor_s_alone`
races for the control of the session the compositor is started again in, as a
program of the person's, and is refused; on an image without the file it took
the seat (2026-12-28). The file is the module's golden case
(`tests/golden/bus/`), and `dbus-daemon` reading it is the module's oracle.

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
