# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| dbus-broker | git+https://github.com/bus1/dbus-broker | v37 | - | Apache-2.0 |
| dbus | git+https://gitlab.freedesktop.org/dbus/dbus | dbus-1.16.6 | - | AFL-2.1 OR GPL-2.0-or-later |

This crate, the core of atomos's own D-Bus broker (decision 0228), takes
the place of `dbus-daemon` on every bus. Its standard is the D-Bus
Specification 0.43; where the specification leaves room, it follows the
two implementations it learned from, **dbus-broker** 37 (repository
<https://github.com/bus1/dbus-broker>) and **dbus-daemon** 1.16 (repository
<https://gitlab.freedesktop.org/dbus/dbus>), where they agree, and each
module's documentation says where it chose between them or departs from
both, and why.

What it takes from them is behaviour, read and rewritten; no line of
either is translated:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| dbus-broker's design | the broker pure, reading no file and starting no process, handed what it needs by its launcher; one event loop | `src/lib.rs`, `src/event_loop.rs` |
| dbus-broker `src/bus/name.c` (`name_ownership_update`) | a well-known name's owner replaced in one update, the asker moved to the front of the queue; the signals in its order | `src/names.rs`, `src/broker/mod.rs` |
| dbus-broker `src/bus/match.c` | match rules kept by the sender they name | `src/matches.rs` |
| dbus-broker's `user_charge` | each sender's fair share of a receiver's budget | `src/broker/outbox.rs`, `src/broker/budget.rs` |
| dbus-daemon `bus/services.c`, `bus/bus.c`, `bus/dispatch.c` | the semantics clients were written against: a name's queue, the driver's answers and errors, `BecomeMonitor`'s order | `src/names.rs`, `src/broker/driver.rs` |

`tests/differential.rs` holds the broker to Debian's `dbus-daemon` as an
oracle: the same conversations run on both, and what each connection is
told is to be the same.

## Licence

This crate is Apache-2.0, as atomos's own crates are. It holds no code of
dbus-broker's or of dbus's, so their licences bind none of it; they are
named here for what was learned from them.
