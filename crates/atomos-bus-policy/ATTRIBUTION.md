# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| dbus | git+https://gitlab.freedesktop.org/dbus/dbus | dbus-1.16.6 | - | AFL-2.1 OR GPL-2.0-or-later |

This crate, the bus's policy (decision 0240), holds which bus of its
kind, and who may own which well-known name, in the form atomos's own
D-Bus broker judges a request for a name by. Its standard is
dbus-daemon(1) of **dbus** 1.16 (repository
<https://gitlab.freedesktop.org/dbus/dbus>), "CONFIGURATION FILE"; the
module's documentation says where it departs from it, and why.

What it takes from dbus is behaviour, read and rewritten; no line is
translated:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| dbus-daemon(1), `<allow own>` under a user's `<policy>` | a name the policy lists owned only by the users it lists | `src/lib.rs` |
| `bus/system.conf.in`, `bus/session.conf.in` | the system bus refusing a name nobody is allowed (`<deny own="*"/>`), a person's session bus permitting every name | `src/lib.rs` |

`atomos-bus`'s tests of ownership hold the policy on the bus.

## Licence

This crate is Apache-2.0, as atomos's own crates are. It holds no code of
dbus's, so its licence binds none of it; it is named here for what was
learned from it.
