# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| dbus | git+https://gitlab.freedesktop.org/dbus/dbus | dbus-1.16.6 | - | AFL-2.1 OR GPL-2.0-or-later |

This crate, the bus's policy (decisions 0228 and 0240), reads the
configuration `dbus-daemon` reads -- the subset the images' packages
write -- compiles it into one typed policy per bus, and judges by it
whether a connection may own a name, send a message or receive one. Its
standard is dbus-daemon(1) of **dbus** 1.16 (repository
<https://gitlab.freedesktop.org/dbus/dbus>), "CONFIGURATION FILE", and
the busconfig DTD; each module's documentation says where it departs
from them, and why.

What it takes from dbus is behaviour, read and rewritten; no line is
translated:

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| dbus-daemon(1), `<policy>` and its rules | the contexts, the default's, each group's and the user's, applied in that order; the last rule that matches decides; a prefix matching a name and the names below it, element by element | `src/lib.rs` |
| `bus/system.conf.in`, `bus/session.conf.in` | each bus's defaults, and the files each includes and in which order | `src/lib.rs`, `src/compiler.rs` |
| the busconfig DTD | the elements and attributes a file may hold, and what is refused | `src/document.rs` |

`atomos-bus`'s differential tests hold the policy, judged on the bus, to
Debian's `dbus-daemon` as an oracle.

## Licence

This crate is Apache-2.0, as atomos's own crates are. It holds no code of
dbus's, so its licence binds none of it; it is named here for what was
learned from it.
