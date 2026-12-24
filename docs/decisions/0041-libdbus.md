# 0041 — The keyring speaks D-Bus through Debian's libdbus

**Date:** 2026-10-19 · **Status:** amended; accepted; amended 2026-12-21:
libdbus left atomos -- the compositor, its last user, speaks to logind
through `atomos-dbus` -- and AFL-2.1, which §11's list held for it (Q-192),
is off the list and out of `deny.toml`; amended 2026-12-20 by
[0150](0150-atomos-dbus.md): GDBus in every process that links GLib,
`atomos-dbus` in every other atomos process, zbus nowhere -- the keyring
speaks D-Bus through `atomos-dbus` and links libdbus no more ·
**Paragraphs:** §3, §4, §11, §14, §15 · Q-152, Q-192, Q-552 · **Supersedes
in part:** [0032](0032-networkmanager-asks-the-keyring.md) (`zbus` and its
exception) · **Amended by:** 2026-12-21, the compositor on `atomos-dbus`:
libdbus left atomos; [0150](0150-atomos-dbus.md);
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: no atomos application links GLib

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): atomos's own user interface
> library replaces GTK, libadwaita and GLib in atomos's programs, so every
> atomos program speaks D-Bus through `atomos-dbus`, on a non-blocking
> dispatch; GDBus remains only inside the foreign GLib programs of an
> image, and GLib in atomos's one confined media helper, which speaks no
> D-Bus through it (the owner's confirmation F8 (c) open). Until a program is ported, the amendment of 2026-12-20 below
> holds for it.

> **Amended 2026-12-20** (Q-590): the owner decided by voice, 2026-12-20
> about 19:50, for a D-Bus broker of atomos's own in Rust, which replaces
> dbus-daemon on the system and session buses, no other broker running
> (roadmap M22.35 to M22.41). The coordinator's decision of the same
> evening, after research `dbus-broker.md`, settles the client side: GDBus
> through gio-rs in every GLib process; the synchronous `atomos-dbus`
> client in every atomos process without GLib -- so **the keyring leaves
> libdbus** and the `dbus` crate this record chose; `zbus` nowhere. The
> dbus-daemon program leaves the images; Debian's `libdbus-1-3` stays for
> the Debian programs that link it. The text below stays for its reasons.

## Context

NetworkManager asks for a secret a profile leaves to an agent over D-Bus,
and only there ([0032](0032-networkmanager-asks-the-keyring.md)).
`atomos-keyring` answered it through `zbus`, under an exception of its own in
CONTRIBUTING §15: `zbus` is async inside, on an executor of its own, and the
keyring used its blocking API so that its own code stayed synchronous.
`zbus` 6 dropped that API (Q-152), and the owner decided to leave `zbus` for
the `dbus` crate over libdbus, synchronous, linked dynamically against
Debian's (Q-152, Q-192, [0039](0039-linked-against-debian.md)).

## Decision

**`dbus` 0.9 over `libdbus-sys`, linked against Debian's `libdbus-1-3`,** in
`atomos-keyring` alone. The keyring connects to the system bus — or to the
address a test hands it — and answers on one thread, in one loop:

- **NetworkManager's questions** — `GetSecrets`, `CancelGetSecrets`,
  `SaveSecrets`, `DeleteSecrets` on `org.freedesktop.NetworkManager.SecretAgent`
  at NetworkManager's agent path — are dispatched by a match on the path and
  the interface, a few lines of our own rather than `dbus-crossroads`'
  object model for one object with four methods. A method the interface does
  not have, or a call from anybody but the name NetworkManager holds, is
  refused by the interface's own error names.
- **NetworkManager coming and going** is the bus's `NameOwnerChanged` for its
  name, asked for before the bus is asked who holds the name now, so that
  nothing in between is missed. Each time it arrives, the keyring asks its
  `AgentManager` to take it — from the loop, not from inside the callback
  answering a message of the same connection.

Nothing in it is async, and no executor runs: **§15's eighth exception,
granted to `zbus`, is withdrawn**, under its number, so that what cites it
still finds it.

- **The licence**: libdbus is offered under AFL-2.1 or GPL-2.0-or-later and
  taken under AFL-2.1, which §11's list has (Q-192). The Rust crates are
  Apache-2.0 or MIT.
- **What does not change**: whom the keyring answers — NetworkManager alone,
  by the bus's own word on the sender — and what it answers with, the table
  beside the profiles.
- **The image has libdbus because the keyring asks for it**: the
  [`keyring`](../modules/keyring.md) module installs `libdbus-1-3` with every
  vault, and the build refuses an image without it.

## The alternatives

- **`zbus` 5, kept**: its blocking API is gone from 6, and 5's own parts are
  unmaintained crates already (`deny.toml` ignored their advisories).
- **`zbus` 6, async**: an executor in the process that holds the vault's
  keys, which is what the exception was written to keep out.
- **`dbus-crossroads`** for the dispatch: a crate more for one object.

## What it costs

- `zbus` and the crates it brought leave the keyring: its build goes from 115
  crates to 45, the lock file from 254 to 206, and the release binary from
  1.96 MB to 0.88 MB. `dbus` and `libdbus-sys` come in, `pkg-config` and
  `libc` already there.
- libdbus allocates a message's strings itself: a secret on its way to
  NetworkManager passes through buffers the keyring cannot wipe, as it passed
  through `zbus`'s — the bus carries it either way.

## What checks it

The keyring's own tests: a private bus on a socket of its own (a
`dbus-daemon` when this was written; atomos's own broker since 2026-12-22), a
NetworkManager played by the test on the same crate — holding the name,
taking the registration, asking — every answer and every refusal asked over
the bus, and NetworkManager restarted and registered with again
(`crates/atomos-keyring/tests/networkmanager.rs`). Its
`tests/linked.rs` held it then to the libraries it linked, libdbus among
them (decision 0150 took libdbus away; since 2026-12-24 its crate's
`libraries` holds what it links on the release's bytes, decision 0039's
Later), and
the acceptance test boots a machine whose PPPoE password comes from the vault.
