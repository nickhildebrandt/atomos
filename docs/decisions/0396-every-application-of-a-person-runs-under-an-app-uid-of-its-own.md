# 0396 -- Every application of a person runs under an app uid of its own

**Date:** 2026-12-26 · **Status:** accepted 2026-12-26 by the owner (Nick,
2026-12-26 16:54, D-20261226-1654: every application of a person runs as a
user of its own, the mechanism the coordinator's; Nick, 2026-12-26 16:55,
D-20261226-1655: fixed numbers per person and application by atomos's own
rule, as Android does, no accounts); the mechanism the design of the study
`appaccounts` (2026-12-26), written by the block `appnumbers` on 2026-12-31
· **Answers:** D-20261226-1654, D-20261226-1655 · **Paragraphs:**
CONTRIBUTING §12, §12b · the desktop's rulebook R18.1 · roadmap M22.3,
M22.545 · [Q-591](../QUESTIONS.md#settled) · **Builds on:**
[0216](0216-a-peer-s-identity-by-its-pidfd.md),
[0239](0239-every-app-is-activatable-by-its-own-unit.md),
[0323](0323-one-description-per-program-on-systemd.md),
[0411](0411-rights-and-separation-of-every-program-as-one.md)

## Context

A person's apps all ran as the person: one uid, so signals, `/proc`, the
user keyring, the kernel's limits per uid and every file of the person were
shared between the apps and with the person's session -- within one user
the group is a hurdle, not a boundary (0216). The owner decided that every
application of a person runs as a user of its own, as fixed numbers by
atomos's own rule, as Android does: no accounts, shown in no login and no
list of users, and the person notices nothing (D-20261226-1654,
D-20261226-1655). The study `appaccounts` compared four ways -- systemd's
users of the moment, its managed user namespaces, one uid with namespaces
and Landlock alone, and fixed numbers with records -- by start, memory and
the kernel's separation on systemd 257 and Linux 6.12, and chose the last.

## Decision

1. **The rule.** App `a` of person `p` runs under
   `N(p, a) = 1 900 000 000 + 1000 p + a`, `0 <= a <= 998`, `p` in the
   people's range (`atomos_config::accounts::PEOPLE`, 1000 to 59999);
   `N(p, 999)` is the group of `p`'s apps. The numbers,
   1 901 000 000 to 1 959 999 999, lie in what systemd leaves without a
   purpose (0x70000000 to 0x7FFDFFFF), below 2^31, and no other part of
   atomos gives ids in them. The rule is written once,
   `atomos_accounts::app`, its index a type that cannot hold 999 or more
   (`AppIndex`).
2. **The table.** An app's index is a row of the table of apps
   (`atomos_program_manifest::apps::APPS`): one row per app of the
   catalogue, with its index, short name, application ID, program, first
   release and, once it has left the images, the release it left in. The
   table only grows: a row's index, short name, application ID and first
   release never change, no row is taken out and a retired index is never
   given again (CONTRIBUTING §12b,
   the rule C-APPS-1 over every change).
3. **Records named by name alone.** Each app uid has a record named
   `<short name>-<p>`, written into the image: locked, no shell, no
   password, found by its name and by nothing else, listed nowhere. systemd
   starts no unit under a uid nobody names.
4. **The unit.** The system's service manager starts each app as
   `app-<AppID>@<p>.service` with `User=` and `Group=` `<short name>-%i`,
   in the group of the person's apps, in the person's app slice; no
   launcher of atomos's own stands in front of it (0323). A program says so
   in its manifest (`User::App`), the unit module writes the template, and
   the build's audit refuses an image in which another unit names an app's
   user or group, any unit names one by its number, or an app's template
   runs as anybody but its app or the person, a user of the moment among
   them. It reads each unit as systemd does: with every drop-in over it
   in every directory systemd reads one from -- an instance's own,
   `app-<AppID>@<p>.service.d`, its template's, a prefix's, every
   service's -- and each specifier filled in as the unit's name fills it,
   the person's place taken for a person's wherever it may be one.
5. **The app's data** lies in the person's apps' file system, opened with
   the person's key at their login, mounted at
   `/var/lib/atomos-apps/<p>`, in a directory systemd makes once under the
   app uid, mode `0700`; nothing re-owns it, and a restore under other uids
   is refused, not mended. Documents stay the person's: they are made by
   programs of the person and handed to apps.
6. **Services judge a caller** by its app uid and its unit, which must
   agree; the broker gives names, and the Secret Service its items, by app.
7. **The person's session sockets** are open to the group of the person's
   apps by plain Unix rights; Unix's rights model is used as it is, never
   passed by (D-20261226-1705).
8. **The programs of the person** -- Files (with the Archive Manager while
   it stands), the Console with what runs in it, the System Monitor and
   System Settings -- run as the person (`User::Person`, a closed list), and
   so does every program started from a desktop entry outside the image's
   catalogue.
9. **The person sees every process** and ends, restarts and freezes their
   own apps without a password through the manager that owns them; a plain
   `kill(2)` of an app is refused, as for any other user's process. The
   person reads their apps' journal entries through atomos's reader.

## Alternatives

- **Users of the moment** (`DynamicUser=yes`): uids shared with every
  service and recycled; the state outside the person's encrypted data.
  Refused.
- **systemd's managed user namespaces** (`PrivateUsers=managed`): a new
  range at every run, refused together with `User=`, no inode of its own
  on ZFS. `PrivateUsers=self` keeps the person's own uid. Refused.
- **One uid with namespaces and Landlock alone**: a wall in one direction,
  only for programs that confine themselves, and none for the keyring, the
  limits per uid or the files. Kept as the layer inside an app uid, not in
  place of one.
- **Numbers with no record** (systemd refuses them, `217/USER`); records
  listed by `getent`; a userdb service answering by the rule (a daemon and
  a reader where files suffice). Refused.

## Consequences

- An app opens no `/proc` entry of the session and signals none of it.
- Each app moves to its number with its port onto the library, once the
  way its documents reach it stands; the browser with the document store.
  Until an app's manifest says `User::App`, it runs as before.
- The desktop's rulebook R18.1 and roadmap M22.3 are amended here; 0216,
  0227, 0240 and 0274 by the blocks the study names for them.
