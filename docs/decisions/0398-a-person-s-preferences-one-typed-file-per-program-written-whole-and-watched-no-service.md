# 0398 -- A person's preferences: one typed file per program, written whole and watched, the project's layer beneath, no service

**Date:** 2026-12-26 · **Status:** amended 2026-12-30 by its carrier
01-prefsdefinitions (points 1 to 4 as built: the section at the end);
amended 2026-12-28 by 0410 (the
desktop's settings named by rulebook words, GNOME's names in the
portal's table; the person's file holds what the person set; its
writers; a picture an object; the library serves services too);
accepted 2026-12-26: the owner's own store of settings in Rust in place
of dconf (D-20261225-0931), with no compatibility with dconf or its like
unless Chromium uses it (dictated, 22:24, D-20261226-2224-2), simplified,
safer, more modern and fitted to atomos (voice, 22:40,
D-20261226-2240-2); the shape -- a file per program, no service -- the
study glibexit's, confirmed by the owner as relayed (about 23:00) and
accepted by the coordinator with three conditions (about 23:05, point 8).
It takes the place of the study settingsstore's draft 0372 (a store
service speaking dconf's protocol), which was never on develop and is not
accepted. The library's part 1 is built (2026-12-30, the section at the
end); the rest and its carriers are named in each point · **Amended by:**
[0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(2026-12-28; the section at the end) · **Supersedes in part:**
[0227](0227-the-portal-front-end-is-atomos-s-own.md) (its Settings read
from dconf: the portal serves the desktop's settings file, and its
readers of dconf's and GVDB's formats go) · **Paragraphs:** §3, §5,
§5d rule 52, §11e

## Context

On 2026-12-25 at 09:31 the owner decided that dconf is replaced by an
own store of settings in Rust: safer (a program changes its own settings
only), faster, smaller, compatible with programs that use dconf
(D-20261225-0931, replacing D-20261225-0926-3, "dconf kept and built").
The study settingsstore built it as a service with a store, in dconf's
protocol and format (its draft 0372). On 2026-12-26 at 22:24 the owner
narrowed it: no compatibility with dconf or its like has to be kept,
unless Chromium uses it, since only atomos's own programs run, on its
own compositor, Wayland only (D-20261226-2224-2); at 22:40: the store is
atomos's own, simplified, and above all safer, more modern and better
fitted to atomos (D-20261226-2240-2). The own interface library replaces
GTK, libadwaita and GLib, so no atomos program keeps GSettings
(D-20261226-1736).

The study glibexit (`~/tcc/offload-logs/glibexit-settings.md`, read on
develop fbcd013c92) asked first which settings exist, who writes and who
reads them: 158 keys of 13 apps' schemas, each written and read by its
program alone; the desktop's shared choices, written by the Settings
alone (0340) and read by the apps through the Settings portal, by the
compositor and by the settings daemon; the project's presets and locks,
from the configuration; the toolkit's own, which go with GTK. It
compared four shapes against the owner's five properties (each program
only its own, a change seen at once, a crash survived, a full disk
survived, the project's presets and locks): a service with a store, one
typed file per program written by the program and watched, the
configuration alone, and a session service the desktop and a program
share.

The store service's one advantage, "a program changes only its own,
because the store checks who calls", never held against a program that
does not ask: the store's files are the person's data in their home
(D-20261225-0846), written by a process of theirs, so any unconfined
process of the person can rewrite them directly, as it can rewrite
dconf's database today. Only confinement -- each app's own view -- makes
"each program only its own" true, and it makes it true for files just as
well. A service buys no protection a file lacks and costs a daemon, a
protocol, an identity lookup per caller and a round trip at every
start; the prototype measured 2.9 to 3.0 MB resident for the service and
64 to 77 µs for a round trip on atomos-build8, and `dconf-service`
6.4 to 6.6 MB.

Chromium 159.0.8154.112, read in its source (glibexit strand C): it has
no dconf client; its only GSettings reads (the GNOME proxy, GTK's key
theme, an accessibility fallback, an enterprise signal) are off on
atomos's session and build; its appearance comes through the Settings
portal. So D-20261226-2224-2's exception does not apply, and nothing of
dconf is kept for it.

## Decision

1. **No service.** Each program keeps its preferences in one typed file
   of its own, which it writes itself and watches, through one small
   library, `atomos-preferences` (to be built by 01-prefsdefinitions,
   which replaces the planned GVDB format and store blocks). No daemon,
   no unit, no bus name, no broker rule and no identity code exist for
   preferences.

2. **Definitions, typed, declared once** beside the program's entry in
   `atomos-programs` (0323's one description per program reaches it): a
   name, a type -- boolean, signed or unsigned integer with a range,
   floating point with a range, text with a bound, a choice among named
   values, a list of text, a record of named fields --, an initial value,
   the range or the choices, a length bound and a translated one-line
   summary. A key not declared does not compile; no procedural macro. No
   schema file is read at run time: a second declaration and a build-end
   compiler for what the type system already does.

3. **The file**, `$XDG_CONFIG_HOME/<program identifier>/preferences`, the
   directory from `atomos-directories`: the program's own directory, the
   one its confinement leaves writable.
   - One CBOR map of name to value in RFC 8949 §4.2.1's deterministic
     form through `atomos-cbor` ([0322](0322-cbor-read-and-written-once.md)):
     equal values give equal bytes. Bounds: 1 MiB a file, 64 KiB a text,
     4,096 items a list, refused at the write that would pass them.
   - Written whole with `replacement` (§5d rule 52: synced, renamed, the
     directory synced), mode 0600. A change is a read, a change and a
     write under `flock` on the directory (no lock file), the file read
     again first if its identity changed since it was last read, so two
     writers of one file lose nothing.
   - Read: an entry unknown, of the wrong type or out of range is left
     out of use, kept on disk and said once in the journal (no migration
     before 1.0, [0082](0082-no-compatibility-before-1-0.md)); a file
     that is not a well-formed map is set aside under a dated name, begun
     anew and said to the person with the way to restore it (the draft's
     question 2, answered (a), set-2); a full disk leaves the old file,
     keeps the value in memory and says so.
   - Refused: GVDB (nothing maps it any more), a text format (people
     change preferences through the Settings and the command, never the
     file), D-Bus marshalling on disk (a wire format, not a file format).

4. **The watch.** The library adds one watch on the program's own
   directory to its event loop (atomos-event-loop's watch module, by
   00-filewatch) and reports the keys whose effective value changed; the
   program's own writes are told apart by the file's identity. An event,
   never a poll; no flag file between programs.

5. **The desktop's shared choices** are one more such file, written by
   the Settings alone (0340) and read and watched by the portal, which
   serves them to the apps through the Settings portal as it does today,
   by the compositor and by the settings daemon. Only the Settings'
   view may write it. The portal's readers of GVariant, GVDB, GLib's
   schemas and dconf go, and with them the dconf database bound into the
   shell's components (05-prefsdesktop, held, with uiportsettings3).

6. **The person's command** (the draft's question 1, answered yes,
   set-1): a small command on the same library reads and changes a
   program's file under the lock, values printed by their definitions;
   the program sees the change by its watch. It never writes the
   desktop's file (04-prefsimage).

7. **The project's layer.** The build compiles the configuration's
   presets and locks into a read-only file per program in the image,
   under verity; the library lays it under the person's value. A locked
   key is always the project's value and is refused for change; a value
   written round the library changes nothing any reader gets. A project
   value for a privacy key is a build error (D-20261222-2231). It changes
   only with a new image, so it needs no watch (04-prefsimage).

8. **The coordinator's three conditions** (2026-12-26 about 23:05), each
   a tested case: (a) a full disk, a crash between the write and the
   rename, a damaged file, and a file written by an older or a newer
   version of the program each keep the person's values or say the
   damage, never reset them silently; (b) no secret goes into a setting,
   by type: atomos-secret's types are no setting's value, and logs and
   journal lines name settings, never values that are documents, paths
   or a person's names; (c) the lock never blocks a program's first
   frame: opening reads without it, and only a change takes it, trying
   without waiting first, any wait on the event loop.

9. **The order, with no interim** (D-20261226-1701): the library and the
   build's compilation land first, used by no program; each app's keys
   move with its own port of the interface library, which deletes its
   schema file, so each key has one home at every moment; the desktop's
   file comes with the Settings' pages, after every GTK program that
   reads a desktop key directly is ported; dconf, its GIO module and
   service, the desktop's GNOME schemas and the build-end runs of
   `glib-compile-schemas` and `gio-querymodules` leave with the last GTK
   program. Confinement, not this work, makes "only its own" true
   against a hostile program, for this shape as for any other.

## Alternatives

- **A service with a store** (the draft 0372): not safer before
  confinement, and a daemon, a protocol and a round trip at every start.
- **The configuration alone:** it cannot keep what a person changes
  while the machine runs; it is the project's layer (point 7).
- **A session service the desktop and a program share:** no value has
  two writers; the desktop's choices have one, the Settings, and the
  portal already carries them to the apps.
- **dconf kept, or a reader of its formats kept** (D-20261225-0926-3,
  D-20261225-0931's compatibility): withdrawn by D-20261226-2224-2;
  Chromium needs neither.

## Consequences

- dconf, GSettings, GVDB and GVariant leave atomos with the last GTK
  program; the portal's Settings part of 0227 is superseded so.
- Carriers: 01-prefsdefinitions (the library and the desktop's
  declarations; its part 1 built, the section at the end), 04-prefsimage (the compiler, the command,
  the claims), 05-prefsdesktop with uiportsettings3 (the desktop's
  file), 06-prefsacceptance (the start measured against GSettings' on
  the test laptop), and each app's `uiport*` block (its keys).

## Amended 2026-12-28 by 0410: one declaration, the person's values, the writers

[Decision 0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(the owner, D-20261227-1526-26, D-20261228-0305-9 and D-20261228-0320)
makes this library the one configuration interface's, and changes this
record so:

- **Its properties and words are 0410's:** each definition carries its
  deciding level, its initial value with its source and the properties
  0410 point 1 names; a picture is an object the library copies into
  the program's own directory, and the setting holds its name, never a
  path. The library serves atomos's services too (0410 point 9,
  D-20261229-1744).
- **The desktop's settings are named by rulebook words**
  (`appearance`, `accent`, `clock_format`, `lock_delay` ...), not by
  GNOME's schema and key names; the portal keeps its own table from each
  word to the name GTK and Chromium read (05-prefsdesktop).
- **The person's file holds the values the person set** -- a value equal
  to the preset is kept, and "reset" removes it -- in place of "the
  values that differ from the default"; a preset is never written into
  it (0410 point 3). It carries no synchronisation metadata.
- **Its writers:** the program; for the desktop's file the Settings, its
  window and its command alike (D-20261227-1526-25); for a program's
  file also the person's command, which never writes the desktop's;
  later the settings synchronisation's part that runs as the person,
  for settings that travel (0410 point 8).
- **The image's settings file and the resolution** are 0410's (points 2
  and 3).

## Amended 2026-12-30 by 01-prefsdefinitions: the file as built

Part 1 of 01-prefsdefinitions (roadmap M22.617) built the library and
its file; where it departs from points 1 to 4 above, this section is in
force:

- **Two crates** (point 1): `atomos-preferences-model`, the definitions,
  the values, both files' formats and the resolution with no input or
  output, and `atomos-preferences`, the file on disk; why two, 0410's
  section of 2026-12-30.
- **The types** (point 2): boolean, signed and unsigned integer with a
  range, floating point with a range, text with a bound, a choice among
  named values, a list of text, a record of named fields, and a picture
  (0410's object). A definition is a `static` of `atomos-programs`; a
  `Setting` or `Preference` made of it in a `const` item, the only place
  conformance lets one be made, stops the build where the definition is
  unsound.
- **The file** (point 3): `$XDG_CONFIG_HOME/<program identifier>/preferences`,
  one CBOR map in RFC 8949 section 4.2.1's deterministic form, at most
  1 MiB, a text at most 64 KiB and a list 4,096 items. A write is
  replacement with mode 0600 under an exclusive `flock` on the directory,
  tried without waiting first; where another holds it, the change is in
  force at once and waits, and a waiter the program sends off its first
  frame's path takes the lock and hands it back for the write. The file
  is read again before a write where its identity -- device, inode, size,
  change and modification time -- is not the one this process last read
  or wrote. Entries not understood are kept and written back unchanged,
  each said once by its name while the program runs. A file that is no
  map of preferences, a link, a pipe or a socket is set aside as
  `preferences.unreadable-<UTC time>` under the lock and while it is
  still the file judged, said in the journal and handed to the program
  to tell the person; where another holds the lock at the opening, it is
  left for the next write, which sets it aside so, never writing over it
  unsaid.
- **The watch** (point 4): one watch on the file through
  atomos-event-loop; each change it tells is answered with the settings
  whose value in force changed and where the file was set aside, nothing
  of the program's own writes.
