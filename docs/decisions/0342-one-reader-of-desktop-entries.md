# 0342 -- One reader of desktop entries and one tokenizer of their command lines: `atomos-desktop-entry`

**Date:** 2026-12-24 · **Status:** proposed (block desktopentry, from
architecture review r24's finding R24-6 and r17's R17-9, carrying
20-codecowners' item 7; for the coordinator's acceptance) · **Amends:**
[decision 0150](0150-atomos-dbus.md) (the GLib side's one way, now for
desktop entries too) · **Paragraphs:** §5, §5a, §5d rules 17 and 28, §7

## Context

The freedesktop.org key file -- a desktop entry (Desktop Entry
Specification 1.5), a `mimeapps.list` (MIME Applications Associations
1.0.1), a `mimeinfo.cache`, a trash's information file (Trash
Specification 1.0) -- was read by hand in seven places, each its own way,
and they disagreed:

- the test daemon's `keyfile.rs`, the closest to GLib's `GKeyFile`, which
  took the first value of a key given twice where GLib takes the last,
  passed a vertical tab before a line over where GLib does not, and took
  any escape;
- the build's `mime_types`, which read a `#MimeType=` comment as the key
  (architecture review r9) and trimmed every element of a list;
- the audit of makeshifts, which read every `Exec=` line of every group,
  and the build's own decoder of a value's escapes and of `Exec`'s field
  codes beside it;
- the manual's build, which merged the translations into an entry by a
  scan of its lines, unescaping `\;` one way;
- the desktop's test harness, twice: its template of messages, which took
  a value raw and trimmed where `msgfmt` looks it up unescaped, so that a
  value with an escape was a message no translation could reach, and its
  check of an app's activation, with a third scan of the `[Desktop Entry]`
  group;
- the Document Scanner's copy of the template's scan;
- Files' model's reader of a trash's information file, "read as GLib's key
  files are", by a fourth scan.

Three queued blocks each believed it would build "the one reader"
(00-foreignlaunch's field codes, 20-codecowners' item 7, 26-envexports'
rewrite of `Exec`). The owner, 2026-12-23 03:09 (D-20261223-0309): never
two pieces of code for one format.

## Decision

**A leaf crate, `atomos-desktop-entry`, depending on nothing of this
project, reads the format as text and opens no file.** Three modules:

- **`keyfile`**: the key file read as GLib's `GKeyFile` reads it -- its
  blanks (GLib's five, not the vertical tab), groups merged, the last of a
  key given twice, keys' and locales' characters, `Encoding` in the first
  group, every locale kept -- and stricter only where it says so: a file
  over a mebibyte (thirty times the longest entry of a GNOME workstation,
  34,434 bytes), a NUL, a carriage return that ends no line. The file is
  its lines, in order, written back by `Display`, normalised: the blanks
  before a line, after a group's header and of a line of blanks alone
  dropped, every line ended by a line feed alone, the last one too -- a
  value escaped as GNU
  gettext's `msgfmt --desktop` escapes one (only a blank that begins it,
  where GLib's writer escapes every such blank; both read back alike), a
  line entering a file only through a check that it reads back
  (`push`, `insert`); reading takes a time in proportion to the file's
  length, whatever it holds; a value is kept as written and decoded as a string,
  a list, a list kept whole (GNU gettext's message of `Keywords`) or a
  boolean, an escape GLib refuses refused; the specification's order of
  locales (`lang_COUNTRY@MODIFIER` to `lang`).
- **`entry`**: a desktop entry held to the Desktop Entry Specification
  1.5: `[Desktop Entry]` first, no group or key twice, ASCII groups,
  `A-Za-z0-9-` keys and locales of the specification's form, each value
  read as its type (the seven booleans `true` or `false` alone, the lists,
  the strings), `Type` one of the three and `Name`, `Exec` unless D-Bus
  activatable, `URL` for a link, each action's group, `Name` and `Exec`.
  It hands out the messages a translation translates (`Name`,
  `GenericName`, `Comment`, `Keywords` whole) with their lines.
- **`exec`**: the `Exec` key's command line by the specification's quoting
  -- reserved characters only inside double quotes, `"`, the backtick, `$`
  and `\` escaped there and nothing else -- and field codes -- the seven,
  the deprecated six taken out, `%%`, none other, none inside a quote, at
  most one of `%f %F %u %U`, `%F`, `%U` and `%i` as arguments of their
  own -- the program a text without `=`. A command is expanded for a
  launch into whole arguments (one launch per file for `%f` and `%u`),
  never through a shell, prefixed (an environment's export), and written
  back quoted where it must be. A quote's empty argument beside field codes
  (`""%k`) stays an argument when the codes expand to nothing, as GLib's
  launch keeps it.

Every reader above reads through it: the test daemon's `keyfile.rs` moved
into it and deleted; the build's MIME cache and its audit of makeshifts
(each `Exec` of the entry and its actions, a command the specification
refuses an unreadable finding); the manual's merge of translations; the
harness's template and activation check; the Document Scanner's test copy;
Files' trash. The fuzz targets `read_key_file` (moved from the test daemon,
now the key file and the entry) and `read_exec_line`.

Every writer of the format writes through it as well (the coordinator,
2026-12-24: all of them, now), each by `KeyFile::of_group`, its bytes as
before: the build's MIME cache, a `;` in a desktop file ID now escaped so
that GLib reads one ID and a control character refused; the desktop
module's entry of the alarm service; the portal's and Files' records of a
trashed file. The D-Bus activation files the modules write are left to
their own writer, as their `Exec` to the audit's own reader: dbus-daemon
reads them by its own grammar, not GLib's.

A launch departs from GLib's in three places, each the specification's
reading, each held against GLib by the oracle test
(`a_launch_departs_from_glib_s_only_where_the_specification_reads_it_otherwise`):
files handed to a command with no `%f`, `%F`, `%u` or `%U` are refused,
where GLib appends them as `%f`; a URL that is no local file handed to
`%f` or `%F` is refused, where GLib drops it or hands a FUSE path; `%i`
with an empty icon expands to nothing, as the specification says, where
GLib hands `--icon` and an empty argument.

What the readers now say otherwise than before, each the specification's
reading:

- the build's MIME cache takes an element of `MimeType` as
  `update-desktop-database` does -- its trailing blanks off -- and only
  where it is a media type of RFC 6838's form, so that every key the cache
  writes is one GLib reads;
- the audit finds an `Exec` the specification does not allow unreadable,
  where it read it as a shell would before;
- the test daemon reads such an `Exec` as no program, so the entry cannot
  run for its claim, where GIO's more lenient split may start it -- the
  daemon says what the specification allows, and the audit names the same
  entry unreadable (the coordinator, 2026-12-24: accepted, one reader of
  the format, the specification's; held by the engine's
  `an_entry_whose_exec_the_specification_refuses_is_named_unreadable` on
  the entry the test daemon's `an_entry_that_cannot_run_is_passed_over`
  passes over);
- D-Bus activation files' `Exec` stays the audit's own reader: dbus-daemon
  splits it by its own grammar, not the Desktop Entry Specification's.

**GLib processes keep GIO's reading.** A program that links GLib does not
read these files itself where GLib reads them for it: GIO's
`GDesktopAppInfo`, its defaults and associations of `mimeapps.list`, and its
launch (`atomos-activation`, Files' "open with", decision 0235) stay GLib's,
as decision 0150 keeps GDBus beside `atomos-dbus`; GIO's answers are the
ones its own launch and `mimeapps.list` keep, and a second reader beside
them would rewrite what GIO already decides. What atomos's own code reads of
an entry's text -- a template, a claim of the test daemon, an image's tree
-- it reads here, GLib process or not. The two readers are held to each
other: a test of the desktop's harness, which links GLib as the desktop's
crates do (decision 0103) where the leaf may not, reads every generated
key file and command by both (`atomos-desktop-testkit`'s
`tests/desktop_entry.rs`).

> **Amended 2027-01-01** by the block uiportinterfaces (roadmap M22.537,
> [decision 0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)'s
> phase P1; for the coordinator's acceptance). "GLib processes keep GIO's
> reading" no longer holds for the table of the applications installed:
> the shell's list, its providers and its search, and the file actions
> Files and the Text Editor offer, read the entries through this crate's
> module `installed` -- the XDG data directories in their precedence,
> `NoDisplay`, `Hidden`, `OnlyShowIn` and `NotShowIn` by
> `XDG_CURRENT_DESKTOP`, an entry whose `TryExec` program `PATH` does not
> find left out, as `g_app_info_get_all` leaves it --, one table read again
> when the directories change, not GIO's `GAppInfo`; a file's media type
> is another's by the shared-mime-info database `atomos-mime` reads, not
> GIO's `g_content_type_is_a` -- each data directory's `mime/mime.cache`,
> read again whenever it changes, as GIO read it (atomos-desktop-kit's
> `media::follow`). atomos-shell-interface links no GLib. Two
> parts of GIO stay, each until its own port: the launch and the
> associations of `mimeapps.list` (`atomos-activation`, Files' "open
> with", decision 0235), and, in the programs on GTK, GIO's file monitors
> (`GFileMonitor`) on the directories the table is read from -- each
> `applications` directory and each directory below it an ID is read from,
> for one not there yet the nearest directory above it that is there, as
> the event loop's follow watches them (`installed::watched`) -- and on
> each data directory's `mime` directory (where it is not there yet, the
> data directory, or the nearest directory above that is there), never
> on a path not there, which GIO's monitor polls, as the
> one signal that they changed: only what tells the table or the media
> types to be read again, never a reading of its own.

## Alternatives

- **GIO's parser everywhere.** The build, the test daemon (static, no
  GLib), the audit and the launcher of 0238's amendment (no GLib process)
  cannot link it.
- **A reader as lenient as GLib's `g_shell_parse_argv` for `Exec`.** It
  takes single quotes, unquoted backslashes and `#` comments the
  specification does not; an entry read so would start what the
  specification's readers do not. The tokenizer here is the
  specification's, and every command it takes GLib launches with the same
  arguments but in the three departures above (held by the oracle test:
  256 generated commands in every run, 20,000 in one run while the crate
  was built); an entry
  only GLib takes is refused, and the audit says it cannot tell what it
  runs.
- **A module of an existing crate.** No crate is below all the readers:
  the engine, the test daemon, the desktop's harness and a GPL model share
  no crate but leaves (§5d rule 28).

## What checks it

- The specification's own example entry, every rule of an entry's form
  and of `Exec` as a table of partitions, each with the specification as
  oracle (`tests/specification.rs`); properties: a key file written reads
  back to its lines, a value written reads back as its text, a command
  written reads back to its arguments, a prefixed command gains its prefix
  and nothing else, an expansion makes no argument of anything but the
  entry's texts and the launch's files and names.
- The oracle (`atomos-desktop-testkit`'s `tests/desktop_entry.rs`):
  GLib's `GKeyFile` loads exactly the
  generated texts this reads, to the same groups, keys, raw values,
  strings, lists and booleans; GLib's launch (field codes filled, the line
  split by `g_shell_parse_argv`) gives every command this reads the same
  arguments, and the three departures GLib's answer beside this crate's.
- The fuzz targets `read_key_file` and `read_exec_line`.
- Each former reader's tests, run through the leaf.

## Amended 2026-12-27: the trash's records are the one trash's

*Block kitone (archreview-r45 F2-3), carried to train X by the
coordinator's ruling of 2026-12-27.* The portal's and Files' readers and
writers of a trash's information file are one: `atomos-trash`, the
desktop's one trash (decision 0227, amended 2026-12-26), whose `info`
module reads and writes the file through `keyfile` alone and keeps only
what the Trash Specification 1.0 says beyond a key file -- the first
group `[Trash Info]`, `Path` percent-encoded and `DeletionDate` to the
second, each once and without a locale, a key missing or given twice
refused. The portal and Files' model no longer depend on this crate;
`atomos-trash` does. Its tests hold the former readers' cases (REQ-SEC-18)
and the portal's record written by the one writer (REQ-SEC-19), and its
fuzz target `read_trash_info` writes what it read again through it.
