# 0416 -- A document's name and the command line

**Date:** 2026-12-26
**Question:** Which programs on a desktop machine are handed a person's
document by its path on their command line -- atomos's apps and foreign
ones, from Files, the shell's search, the portal, an app's own opener, the
command line -- and what of it does the journal keep? Can journald be told
to leave the command line out? (The brief documentnames, roadmap M22.439;
the owner's rule: no secret, no document's content or name, in a log, at
debug level either, D-20261225-0413.)
**Answer:** **journald cannot be told; atomos's apps are handed no
document on their command line, and no entry names one; Chromium is, and
does.** journald stamps every entry a process says with its command line
(`_CMDLINE`), read unconditionally, and no setting of `journald.conf(5)`
or of a unit reaches that code. Every launcher of atomos -- Files, the
shell's search through Files's provider, the Camera's gallery, the file
actions, and GTK's launcher through GIO -- hands an app of atomos its
documents by `org.freedesktop.Application.Open` over the session's bus;
on a desktop machine in QEMU, documents of marked names opened from Files
and through Files's search provider, called as the shell calls it, in
the Text Editor, the Archive Manager and Files left the mark in no entry
of the journal and on no process's command line. Chromium, which has no D-Bus activation, is started by GIO
with the file's path as its argument, and says it.
**Consequence:** no desktop entry of atomos takes documents on its command
line (`Exec` without `%f`, `%F`, `%u`, `%U` and the deprecated `%d`, `%D`,
`%n`, `%N`, held by every app's conformance check), so that no launcher
that expands an entry as the specification says can put one there; Files's
search provider, the Archive Manager's sweep, the Sound Recorder's list and
the Console's start in a folder say no document's name in their lines;
the crash tests of M4.208 look for the mark in every entry. What stays is
below, with its carriers.

## journald's own settings

Read at systemd v257 (Debian 13's 257.13) and at `main` of 2026-12-26:

- `src/journal/journald-context.c:233` (`client_context_read_basic`)
  reads `/proc/<pid>/cmdline` into the client's context for every client,
  with no condition: `pid_get_cmdline(c->pid, SIZE_MAX,
  PROCESS_CMDLINE_QUOTE, &t)` (`:284` on `main`).
- `src/journal/journald-server.c:1107-1110` (`dispatch_message_real`)
  adds it to every entry: `if (c->cmdline) cmdline1 =
  set_iovec_string_field(iovec, &n, "_CMDLINE=", c->cmdline);`, beside
  `_COMM`, `_EXE` and the rest; `:1144-1145` adds `OBJECT_CMDLINE` for an
  entry about another process the same way.
- `src/journal/journald-gperf.gperf` lists every setting of
  `journald.conf`: storage, compression, sealing, rate limits, sizes,
  forwarding, levels, `SplitMode`, `LineMax` -- none that names a field.
  `main` has the same list.
- A unit's `LogFilterPatterns=` (`systemd.exec(5)`) drops whole entries
  whose `MESSAGE` matches, and `LogExtraFields=` adds fields: neither
  takes a trusted field out. A process cannot set a trusted field itself
  (`systemd.journal-fields(7)`, "Trusted Journal Fields").

So no setting leaves `_CMDLINE` out; a patch to journald would, and is no
way (the brief). The one way is that the command line holds no document.

## Who hands a document over, and how

Read in the code at 73b2d6b761 (crashsecrets' commit, the brief's base),
GLib 2.84.4 and GTK 4.18.6:

| Way | Who starts or tells the app | The document goes | On a command line? |
|---|---|---|---|
| Files, `Open` / `Ctrl+O` | `atomos-files` `launcher.rs`, by `atomos_activation::for_content_type` and `ask(Request::Open)` | `Open(as uris)` on the app's name | no; a type no activatable app opens is refused with a toast |
| The shell's search | the shell asks Files's provider (`org.gnome.Shell.SearchProvider2.ActivateResult`); Files opens a folder itself and a file by `Open` | `Open` | no |
| The dock and the overview | `atomos-shell` `launch.rs`, `Activate` | none | no |
| File actions (`Open in Console`) | `atomos-shell-interface` `file_actions.rs`, `ActivateAction` with the URIs | the action's parameter | no |
| The Camera's last capture | `atomos-camera` `gallery.rs`, `Open` | `Open` | no |
| An app's own opener: GTK's `FileLauncher`, `UriLauncher` (the Archive Manager's members, the Console's links, Help) | GTK 4.18.6 `gtkfilelauncher.c:592-612`: the `OpenURI` portal only where `gdk_display_should_use_portal` says so (Flatpak, Snap, `GDK_DEBUG=portals`), else `gtk_show_uri_full`, GIO's default handler | GLib 2.84.4 `gdesktopappinfo.c:2021-2034, 3326-3336`: `Open` over the bus to an entry that says `DBusActivatable=true`, else its `Exec` expanded and spawned (through `gio-launch-desktop`) as a child of the calling app | not for atomos's apps; **yes for Chromium** |
| The `OpenURI` portal | served by no image (atomos-portal serves `Settings` and `Trash`, `call.rs`; roadmap M22.98, brief 05-portalchooser) | -- | -- |
| Autostart | none: the session manager autostarts nothing; the apps start with the session's target, by their units, without arguments (`Unit::App`'s `ExecStart` is a path alone) | -- | no |
| The bus starting an app | `Type=dbus` units with `ExecStart=<program>` and no argument; the bus file's `Exec=/bin/false`, `SystemdService=` | -- | no |
| The Archive Manager's reader | `atomos-archive-manager-model` `reading/session.rs:180`: the archive handed as descriptor 0, no argument | descriptor | no |
| The kiosk | the kiosk image's system unit: Chromium with the configured page's URL last | its argument | yes -- a page the operator configured, no person's document |
| A command typed in a terminal | the person's own command line | its argument | yes, the person's own |

Before this block every app entry of atomos that takes documents --
Files `%U`, the Text Editor `%U`, the Archive Manager `%F` -- carried a
field code in its `Exec`, which no launcher of atomos expands (they all
send `Open`) but a launcher that spawns would; the field codes are gone,
and the check in `atomos-desktop-testkit` (`activation::violations`)
holds every app's entry to none. GLib reads an entry without them as
supporting neither files nor URIs (`g_app_info_supports_files`,
`g_app_info_supports_uris` look at `Exec` alone), so a lookup that asks
for an app that takes URIs -- `g_app_info_get_default_for_type(type,
TRUE)`, GIO's default handler of a file with no local path -- passes the
three apps over; every caller in atomos asks without (`atomos-activation`
`for_content_type`, Files's launcher), GTK's launcher asks without for a
local file, and GLib's D-Bus way reads no `Exec`. A launcher that adds the
file to a command line that names none, as `xdg-open`'s generic branch
does, would still put it there; the image ships no `xdg-utils`.

A second way a command line reaches the journal, found on the way:
dbus-daemon 1.16 says the first 50 bytes of the command line of a process
whose call makes it start a service (`bus/connection.c:44, :629`,
`MAX_LOG_COMMAND_LEN`; `bus/activation.c:2161`, "Activating via systemd:
... requested by ... comm=\"...\""), seen in the runs below as
`comm="/usr/bin/atomos-archive-manager"` and `comm="busctl --user -..."`.
A launcher of atomos holds no document on its command line, so this says
none; a foreign program that does and asks the bus to start a service --
the portal, the Secret Service -- would say up to 50 bytes of it.

## The runs

On a desktop machine of the testkit (`a_desktop_machine`, QEMU, the
build VMs atomos-build19 and -build14 for the first runs and
atomos-build2 for the last, the tree 73b2d6b761 with this block), `desktop_session::a_document_s_name_is_in_no_entry_of_the_journal_however_it_is_opened`:
a mark -- `atomos-document-mark-<nanoseconds in hexadecimal>` -- in the
names of a letter and a parcel (a tar archive whose member's name holds
it too) in `~/Named/Letter`, and of a report and a drawer in
`~/Named/Found`; the folders' own names hold none, so that the bus starts
Files for a call whose command line holds no mark.

- From Files: the folder shown, `Ctrl+A`, `Ctrl+O`: the letter in the
  Text Editor and the parcel in the Archive Manager, each started by the
  bus for Files's call.
- Through Files's search provider, called as the shell calls it, by
  `busctl`: `GetInitialResultSet` for the mark and `ActivateResult` for
  the report and the drawer: the report in the Text Editor, which the bus
  started for Files, the drawer in a window of Files. The shell takes no
  part -- the mark is never typed in its overview, whose `Enter` opens
  the first app's result, and the shell runs at its own level -- so what
  the shell itself says of a search's terms or of a chosen result is not
  measured here; that is left (roadmap M22.439).
- Then, the apps having run at GLib's debug level (`G_MESSAGES_DEBUG=all`
  in the session's manager's environment, so that every app it starts
  says its debug lines too) and been stopped, and journald having written
  what it was sent (`journalctl --sync`): every entry of each store the
  machine keeps (`journalctl -D`, and every journal merged, every user's
  among them), counted by its cursor, and every process's command line
  read for the mark as root:

```
store /run/log/journal 47501 0
store /var/log/journal none
fields:
processes:
end
```

  (the last run's: 47501 entries, no line of them holding the mark).

  The desktop fixture keeps no pool, so its journal is volatile alone
  (`Storage=volatile`, the journal module's "No pool" branch); journald
  writes the same fields to either store; a desktop machine on a pool
  is not among the testkit's fixtures yet, so the persistent store is
  read, and absent, here.
- The breaker: the Text Editor stopped and started by its path, the
  letter its argument, in a unit of `ada`'s manager at the same debug
  level: in the last run 26 lines of the store's entries held the mark
  when it was counted, and the 34 entries read a moment later held it,
  every one, as `_CMDLINE=/usr/bin/atomos-text-editor
  /home/ada/Named/Letter/atomos-document-mark-18f4c8585a8b7378-letter.txt`
  of its own process (`_TRANSPORT=journal`, GLib's own messages, its
  debug lines and the accessibility bus's warning among them), and its
  process's command line held it.

And `desktop_session::a_person_s_program_that_crashes_is_said_without_the_document_it_was_given`
(M4.208's, given its full width): the Text Editor handed a marked
document by `Open`, the mark in its environment too, ended by `SIGABRT`:
atomos's handler's one entry, and `marked 0` over every entry since the
crash's cursor, the editor's own among them -- where crashsecrets' run,
the editor started by its path, had the mark in the editor's own entry
(measurement 0410, "What remains"). In the same run the pooled machine's
`crashed::a_program_that_crashes_is_said_once_without_what_it_held_and_leaves_no_copy_of_its_memory`,
whose look now reads every entry since the crash, said `marked 0` for
root's crashed program and for an account's, and found its breaker's
mark, the crash said with what it held, in 5 lines.

## What stays

- **Chromium** (Debian's `chromium`, the image's browser, `text/html` and
  `x-scheme-handler/http(s)` in `mimeapps.list`): no D-Bus activation, so
  GIO starts it with the file's path or the URL as its argument, as a
  child of the app that asked, through `gio-launch-desktop`, which gives
  it a journal stream of its own named by its desktop file where the
  app's output is the journal (GLib 2.84.4 `gio/gio-launch-desktop.c:190-204`);
  so every line Chromium prints is an entry whose `_CMDLINE` holds the
  path. Measured in the run: `F1` in Files opened its manual page, and
  Chromium's lines were `SYSLOG_IDENTIFIER=chromium.desktop`,
  `_TRANSPORT=stdout`, `_CMDLINE=/bin/sh /usr/bin/chromium
  /usr/share/doc/atomos/html/desktop/files.html` (Debian's wrapper, then
  `/usr/lib/chromium/chromium` with its flags and the path last), and its
  browser process held the path on its command line. On the image today
  a person's document reaches Chromium by the Archive Manager's member of an HTML,
  PDF or image type (no other app takes those types; on this base the
  member's opening ends in `ENOSYS` under the app's unit, `openat2` under
  `RestrictSUIDSGID=`, archreview-r64 R64-7, which 01-openbeneath mends)
  and by a `file:` link the Console opens; Files refuses to open a type
  no activatable app opens. Ways that keep the name out, read: a descriptor under
  `/proc/self/fd` does not survive Chromium's single instance, which
  hands its arguments to the browser already running, where the number
  names another file or none; the document portal's path
  (`/run/user/<uid>/doc/<id>/<name>`) keeps the name. A document store
  that exports a document under a name of its own choosing -- the
  identifier and the type's extension -- would keep it out of the command
  line, at the price of the name the browser shows in its tab and its
  downloads; that is the store's to decide (26-docstore, M22.43), with
  the launcher that starts foreign programs (00-foreignlaunch, M22.282)
  and the portal's `OpenFile` (05-portalchooser). Each of those three
  briefs plans the path on the command line today; the coordinator is
  told.
- **A command a person types** with a document's name: the person's own
  command line, in their own terminal, said in their shell's history as
  well. Measured in the run: the Text Editor running, a typed
  `atomos-text-editor <path>`, in a unit of the person's manager with its
  environment and its output handed back as a terminal's is, ended 0 and
  left the name in no entry -- its instance hands the file to the one
  running and says nothing; started where no instance runs, it is that
  instance, with the name on its command line, as the breaker is.
- **The kiosk's page**: the operator's configured URL on Chromium's
  command line; no person's document.
- **Lines that quote a path in an error**: an error of GIO or of the
  system said whole (`journal::failed`) can name the file it failed on.
  This block takes the names out of the lines that say a document on
  purpose -- Files's search provider, the Archive Manager's sweep, the
  Sound Recorder's duration, waveform and waveform-cache lines, the
  Console's start in a folder whose name is no UTF-8 -- and, where it
  said a GIO error whose message names the recording's cache, the Sound
  Recorder's cache: it says GIO's kind of error alone (`PermissionDenied`,
  `TooManyLinks`), held by a test whose cache is named for a person's
  recording. Not out of every error; that is a rule for the logging
  standard of
  00-debugmode (D-20261225-0413's carrier), for which macOS's unified
  logging, whose dynamic strings are private unless marked public, is
  the established practice to compare with.

*(Amended 2026-12-27, crashsecrets2, the block re-laid on train B: the
shell's provider of file names is no longer Files's but the person's
search service, `atomos-search serve` (searchserve, roadmap M22.48), which
hands an activated result to Files's action `open-file`, and Files opens
it as above, by `Open`. Files's hand-over (`launcher::open_uri`) said the
result's URI in each of its four lines -- refused, gone, no app for its
type, not opened -- and now says which of these it was and the type,
never the file; the claim calls the search service as the shell calls it,
once its index has taken the documents in (`CatchUp`).)*

## How to repeat it

`vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu --
desktop_session::a_document_s_name_is_in_no_entry_of_the_journal_however_it_is_opened
desktop_session::a_person_s_program_that_crashes_is_said_without_the_document_it_was_given
--exact --nocapture`; each prints its looks.
