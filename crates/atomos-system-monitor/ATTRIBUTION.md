# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-system-monitor | git+https://gitlab.gnome.org/GNOME/gnome-system-monitor | d464bed88296cf219564e28a1232d151f801ab50 | d464bed88296cf219564e28a1232d151f801ab50 | GPL-2.0-or-later |

This crate, the System Monitor of the atomos Desktop, is a port of
**GNOME System Monitor**, as its `main` branch stands at the point the
manifest follows (repository
<https://gitlab.gnome.org/GNOME/gnome-system-monitor>), to Rust. GNOME is
named here as the origin only; the product is "System Monitor" of the
atomos Desktop. `docs/desktop/ports/system-monitor.md` is the porting
specification: what was ported, what was dropped and why, and every fix.

It ports the application, the window and its three pages, a process's
dialogs, the preferences, the columns kept and the dates to Rust in `src/`
(`## Files` names each upstream file and the module it is in); what
decides without GTK -- the reading of the kernel's files, the process
table and its tree, the resources' histories, the file systems and the
signals -- is the sibling crate `atomos-system-monitor-model`, which
carries its own `ATTRIBUTION.md`. Upstream's interface definitions
(`data/interface.ui`, `data/menus.ui`, `data/disks.ui`,
`data/procproperties.ui`, `data/memmaps.ui`, `data/openfiles.ui` and
`data/preferences.ui`) are rewritten as the port's `data/ui/` for its
widgets; the confirmation texts of `src/procdialogs.cpp` and
`src/procactions.cpp` and the keys' titles of `data/shortcuts-dialog.ui`
are taken. The settings schema (the keys the port reads, with upstream's
summaries), the desktop entry and the AppStream metainfo are in `data/`;
upstream's `po/*.po` are kept by (context, msgid) in this crate's `po/`.

## Licence

GNOME System Monitor is licensed GPL-2.0-or-later as a whole (`COPYING`),
and every source file of `src/` says so in its SPDX line
(`GPL-2.0-or-later`). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" allows; the text is
in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.SystemMonitor.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Authors, as upstream lists them

- Developers (the about dialog, `src/interface.cpp`): Kevin Vandersloot,
  Erik Johnsson, Jorgen Scheibengruber, Benoît Dejean, Paolo Borelli, Karl
  Lattimer, Chris Kühl, Robert Roth, Stefano Facchini, Jacob Barkdull,
  Ondřej Míchal.
- Documenters (the same dialog): Bill Day, Sun Microsystems.
- Artists (the same dialog): Baptiste Mille-Mathias.
- Copyright, as the dialog states it: 2001-2004 Kevin Vandersloot,
  2005-2007 Benoît Dejean, 2011 Chris Kühl.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) credits upstream's developers as upstream's
own dialog lists them, without their addresses, under "Authors of GNOME
System Monitor", and names upstream's copyright as that dialog states it,
its licence (GPL-2.0-or-later) and the port's.

### Icons

The app icons `org.gnome.SystemMonitor.svg` and
`org.gnome.SystemMonitor-symbolic.svg`, and the pages' icons
`processes-symbolic.svg` and `resources-symbolic.svg`, which Adwaita does
not have, are all from `data/icons/public/hicolor/`, renamed under the
port's application ID (`de.ts13.atomos.SystemMonitor-processes-symbolic.svg`,
`de.ts13.atomos.SystemMonitor-resources-symbolic.svg`) so that no other
app's icon of the same name stands in for them, under `data/icons/`. The
File Systems page shows Adwaita's `drive-harddisk-symbolic`, as upstream's.

The icons carry no licence of their own in upstream's tree and are therefore
taken under upstream's GPL-2.0-or-later, and conveyed here under
GPL-3.0-or-later with the rest.

## What atomos changed

- The kernel's files are read directly, by the model's parsers, in place
  of libgtop; libgtop's server, its setuid helper and its silent zeros on
  an unreadable file go with it.
- A signal reaches only the person's own processes, through a pidfd held
  to the start time the list showed; there is no privileged path: the
  privileged helpers `gsm-kill`, `gsm-renice` and `gsm-taskset`, run
  through pkexec, and their polkit policy
  (`org.gnome.gnome-system-monitor.policy.in.in`) are not taken, only
  `src/action-impls/gsm-kill.c`'s failure texts, by the model's `signal`.
- The window's size and maximised state are the compositor's to keep
  (decision 0361); the colours are one key a series and the tables'
  columns are kept by name in child schemas, as the schema's header says.
- GTK's list views and colour dialog button stand in for upstream's legacy
  `GtkTreeView` code (`src/legacy/`, of which only `e_date.c`'s dates are
  taken) and its own colour button; the shortcuts dialog is the kit's,
  built from the one key table.
- The columns, Show All File Systems and how the graphs are drawn are the
  pages' view options, kept where they are shown, not preferences
  (R23.4, R23.10); a process's properties, memory maps and open files are
  dialogs one deep (R23.8).
- The Unit, Session, Seat and Owner columns, which upstream reads through
  systemd-logind, wait for the desktop's own login daemon's model (roadmap
  M22.144); the X Server Memory column is not kept, as there is no X
  server.
- No development profile and its icon (`org.gnome.SystemMonitor.Devel.svg`),
  no KDE desktop entry, no D-Bus service file, no screenshots and no release
  history.

## Not taken

- `gnome-system-monitor:src/lsof.cpp` -- the search for open files and its
  `lsof.ui`: not ported yet, it is built on this port's open files (roadmap
  M22.145).
- `gnome-system-monitor:src/setaffinity.cpp` -- changing the priority and
  the affinity (`renice.ui`, `setaffinity.ui`): they wait for
  `setpriority(2)` and `sched_setaffinity(2)` in `atomos-syscall` (roadmap
  M22.143).
- `gnome-system-monitor:src/legacy/gsm_color_button.c` -- upstream's own
  colour button: GTK's `GtkColorDialogButton` in its place (R5.5).

## Files

- `gnome-system-monitor:src/application.cpp` -> `src/application.rs` -- `GsmApplication`, its command line and page options, unique as upstream's; the actions and the primary menu the kit's, the page an option names not kept: the rulebook, R7.1, R23.2 and R8.3
- `gnome-system-monitor:src/interface.cpp` -> `src/application.rs` -- the about dialog's developers, documenters, artists and copyright, shown by the kit's dialog without addresses: R23.2
- `gnome-system-monitor:src/main.cpp` -> `src/application.rs` -- the program's start, a missing schema said on the command line rather than GLib aborting: the kit opens the settings as it launches
- `gnome-system-monitor:src/column-view-persister.c` -> `src/columns.rs` -- `GsmColumnViewPersister` and the tree view's column keys, one helper for both tables, kept by the columns' words, the widths written when the window closes: a write per pixel is no change of a setting (R8.3's departure, the port record's section 5)
- `gnome-system-monitor:src/legacy/e_date.c` -> `src/dates.rs` -- `procman_format_date_for_display` and `e_utf8_strftime_fix_am_pm`, filled by GLib's `g_date_time_format`: upstream's translated formats apply unchanged
- `gnome-system-monitor:src/disk.c` -> `src/file_system/imp.rs` -- `GsmDisk`'s properties, as a GTK 4 subclass in Rust: the columns' sorters read them (R4.3)
- `gnome-system-monitor:src/disk.c` -> `src/file_system/mod.rs` -- `GsmDisk`, a file system as the page lists it, its sizes' texts bound to the labels: the rulebook, R4.2 and R4.3
- `gnome-system-monitor:src/disks.c` -> `src/file_systems_page/imp.rs` -- the page's template children and its list, as a GTK 4 subclass: the template is the port's `data/ui/file_systems_page.ui`
- `gnome-system-monitor:src/disks.c` -> `src/file_systems_page/mod.rs` -- the page's list, a `GtkColumnView` over a sort model, each column sorted by its item's property; which file systems are listed the model's: R4.3
- `gnome-system-monitor:data/disks.ui` -> `src/file_systems_page/mod.rs` -- the page's columns, made in code over the model's values: R4.2
- `gnome-system-monitor:src/gsm-graph.c` -> `src/graph/imp.rs` -- `GsmGraph`'s lines, points and drawing mode, as a GTK 4 subclass: the page binds them (R4.5)
- `gnome-system-monitor:src/gsm-graph.c` -> `src/graph/mod.rs` -- `GsmGraph`, its grid of quarters and its lines drawn as GSK paths by `GtkSnapshot`, each series handed over whole: the model's resources notify nobody (R4.5)
- `gnome-system-monitor:src/load-graph.cpp` -> `src/graph/mod.rs` -- the lines, the Bezier curves, which here never overshoot, and the stacked chart; the graph read as an image whose description is its legend: upstream's issue #12
- own -> `src/journal.rs`
- `gnome-system-monitor:src/application.cpp` -> `src/keys.rs` -- the accelerators, in one table with the shortcuts dialog's, Set Affinity's Alt+S left out: R7.3, a key that does nothing is not offered
- `gnome-system-monitor:data/shortcuts-dialog.ui` -> `src/keys.rs` -- the shortcuts' sections and titles, the dialog built by the kit from the same table: R7.3
- own -> `src/lib.rs`
- own -> `src/main.rs`
- `gnome-system-monitor:src/application.cpp` -> `src/messages.rs` -- the command line's options' descriptions, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-system-monitor:src/interface.cpp` -> `src/messages.rs` -- the window's and the legends' messages, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-system-monitor:src/load-graph.cpp` -> `src/messages.rs` -- the graphs' legends' messages, a sentence of the memory's use new in the port: one message a translator can order
- `gnome-system-monitor:src/memmaps.cpp` -> `src/messages.rs` -- the dialogs' subtitle naming the process, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-system-monitor:src/openfiles.cpp` -> `src/messages.rs` -- the dialogs' subtitle naming the process, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-system-monitor:src/procdialogs.cpp` -> `src/messages.rs` -- the confirmation's buttons, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-system-monitor:src/util.cpp` -> `src/messages.rs` -- sizes, rates and percentages written as `format_size`, `format_rate` and the cell functions write them, in the units the preferences choose: upstream wrote the network in binary units whatever the preference said (the port record's F25)
- `gnome-system-monitor:data/menus.ui` -> `src/messages.rs` -- the primary menu's About, untranslated: the menu is the kit's (R23.2)
- `gnome-system-monitor:data/memmaps.ui` -> `src/messages.rs` -- the memory maps dialog's title and columns, untranslated: the dialog is one with the open files' (`src/process_listing/`)
- `gnome-system-monitor:data/openfiles.ui` -> `src/messages.rs` -- the open files dialog's title and columns, untranslated: the dialog is one with the memory maps' (`src/process_listing/`)
- `gnome-system-monitor:data/preferences.ui` -> `src/messages.rs` -- the columns' group title, the view options' submenu here: R23.10 keeps a view's state where it is shown
- `gnome-system-monitor:data/shortcuts-dialog.ui` -> `src/messages.rs` -- the shortcuts' titles and their context, untranslated: the shortcuts dialog is the kit's (R7.3)
- `gnome-system-monitor:src/prefsdialog.cpp` -> `src/preferences/imp.rs` -- the dialog's rows and the settings they change, as a GTK 4 subclass: the template is the port's `data/ui/preferences.ui`
- `gnome-system-monitor:src/prefsdialog.cpp` -> `src/preferences/mod.rs` -- an `AdwPreferencesDialog`, each row bound and written the moment it changes, opened on the window's page; how the graphs are drawn moved to the Resources page's view options: R8.3, R23.10
- `gnome-system-monitor:data/preferences.ui` -> `src/preferences/mod.rs` -- the three pages' rows, the Information Fields groups left to the view options: R23.4, R23.10
- `gnome-system-monitor:src/proctable.cpp` -> `src/process/imp.rs` -- a process's value, texts and children, as a GTK 4 subclass: the item a `GtkTreeListModel` holds (R4.3)
- `gnome-system-monitor:src/proctable.cpp` -> `src/process/mod.rs` -- a process an item kept and changed in place while it lives: the list neither loses its selection nor jumps (upstream's issues #144 and #261)
- `gnome-system-monitor:src/util.cpp` -> `src/process/mod.rs` -- each cell's text as upstream's cell functions write it, bound to the item's revision: the rulebook, R4.2
- `gnome-system-monitor:src/memmaps.cpp` -> `src/process_dialog.rs` -- the process named in the dialogs' subtitle; the banner that says why its files are unread new: upstream's dialogs kept stale values without a word
- `gnome-system-monitor:src/openfiles.cpp` -> `src/process_dialog.rs` -- the process named in the dialogs' subtitle; the banner that says why its files are unread new: upstream showed an empty list where libgtop could not read it
- `gnome-system-monitor:src/memmaps.cpp` -> `src/process_listing/imp.rs` -- the dialog's children, process, list and reading, as a GTK 4 subclass: one dialog for both lists
- `gnome-system-monitor:src/openfiles.cpp` -> `src/process_listing/imp.rs` -- the dialog's children, process, list and reading, as a GTK 4 subclass: one dialog for both lists
- `gnome-system-monitor:src/memmaps.cpp` -> `src/process_listing/mod.rs` -- the memory maps, read on a worker every five seconds while open, sorted as upstream's: upstream's two windows differ only in their title and columns, so they are one dialog
- `gnome-system-monitor:src/openfiles.cpp` -> `src/process_listing/mod.rs` -- the open files, read on a worker every five seconds while open, sorted as upstream's: upstream's two windows differ only in their title and columns, so they are one dialog
- `gnome-system-monitor:data/memmaps.ui` -> `src/process_listing/mod.rs` -- the memory maps' columns, made in code for the one dialog: R4.3
- `gnome-system-monitor:data/openfiles.ui` -> `src/process_listing/mod.rs` -- the open files' columns, made in code for the one dialog: R4.3
- `gnome-system-monitor:src/procproperties.cpp` -> `src/process_properties/imp.rs` -- the dialog's children and its process, as a GTK 4 subclass: the template is the port's `data/ui/process_properties.ui`
- `gnome-system-monitor:src/procproperties.cpp` -> `src/process_properties/mod.rs` -- the properties of the one process selected, an `AdwDialog` renewed with each table, a banner once the process has ended: R23.8, a dialog one deep
- `gnome-system-monitor:data/procproperties.ui` -> `src/process_properties/mod.rs` -- upstream's rows, written by the port's template: the signal buttons stay with the list, where they are confirmed
- `gnome-system-monitor:src/proctable.cpp` -> `src/processes_page/imp.rs` -- the page's children, properties and list, as a GTK 4 subclass: the template is the port's `data/ui/processes_page.ui`
- `gnome-system-monitor:src/proctable.cpp` -> `src/processes_page/mod.rs` -- one `GtkTreeListModel` for the flat list and the dependencies tree, changed in place, the selection following its processes, numbers aligned to the end: upstream's issues #144, #261 and #375
- `gnome-system-monitor:data/interface.ui` -> `src/processes_page/mod.rs` -- the Processes page's search bar, list and action bar, the actions also the rows' context menu: R23.4
- `gnome-system-monitor:src/load-graph.cpp` -> `src/resources_page/imp.rs` -- what the page keeps between readings, as a GTK 4 subclass: the template is the port's `data/ui/resources_page.ui`
- `gnome-system-monitor:src/load-graph.cpp` -> `src/resources_page/mod.rs` -- the four sections and their legends, handed every reading whether shown or not, the rate graphs on the model's 1-2-5 ceiling: upstream's issues #372, #380 and #12
- `gnome-system-monitor:data/interface.ui` -> `src/resources_page/mod.rs` -- the Resources page's sections, the legends' colour buttons GTK's colour dialog's: R5.5
- `gnome-system-monitor:src/application.cpp` -> `src/sampler.rs` -- the readings upstream's timeouts made on the window's thread, here asked of the model's source on worker threads, the file systems and a process's dialogs outside its lock: R12.1, a reading never holds a frame up
- `gnome-system-monitor:src/settings-keys.h` -> `src/settings.rs` -- the keys the port reads, the colours one key a series and the tables' keys in child schemas: decision 0361 leaves the window's size to the compositor
- `gnome-system-monitor:src/org.gnome.gnome-system-monitor.gschema.xml.in` -> `src/settings.rs` -- the schema's identifier and keys, a refused write said in the journal: the schema's header names each departure
- `gnome-system-monitor:src/interface.cpp` -> `src/window/imp.rs` -- the window's children, properties, actions and what it keeps between readings, as a GTK 4 subclass: the template is the port's `data/ui/window.ui`
- `gnome-system-monitor:src/interface.cpp` -> `src/window/mod.rs` -- the three pages and their readings, every reading paused while the window is suspended, a process's dialogs one deep: upstream's issue #372, R23.8
- `gnome-system-monitor:src/procdialogs.cpp` -> `src/window/mod.rs` -- the confirmation an `AdwAlertDialog`, the actions disabled for another user's process: the System Monitor has no privileged path
- `gnome-system-monitor:data/interface.ui` -> `src/window/mod.rs` -- the header bar, the view switcher and the view stack of the three pages, the switcher bar below the narrow width: R23.4
