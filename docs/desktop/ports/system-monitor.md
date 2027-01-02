# Porting GNOME System Monitor (main at d464bed8)

The porting specification of `atomos-system-monitor` and
`atomos-system-monitor-model` ([the playbook](../porting.md), step 0.2):
which upstream is ported and why, the map of its files to Rust modules, the
kernel's files it reads, its windows, settings and translations, what is
dropped, and the list of upstream's bugs and weaknesses the port fixes
(**F**) or leaves to a product decision (**D**). It was written as the port
began; the crates' own documentation says what each module is now, and
`ATTRIBUTION.md` beside each manifest what it ports. Where the port departs
from this plan, the crate's documentation is right and this page is the
record of what was planned.

The port's first slice, roadmap row M22.29, brought the three pages --
processes, resources and file systems -- and the four signals, for the
person's own processes. Its second, M22.127, brought the rest of upstream's
windows: the dependencies tree, a process's properties, memory maps and
open files, the preferences, the columns a person chooses and keeps, and
the command line's page options. What is left is named in section 9.

## 1. Which upstream

GNOME System Monitor's `main` branch at **d464bed8** (2026-12-10), whose
`meson.build` says **51.1**, the release of 2026-10-06 with the
translations since. Debian 13 ships 48.1, which the oracle tests may ask
where they agree (section 7).

| | |
|---|---|
| App id | `de.ts13.atomos.SystemMonitor` |
| Domain | `atomos-system-monitor` |
| Program | `atomos-system-monitor` |
| Manual page | `desktop/system-monitor` |
| Upstream licence | GPL-2.0-or-later (every file of `src/` says so in its SPDX line) |
| Port's licence | GPL-3.0-or-later (decision 0103) |

Upstream is C and C++ on gtkmm and libgtop: 30,799 lines in all, of which
the program is about 12,000 (`src/`, `data/*.ui`). libgtop reads the
kernel's files for it; the port reads them itself (section 3).

## 2. Architecture map

### 2.1 The model, `atomos-system-monitor-model`

| Upstream | Module | What it holds |
|---|---|---|
| libgtop's `procstate`, `proctime`, `procmem`, `procuid`, `procio`, `procargs` | `proc::stat`, `proc::statm`, `atomos_peer::status`, `proc::io`, `proc::cmdline` | a process's files under `/proc/<pid>/`, each read by a pure `read`; its users by the one reader of them, `atomos_peer::status` |
| libgtop's `cpu`, `mem`, `swap`, `netload`, `fsusage`, `uptime` | `proc::cpu`, `proc::meminfo`, `proc::uptime`, `proc::net_dev`, `proc::diskstats` | the system's files under `/proc` |
| libgtop's user lookup (`getpwuid`) | `accounts` | the accounts of `/etc/passwd`, a uid's name |
| `src/proctable.cpp` `refresh_list`, `update_info` | `sample`, `reader` | one look at the kernel: every file read through atomos-syscall, relative to one descriptor of `/proc` and one of each process's directory |
| `src/proctable.cpp` (`update_info`, `iter_matches_search_key`, the sort functions), `src/util.cpp` (`format_process_state`, `format_duration_for_display`) | `processes` | the table from two looks: CPU per cent, memory, disk rates; which processes are shown; the search; the order of each column |
| `src/procactions.cpp`, `src/procdialogs.cpp`, `src/action-impls/gsm-kill.c` | `signal` | the four actions, who may be signalled, and the signal sent through a pidfd |
| `src/load-graph.cpp` (the data half), `src/gsm-graph.c` (the scale) | `resources` | the graphs' histories and their scales |
| `src/disks.c`, `src/disk.c` | `file_systems` | the mounted file systems and their usage |
| libgtop's `procmap` (`/proc/<pid>/smaps`), `src/mem-map.c` | `proc::maps` | a process's memory maps, and its writable memory |
| libgtop's `procopenfiles` (`/proc/<pid>/fd`, `/proc/net/{tcp,tcp6,udp,udp6,unix}`), `src/open-file.cpp` | `proc::inet`, `proc::unix`, `open_files` | a descriptor's link, the sockets of the process's own network namespace, and an open file's kind and object |
| `src/procinfo.cpp`'s control groups (`/proc/<pid>/cgroup`) | `proc::cgroup` | the control groups as upstream names them |
| `src/util.cpp` `get_nice_level` | `priority` | a nice value's level, Very High to Very Low |
| `src/proctable.cpp` (the tree: `insert_info_to_tree`) | `processes::forest` | which shown process hangs under which, a forest whatever the order |
| `src/smooth_refresh.cpp` | `smooth` | the processes' interval lengthened while the monitor itself is busy |
| every `_()` of the above | `text` | the messages, untranslated, and their listing; a duration as upstream writes it |

The kernel's mount table is read by `atomos-mounts`, the workspace's one
reader of it (CONTRIBUTING §5d rule 28), which gains the mount's source,
the field the File Systems page names as the device.

### 2.2 The program, `atomos-system-monitor`

| Upstream | Module | What it holds |
|---|---|---|
| `src/main.cpp`, `src/application.cpp` | `application` | `PROGRAM`, the command line and its page options, the window shown or presented |
| every `_()` of the program | `messages` | the program's messages and their notes; sizes and rates in the units chosen |
| `data/shortcuts-dialog.ui`, `src/interface.cpp`'s accelerators | `keys` | the key table (R7.3) |
| `src/settings-keys.h`, `src/org.gnome.gnome-system-monitor.gschema.xml.in` | `settings` | the schema's keys and its two tables' child schemas |
| `data/interface.ui`, `src/interface.cpp` | `window` | the header bar's view switcher, search, view options and menu; the view stack of the three pages; the three readings and their intervals |
| `src/proctable.cpp`'s `GtkTreeView` | `processes_page`, `process` | the `GtkColumnView` over a `gtk::TreeListModel` of process items, flat or as the dependencies tree, updated in place by pid, sorted by `GtkSortListModel` with a `GtkTreeListRowSorter` (R4.3); its columns made from the model's table |
| `src/column-view-persister.c`, the tree view's `col-N-*` keys | `columns` | a table's columns shown, their order, widths and sort, kept; the chooser's actions and menu |
| `src/legacy/e_date.c` | `dates` | when a process started, as the Started column and the properties write it |
| `src/procdialogs.cpp` | `window` | the confirmation, an `AdwAlertDialog`, and the refusal |
| `src/procproperties.cpp`, `data/procproperties.ui` | `process_properties` | a process's properties, an `AdwDialog` |
| `src/memmaps.cpp`, `src/openfiles.cpp`, `data/memmaps.ui`, `data/openfiles.ui` | `process_listing`, `process_dialog` | a process's memory maps or open files, one `AdwDialog` told which, and what the process's dialogs share |
| `src/prefsdialog.cpp`, `data/preferences.ui` | `preferences` | the `AdwPreferencesDialog` |
| `src/load-graph.cpp`, `src/gsm-graph.c` (the drawing), `src/legacy/gsm_color_button.c` | `resources_page`, `graph` | the four sections, a graph widget drawn by `GtkSnapshot` -- lines, smooth curves, the stacked chart -- and the legends' colour buttons |
| `data/disks.ui`, `src/disks.c` (the view) | `file_systems_page`, `file_system` | the `GtkColumnView` of file systems |
| the timeouts of `src/application.cpp` | `sampler` | the model's source asked on a worker thread (`gio::spawn_blocking`), its looks handed to every page and dialog |

## 3. Formats

Every file is the kernel's text, read as bytes; a name or a command line
is any bytes a process chose, and is read as UTF-8 with the invalid bytes
replaced, never trusted to be text. The parsers are fuzzed by one target,
`fuzz/targets/read_proc.rs`, whose first byte chooses the parser.

| File | Reference | What is read |
|---|---|---|
| `/proc/<pid>/stat` | proc_pid_stat(5) | pid, `comm` between the first `(` and the **last** `)` (a name may hold `) `), state, the parent's pid, `utime`, `stime`, `priority`, `nice`, `starttime` |
| `/proc/<pid>/statm` | proc_pid_statm(5) | `size`, `resident` and `shared`, in pages |
| `/proc/<pid>/status` | proc_pid_status(5) | `Uid:`, the real uid |
| `/proc/<pid>/io` | proc_pid_io(5) | `read_bytes`, `write_bytes`; readable only for the person's own processes |
| `/proc/<pid>/cmdline` | proc_pid_cmdline(5) | the arguments, NUL-separated |
| `/proc/<pid>/smaps` | proc_pid_smaps(5) | each mapping's addresses, permissions, offset, device, inode and path, and its `Private_Clean`, `Private_Dirty`, `Shared_Clean`, `Shared_Dirty`: the memory maps; read whole up to 32 MiB, refused beyond |
| `/proc/<pid>/smaps_rollup` | proc_pid_smaps_rollup(5) | the sums of `smaps`, one record: `Private_Dirty`, the Writable Memory column and property |
| `/proc/<pid>/fd/<n>` | proc_pid_fd(5) | each descriptor's link, `readlinkat(2)`: a path, `pipe:[inode]`, `socket:[inode]`, or another kind's text (`anon_inode:[eventfd]`); at most 65,536 descriptors listed |
| `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` | proc_net(5) | each socket's inode, local and remote address and port: the process's own network namespace's, read through its directory |
| `/proc/<pid>/net/unix` | proc_net(5), unix(7) | each local socket's inode and path |
| `/proc/<pid>/cgroup` | cgroups(7) | the control groups, named as upstream names them |
| `/proc/<pid>/wchan` | proc_pid_wchan(5) | the kernel function the process waits in; `0` none |
| `/proc/<pid>/attr/current` | proc_pid_attr(5) | the security context: the AppArmor or SELinux label |
| `/proc/stat` | proc_stat(5) | the `cpu` and `cpuN` lines' ticks; `btime`, the boot's second since the epoch, which a process's start counts from |
| `/proc/meminfo` | proc_meminfo(5) | `MemTotal`, `MemAvailable`, `Buffers`, `Cached`, `SReclaimable`, `SwapTotal`, `SwapFree` |
| `/proc/uptime` | proc_uptime(5) | the seconds since boot, to the hundredth: the clock the rates are computed by |
| `/proc/net/dev` | the kernel's `Documentation/networking/statistics.rst` | each interface's bytes received and sent |
| `/proc/diskstats` | `Documentation/admin-guide/iostats.rst` | each device's sectors read and written, a sector 512 bytes whatever the device's |
| `/proc/self/mountinfo` | proc_pid_mountinfo(5) | through `atomos-mounts`; the source, which whoever mounts a FUSE file system names, made text lossily |
| `/etc/passwd` | passwd(5) | a uid's account name; a line that names no account (`compat`'s `+`) passed over |
| `/sys/class/net/<name>/device`, `/sys/block/<name>` | sysfs-class-net, sysfs-block | whether an interface is a device and a block device a whole disk |

A process's CPU share is its `utime + stime` between two looks over all
processors' ticks between them, times 100 -- upstream's default, the share
divided by the processors' count ("Solaris mode") -- clamped to 100; with
the preference "Divide CPU Usage by CPU Count" off, it is the share of one
processor, up to 100 for each. Its CPU time is `utime + stime`, and its
start `btime + starttime`, both in the kernel's clock ticks of 100 a second
(`USER_HZ`, which the kernel hands every process as `AT_CLKTCK`; a test
holds the constant to `/proc/self/auxv`). Its memory is its own: its
resident anonymous pages and shared memory, `RssAnon + RssShmem` of its
`status` (F26). The machine's memory is said in parts that add up to all of
it (F13), read by the hardware library (`atomos_hardware::usage`).

## 4. Windows and dialogs

- **The window** (`data/interface.ui`): an `AdwToolbarView` with an
  `AdwHeaderBar` holding the `AdwViewSwitcher` of the three pages
  (Resources, Processes, File Systems, upstream's order and titles), the
  search toggle (`win.search`, Ctrl+F) on the Processes page, the kit's
  view options of the page shown, and the primary menu with **Refresh**
  (`win.refresh`, Ctrl+R) and the kit's standard group, Preferences among
  it (`app.preferences`, Ctrl+,); an `AdwViewSwitcherBar` at the bottom
  below the desktop's narrow width (`atomos_layout::Breakpoint::Narrow`).
- **Processes**: the columns upstream shows at first -- Name, CPU, ID,
  Memory, Disk Read, Disk Write -- sorted by CPU, the largest first; every
  other upstream column but X Server Memory and the four of
  systemd-logind's (section 9) to choose; the search bar under the header;
  the action bar's **End Process** and its **More Actions** menu, which
  is also the rows' context menu (a right click, the Menu key, Shift+F10):
  **Properties** (`win.process-properties`, Alt+Return), **Memory Maps**
  (`win.memory-maps`, Ctrl+M), **Open Files** (`win.open-files`, Ctrl+O),
  and upstream's four signals, `win.send-signal` with `'end'`,
  `'force-stop'`, `'pause'` and `'resume'`, and their keys (Ctrl+T, Ctrl+K,
  Ctrl+S, Ctrl+C); the list takes several rows. Ctrl+C, upstream's Resume
  and everywhere else copy, is the list's own shortcut, reached only while
  the list has the focus: GTK runs an application's accelerators in the
  window's capture phase, before the focused widget's own keys (GTK
  4.18.6, `gtk/gtkwindow.c` 2882-2886 and `gtk/gtkmain.c` 1909ff), so as an
  accelerator it would resume the selection where the search's Ctrl+C
  copies.
- **The Processes page's view options** (R23.4): **Active Processes**,
  **All Processes**, **My Processes** (`win.show-whose-processes`);
  **Show Dependencies** (`win.show-dependencies`, Ctrl+D), the list as the
  tree of the processes' parents; and **Information Fields**, a toggle a
  column, labelled by the column's title, which is also every column's
  header menu (a header's right click). The conformance check refuses a
  setting with a state in the primary menu.
- **The File Systems page's view options**: **Show All File Systems**
  (`win.show-all-fs`) and its own **Information Fields**: Device,
  Directory, Type, Total, Free (hidden at first, as upstream), Available,
  Used with a level bar.
- **The confirmation** (`src/procdialogs.cpp`): an `AdwAlertDialog`,
  "End %s?", "Force Stop %s?", "Temporarily Stop %s?", with upstream's
  secondary texts and its destructive response; Cancel the default and the
  close response; none at all where the preference "Alert Before Ending or
  Force Stopping Processes" is off, as upstream. **Cannot Kill Process**
  with the reason where the signal fails.
- **Properties** (`data/procproperties.ui`): an `AdwDialog` of upstream's
  rows -- Details (Process ID, User, Started, Priority, Status), Usage
  (CPU, Memory, CPU Time, Virtual, Resident, Writable and Shared Memory)
  and the selectable Security Context, Command Line, Waiting Channel and
  Control Group -- for the one process selected, renewed with each table.
- **Memory Maps** and **Open Files** (`data/memmaps.ui`,
  `data/openfiles.ui`): one `AdwDialog` told which, with upstream's columns
  in a sortable `GtkColumnView` and the process named in the subtitle
  ("%s (PID %u)"), read again every five seconds while it is open; for the
  one process selected, and only the person's own, whose files alone the
  kernel shows them.
- **Preferences** (`data/preferences.ui`): an `AdwPreferencesDialog` of
  upstream's three pages -- Resources (its update interval, chart data
  points), Processes (its update interval, smooth refresh, the alert before
  ending, CPU usage divided by the processors' count) and File Systems (its
  update interval) -- opened on the window's page, as upstream's; upstream's
  four switches of units are not kept (F25).
- **Resources**: the CPU, Memory and Swap, Network and Disk sections, each
  a graph -- lines, smooth curves (upstream's Bezier), or the CPU's stacked
  area chart -- and its legend, each series' swatch a `GtkColorDialogButton`
  that picks its colour ("Pick a Color for “%s”") and keeps it. The page's
  view options choose smooth curves, the stacked chart and the memory's
  logarithmic scale, each kept.
- **About, Help, Keyboard Shortcuts**: the kit's (R23.2).

## 5. Settings

Upstream's schema has 70 keys. The port keeps those its windows read and
two child schemas for its tables -- upstream's `window-width`,
`window-height` and `maximized` not among them, as the compositor keeps
every window's place and size (R23.13, decision 0361) -- in
`de.ts13.atomos.SystemMonitor` (`data/de.ts13.atomos.SystemMonitor.gschema.xml`,
whose header names every departure and why):

| Key | Upstream | Default | Where it is set |
|---|---|---|---|
| `current-tab` | `current-tab` | `'resources'` | the view switcher |
| `show-whose-processes` | `show-whose-processes` | `'user'` | the Processes page's view options |
| `show-dependencies` | `show-dependencies` | `false` | the Processes page's view options |
| `show-all-fs` | `show-all-fs` | `false` | the File Systems page's view options |
| `update-interval`, `graph-update-interval`, `disks-interval` | the same | 3000, 1000, 5000 ms | the preferences, in seconds |
| `graph-data-points` | `graph-data-points` | 60 | the preferences |
| `smooth-refresh`, `kill-dialog`, `solaris-mode` | the same | `true`, `true`, `true` | the preferences |
| `cpu-smooth-graph`, `cpu-stacked-area-chart`, `logarithmic-scale` | the same | `true`, `false`, `false` | the Resources page's view options (view state, R23.10) |
| `cpu-colours` | `cpu-colors` (`a(us)`) | `[]`, the palette's | the CPU legend's colour buttons |
| `memory-colour`, `swap-colour`, `received-colour`, `sent-colour`, `read-colour`, `written-colour` | `mem-color`, `swap-color`, `net-in-color`, `net-out-color`, `disk-read-color`, `disk-write-color` | upstream's | the legends' colour buttons |
| `processes`, `file-systems` (child schemas): `columns`, `column-widths`, `sort-column`, `sort-descending` | `proctree`'s and `disktreenew`'s `col-N-visible`, `col-N-width`, `columns-order`, `sort-col`, `sort-order` | upstream's columns shown; CPU descending, Directory ascending | the tables themselves |

The graphs' interval is at least half a second, where upstream allows a
twentieth: the clock the rates are measured by, `/proc/uptime`, counts
hundredths. A table's column widths are written when the window closes, a
departure from R8.3: a column dragged wider is no setting, and a write per
pixel no change of one. Upstream's
`resources-*-expanded`, X Server Memory's column and the two dialogs' sort
keys are not kept: the Resources page has no expanders, there is no X
server, and the dialogs open sorted as upstream's open at first.

## 6. Command line

`--version`, as every app's, and upstream's page options:
`-p`/`--show-processes-tab`, `-r`/`--show-resources-tab` and
`-f`/`--show-file-systems-tab`, with upstream's descriptions. The
application handles its command line (`HANDLES_COMMAND_LINE`), so a second
launch's option reaches the window already open. The page an option names
is shown but not kept as the page to open at next (R8.3: a value the
command line chose is not saved; the page's write is R4.5's named mirror
exception, "a write that depends on where a change came from").

The command line's tree is declared in the model,
`atomos_system_monitor_model::command_line` (D-20261223-0659-4): the
program's words as GNU's `getopt_long` reads them, with `--help` written
from the tree in English as every atomos command line's (CLI-074), and
the launch they ask -- the page, upstream's first of several (Processes
before Resources before File Systems), to be handed to the one instance
as an action of the app's with the window's name of the page, as
`win.show-page` takes it (`processes`, `resources` or `disks`), its name
the own application library's to give (05-uiapplication1), or an activation. The app reads its
words by this tree once the desktop's own application library takes the
hand-over to the one instance; until then GLib reads the command line as
before. What the tree says differently: the port's own `-v` for the
version goes, the version being GNU's `--version` alone in every program
of atomos; a word the program does not take is refused in GNU's words
with status 2, where GLib's option parser ends with 1; and GLib's own
`--gapplication-service` is not taken.

## 7. Tests

Upstream has no tests of its own. The port's:

- **Model**: unit tests of every parser against kernel output recorded on
  a machine (the fixtures name the kernel), each refusal, and each column's
  order; property tests that every parser ends on any bytes and that a
  `comm` holding `)` and spaces reads back whole; a `/proc` laid out under
  a `TempDir` that the reader reads as the kernel's, a process vanishing
  between its listing and its files among the cases; in a unit test of
  the reading of links, a descriptor closed between the listing of a
  process's `fd` and the reading of its link -- each case laid on
  purpose, none left to what the live `/proc` does while a test runs;
  the signal path against a child the test starts -- ended, stopped,
  continued -- and a reused pid refused by its start time; the command
  line's tree, each page option and upstream's order among several.
- **Fuzz**: `read_proc`, every parser of `proc` and the accounts, a
  descriptor's link and a control group's name, the first byte choosing.
- **Window**: every template constructed; the pages driven by a source of
  the test's own (sorting, searching, the three views of whose processes,
  a selected process kept through an update, the confirmation's responses,
  the actions withheld for another user's process; the dependencies tree,
  the columns chosen, moved, sorted and kept across windows; each dialog's
  values, its process ended and its files refused said in a sentence; the
  preferences' every row written and followed; the command line's page
  options); reference pictures of each page and dialog in English and
  German and at 360x294; the accessibility tree of each;
  `conformance::violations` on the main window.
- **Translations**: `tests/translations.rs`, the template and every
  catalogue held to the sources (R9.4).

## 8. Translations

The domain `atomos-system-monitor`, its catalogues taken from upstream's 99
`po/*.po` by context and identifier, each header cut to the fields the port
keeps and every translator named without an address. The messages the
port adds are translated too: every language of `po/LINGUAS` translates
every message, as R9.5 says. The messages of the
dropped dialogs leave the catalogues with them.

## 9. Dropped, and why

- **libgtop**: the kernel's files are read by the model's parsers, held by
  tests and fuzzed. libgtop's server, its own setuid helper and its silent
  zeros on an unreadable file go with it.
- **The privileged helpers** `gsm-kill`, `gsm-renice` and `gsm-taskset`
  under pkexec, and their polkit policy: an app that can signal another
  user's process is a privilege any of its bugs inherits. The port signals
  the person's own processes alone. A process of another user or of the
  system is reached later, if at all, only through a privileged read-only
  interface and a caller-checked signal method (M22.126, after M22.2's
  caller identity and M22.3's confinement) -- none by default.
- **Changing a process's priority and affinity** (M22.143): upstream's
  Change Priority menu, its custom priority dialog and Set Affinity. The
  Nice and Priority columns and the properties' priority are read and
  shown; changing either needs `setpriority(2)` and
  `sched_setaffinity(2)`, which the workspace's one system-call crate,
  `atomos-syscall`, does not have yet, and which comes after the crate's
  split (ci1). Its design is settled: the process opened as a pidfd, its
  start checked, the call made by its ID -- and each of its threads' by a
  thread's pidfd (`PIDFD_THREAD`, Linux 6.9) -- then the pidfd asked
  whether its process still lives: a process not yet reaped keeps its ID,
  so a live answer proves the call reached the process the list showed,
  which `kill(2)`'s way of naming a process cannot. A raise the kernel
  would refuse (`RLIMIT_NICE`, read from `/proc/<pid>/limits`) is refused
  in a sentence before any call.
- **The Unit, Session, Seat and Owner columns** (M22.144): upstream reads
  them from systemd-logind; on the atomos Desktop a session is what its
  own login daemon makes it (M22.15), and the columns come with its model.
- **Search for Open Files** (M22.145): upstream's `lsof` dialog, a search
  of every process's open files, built on this port's open files.
- **X Server Memory**: there is no X server.
- **The legacy `GtkTreeView` code** (`src/legacy/`), upstream's own colour
  button (`gsm_color_button.c`: GTK's `GtkColorDialogButton` in its place,
  R5.5) and `GtkExpander`'s persistence keys.
- **The development profile**, the KDE desktop entry and the D-Bus service
  file.

## 10. Improvement list

### 10.1 Processes

- **F1** A process is signalled by its pidfd, not its number. Upstream
  calls `kill(pid, ...)` on the number the list showed; a process that ended
  meanwhile and whose number was reused -- by a process of the same user,
  which the kernel lets be signalled -- receives the signal. The port opens
  the process's pidfd, reads its `starttime` again through the same
  `/proc/<pid>`, and sends nothing if it is not the start time listed.
- **F2** A process's files are read through one descriptor of its
  directory: a pid reused between two of its files reads as gone, and a
  process's row never mixes two processes. A process the kernel does not
  show this reader (`EACCES`, `EPERM`: another user's under
  `hidepid=noaccess`, or one a security module hides) is passed over like
  one that ended, and the rest of the machine is read.
- **F3** `comm` is read between the first `(` and the last `)`: a program
  that names itself `a) R 1 2` cannot forge its state, parent or times.
- **F4** The list is updated in place by pid; the selected process stays
  selected and in view, and an ended one is removed without the list
  jumping (#261, #144).
- **F5** Numeric columns' values are aligned to the end (#375). Their
  headers cannot be: GTK -- 4.18 and its main branch alike -- packs a
  column's title at the start of its header's box
  (`gtk/gtkcolumnviewtitle.c` 285-292) and gives `GtkColumnViewColumn` no
  property that aligns it (`gtk/gtkcolumnviewcolumn.c` 91-101: the view,
  factory, title, sorter, visibility, header menu, resizing, expansion,
  fixed width and ID). Reaching into the header's private widgets would
  break with any GTK release, so the port waits for GTK to offer it.
- **F6** Upstream reads the search as a regular expression of its words,
  and falls back to an escaped one when it does not compile; the port
  matches the words as text, any word matching, so typing `c++` or `(`
  searches for it; words are parted at any white space, the ideographic
  space too, where upstream parts them at the ASCII space and the bar
  alone; case and accents fold away by the desktop's one
  folding (`atomos_matching::folded`, decision 0205), where upstream
  lowers case alone (2026-12-22).
- **F7** The actions are withheld for a process that is not the person's
  -- the action bar's buttons insensitive when one such process is among
  the selected -- rather than failing after the confirmation (upstream
  offers them and then asks pkexec for a password).
- **F8** Signals are sent off the main loop's thread; a slow kernel answer
  never freezes the window. The file systems are read in a task of their
  own, outside the source's lock: a file system that no longer answers (a
  hard-mounted NFS share whose server is gone, another user's FUSE mount
  that never answers `statfs`) holds up neither a signal nor the graphs
  nor the table.
- **F19** One list for the flat view and the dependencies tree: a
  `GtkTreeListModel` whose every store is changed in place from the
  model's `forest`, so turning the tree on or off, searching or choosing
  whose processes keeps the selection on its processes; a process whose
  parent is not shown is a root, and a cycle two reads can forge -- a pid
  reused between them -- is broken at its lowest pid, never looped on.
- **F20** A process's dialogs read the process the list showed: its
  directory opened by its ID and its start read again through it, as a
  signal's (F1, F2); once it has ended, or where the kernel refuses its
  files, the dialog says so in a sentence and keeps its last values, where
  upstream's kept them without a word or showed an empty list. They are
  read through a handle of their own (`Source::process_files`), outside the
  lock the machine's looks take, so a browser's memory maps, which the
  kernel writes by walking every page of the process, hold up neither the
  graphs nor the table.
- **F21** Open Files names a socket's addresses in their standard notation
  (`192.0.2.1:22`, `[2001:db8::1]:443`, a connection's both ends), read
  from the process's own network namespace (`/proc/<pid>/net/*`). Upstream
  asks the resolver for every address with `getnameinfo` on the main
  thread: a slow or absent DNS server froze the window, and each lookup
  told the network which peers a person was looking at.
- **F22** The Writable Memory column reads `smaps_rollup`, the kernel's sum
  of the maps, rather than every map of every process each update, and
  only while the column is shown; so do the other columns that need a file
  of their own (Security Context, Waiting Channel, Control Group).
- **F23** The columns a person chooses, moves, widens and sorts by are
  kept by their names, not their numbers in the code's table, in each
  table's own settings, and chosen where they are shown -- the view
  options and every header's menu (R23.4, R23.10) -- rather than in the
  preferences. A narrow window shows only Name and CPU without forgetting
  the rest.
- **D1** Kernel threads in All Processes (#37): kept, as upstream; in the
  tree, `kthreadd`'s branch starts collapsed, as upstream's.
- **D2** Copy a process's ID (#377, #100): not yet.

### 10.2 Resources

- **F9** The graphs keep their histories while another page is shown, so
  switching pages leaves no gap (#372); only their drawing waits.
- **F9a** While the compositor says the window is suspended -- nobody has
  seen it for three seconds: minimised, on another workspace or covered
  whole -- every reading pauses and nothing is drawn; back, everything is
  read at once and the timers start again, as upstream's
  `cb_main_window_suspended` freezes and thaws the page shown. Every
  reading pauses here, since every one runs whichever page is shown (F9);
  the graphs' first point after the pause is the machine's average over
  it. On the test laptop, the idle desktop's System Monitor took 90 ticks
  of processor time and 217 ms of render engine a minute before
  (laptopheat, 2026-12-23).
- **F10** The rates are computed by the time between two looks as the
  kernel's own uptime says it, not by the interval a timer was asked for:
  a late timer does not inflate the rate (#193, #225).
- **F11** The network graph counts the interfaces that are devices
  (`/sys/class/net/<name>/device`): a VPN, a bridge, veth and WireGuard are
  not counted beside the device their traffic crosses (#270, #257, #220).
  The disk graph counts whole disks, never a partition beside its disk.
- **F12** The rate graphs' scale is a 1-2-5 step at or above the minute's
  largest value, so it does not alternate between two scales (#380).
- **F13** The memory is said as a person understands it (#222, #231;
  roadmap M22.828; the owner, 2026-12-26: "33.3 GB is a strange number,
  if anything it's 32"): in binary units, the memory installed -- the
  modules' sizes the firmware describes, the figure on the box -- and what
  the system can use of it (`MemTotal`) apart, with what the firmware, the
  graphics and the kernel reserve at the start between them; then its
  parts, which add up to the installed memory by construction: in use
  (`MemTotal - MemAvailable`, the ZFS cache's part above its least given
  back) split into the programs' (what the control groups at the
  hierarchy's top hold, less the kernel's memory charged to them), the
  graphics drivers' where a card says it, the system's (the kernel's own
  memory less what is charged to the groups), what the kernel keeps free
  as a reserve and what no counter names; the cache the system gives back
  (`MemAvailable - MemFree`); and the free. Upstream's cache,
  `Buffers + Cached + SReclaimable`, overlapped the memory in use: the
  three summed to 0.97 % above the total on a build machine. The memory's
  pressure -- the runtime catalogue's `memory-pressure`, how long every
  task waited for memory -- is judged beside it in the model; where the
  window shows it is the own UI library's port's (M22.542).
- **F14** The CPU legend wraps in a flow box to the window's width, so a
  machine of 128 processors does not force a wide window, nor 6 processors
  two rows (#383, #364).
- **F15** Each graph has an accessible name and a description of its
  current values, updated with them (#12).
- **F16** The look at the kernel is asked once an interval for all four
  graphs together, on a worker thread, drawn only when the page is shown
  (#84, #31, #319). The processes and the accounts are read only for a
  table, at the processes' own interval. A graph's point is measured only
  against a look at least half the graphs' interval older, and a table
  against one at least half a second older, whatever either interval, so
  a refresh or the one after a signal never divides by hundredths of a
  second, and graphs drawn seldom hold no table back. Smooth refresh turned
  off reads the table at the interval a person chose again at once, where
  upstream kept the interval it had lengthened.
- **F24** The colours are GTK's own colour dialog (`GtkColorDialogButton`),
  named for screen readers ("Pick a Color for “CPU1”"), in place of
  upstream's legacy colour button; a processor's colour is written only
  when a person picks it, never the palette's back into the settings.
- **F25** Every size, rate and share is written by atomos's one writer
  of its kind (`atomos-quantity-notation`, CONTRIBUTING §5d rule 55), in
  the base its thing is sold in: memory in binary units with IEC's
  symbols, a network's speed in bits, what the network and the disks moved,
  the disks' rates and the file systems in decimal bytes, a processor's
  share to a tenth in the language's percent pattern; a measured nought is
  nought ("0 B/s") and the dash is only a value not known, where upstream
  wrote the dash for nought. The rule is fixed, without a switch (Nick,
  2026-12-27 15:26, D-20261227-1526-23: memory in GiB, disks and files in
  GB, a network in bits a second): upstream's `process-memory-in-iec`,
  `resources-memory-in-iec`, `network-in-bits` and `network-total-in-bits`
  and their preference rows are not kept, and a setting left from them is
  not read (no migration before 1.0). Upstream wrote the network's bytes
  in binary units whatever the preference said of memory; the network's
  totals are an amount sent, in decimal bytes.
- **F26** A process's Memory column is its anonymous and shared memory,
  `RssAnon + RssShmem` of its `status`, read by the one reader of the file
  (`atomos_peer::status::private`; roadmap M22.828): what it holds that the
  kernel cannot take back as it takes the page cache, as the machine's
  programs are counted, its shared memory -- a compositor's and a graphics
  program's buffers -- among it, which upstream's resident less shared left
  out. Shared memory is in every process that maps it: a buffer the
  compositor and a client both map is in both rows and once in the
  machine's programs, so the rows can add up to more than those, as the
  manual says. Not its proportional share (`Pss` of `smaps_rollup`):
  reading that takes a lock of the process's memory map, which a process
  stuck in a page fault holds, and another user's is withheld; the memory
  budgets, counted in the proportional share (Q-686), are measured by the
  tests, not shown here. The column keeps upstream's title, Memory: a title
  such as "Own memory" would say wrong, since the figure holds shared
  memory that several processes count (the coordinator's ruling on the
  review's decision 3, 2027-01-01). What it counts, and that shared memory
  is in every process that maps it, is said here, in the manual and in the
  process's properties, the Memory row's subtitle, a message new in the
  port translated in every language; the words beside the column are the
  own UI library's port's (M22.541).

### 10.3 File systems

- **F17** A mount whose usage cannot be read (`/run/user/<uid>/doc` of
  another user, a FUSE mount that refuses) is passed over without a log
  line (#342).
- **F18** The columns keep their place (#291) and none takes the window's
  width from the others (#374).
- **D3** Open a file system in Files on activation (#192): with the Files
  port.

## 11. Interaction review

The window follows R23: the kit's primary menu with the app's Refresh
before its standard group, Preferences among the latter; the view options
of the page shown beside the content -- whose processes, the dependencies
tree and the Information Fields on the Processes page, all file systems and
theirs on the File Systems page, how the graphs are drawn on the Resources
page; Ctrl+W closes the window, Ctrl+Q quits;
Help opens `desktop/system-monitor`; the window fits 360x294, the view
switcher moving to the bottom bar below the desktop's narrow width and the
process list keeping Name and CPU there; no colour scheme setting of its
own. The destructive actions ask first, name the process, and default to
Cancel. A process's dialogs are one deep (R23.8) and offered for one
process at a time, where upstream opened a window for each process
selected.

Departures from upstream main's layout, each with its reason:

- **The columns are chosen where they are shown**, in the view options and
  the headers' menus, not in the preferences' Information Fields groups:
  R23.10 keeps a view's state where it is shown, and R23.4 puts a view's
  options beside it. The submenu keeps upstream's title.
- **Show All File Systems** is a view option of its page, not a
  preference: it is what Files's hidden files are to a folder (R23.4).
- **The preferences hold no units.** Upstream's switches of IEC and bits
  are gone: the owner decided one fixed rule without a switch (Nick,
  2026-12-27 15:26, D-20261227-1526-23, answering cl1-1; CONTRIBUTING §5d
  rule 55): memory in binary units and a network's speed in bits a second,
  as each is sold, what is stored or sent in decimal bytes. atomos ships
  the best standard and few settings.
- **How the graphs are drawn is the Resources page's view option**, not a
  preference: smooth curves, the stacked CPU chart and the memory's
  logarithmic scale are how the view shows what it shows, view state that
  R23.10 keeps where it is shown. The menu keeps upstream's titles.
- **Properties, Memory Maps and Open Files are dialogs** (`AdwDialog`), not
  windows of their own (R23.8), and the properties have no signal buttons
  of their own: the signals stay with the list, where they are confirmed.
