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

The port is the first slice of roadmap row M22.29: the three pages --
processes, resources and file systems -- and the four signals, for the
person's own processes. What the row asks beyond it is named in section 9.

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
| libgtop's `procstate`, `proctime`, `procmem`, `procuid`, `procio`, `procargs` | `proc::stat`, `proc::statm`, `proc::status`, `proc::io`, `proc::cmdline` | a process's files under `/proc/<pid>/`, each read by a pure `read` |
| libgtop's `cpu`, `mem`, `swap`, `netload`, `fsusage`, `uptime` | `proc::cpu`, `proc::meminfo`, `proc::uptime`, `proc::net_dev`, `proc::diskstats` | the system's files under `/proc` |
| libgtop's user lookup (`getpwuid`) | `accounts` | the accounts of `/etc/passwd`, a uid's name |
| `src/proctable.cpp` `refresh_list`, `update_info` | `sample`, `reader` | one look at the kernel: every file read through atomos-syscall, relative to one descriptor of `/proc` and one of each process's directory |
| `src/proctable.cpp` (`update_info`, `iter_matches_search_key`, the sort functions), `src/util.cpp` (`format_process_state`, `format_duration_for_display`) | `processes` | the table from two looks: CPU per cent, memory, disk rates; which processes are shown; the search; the order of each column |
| `src/procactions.cpp`, `src/procdialogs.cpp`, `src/action-impls/gsm-kill.c` | `signal` | the four actions, who may be signalled, and the signal sent through a pidfd |
| `src/load-graph.cpp` (the data half), `src/gsm-graph.c` (the scale) | `resources` | the graphs' histories and their scales |
| `src/disks.c`, `src/disk.c` | `file_systems` | the mounted file systems and their usage |
| every `_()` of the above | `text` | the messages, untranslated, and their listing |

The kernel's mount table is read by `atomos-mounts`, the workspace's one
reader of it (CONTRIBUTING §5d rule 28), which gains the mount's source,
the field the File Systems page names as the device.

### 2.2 The program, `atomos-system-monitor`

| Upstream | Module | What it holds |
|---|---|---|
| `src/main.cpp`, `src/application.cpp` | `application` | `PROGRAM`, the command line, the window shown or presented |
| every `_()` of the program | `messages` | the program's messages and their notes |
| `data/shortcuts-dialog.ui`, `src/interface.cpp`'s accelerators | `keys` | the key table (R7.3) |
| `src/settings-keys.h`, `src/application.cpp`'s settings | `settings` | the two keys read, and the kit's window state |
| `data/interface.ui`, `src/interface.cpp` | `window` | the header bar's view switcher, search and menu; the view stack of the three pages |
| `src/proctable.cpp`'s `GtkTreeView` | `processes_page`, `process` | the `GtkColumnView` over a `gio::ListStore` of process items, updated in place by pid, sorted and filtered by `GtkSortListModel` and `GtkFilterListModel` (R4.3) |
| `src/procdialogs.cpp` | `window` | the confirmation, an `AdwAlertDialog`, and the refusal |
| `src/load-graph.cpp`, `src/gsm-graph.c` (the drawing) | `resources_page`, `graph` | the four sections and a graph widget drawn by `GtkSnapshot` |
| `data/disks.ui`, `src/disks.c` (the view) | `file_systems_page`, `file_system` | the `GtkColumnView` of file systems |
| the timeouts of `src/application.cpp` | `sampler` | the model's source asked on a worker thread (`gio::spawn_blocking`), its looks handed to every page |

## 3. Formats

Every file is the kernel's text, read as bytes; a name or a command line
is any bytes a process chose, and is read as UTF-8 with the invalid bytes
replaced, never trusted to be text. The parsers are fuzzed by one target,
`fuzz/targets/read_proc.rs`, whose first byte chooses the parser.

| File | Reference | What is read |
|---|---|---|
| `/proc/<pid>/stat` | proc_pid_stat(5) | pid, `comm` between the first `(` and the **last** `)` (a name may hold `) `), state, `utime`, `stime`, `starttime` |
| `/proc/<pid>/statm` | proc_pid_statm(5) | `resident` and `shared`, in pages |
| `/proc/<pid>/status` | proc_pid_status(5) | `Uid:`, the real uid |
| `/proc/<pid>/io` | proc_pid_io(5) | `read_bytes`, `write_bytes`; readable only for the person's own processes |
| `/proc/<pid>/cmdline` | proc_pid_cmdline(5) | the arguments, NUL-separated |
| `/proc/stat` | proc_stat(5) | the `cpu` and `cpuN` lines' ticks |
| `/proc/meminfo` | proc_meminfo(5) | `MemTotal`, `MemAvailable`, `Buffers`, `Cached`, `SReclaimable`, `SwapTotal`, `SwapFree` |
| `/proc/uptime` | proc_uptime(5) | the seconds since boot, to the hundredth: the clock the rates are computed by |
| `/proc/net/dev` | the kernel's `Documentation/networking/statistics.rst` | each interface's bytes received and sent |
| `/proc/diskstats` | `Documentation/admin-guide/iostats.rst` | each device's sectors read and written, a sector 512 bytes whatever the device's |
| `/proc/self/mountinfo` | proc_pid_mountinfo(5) | through `atomos-mounts`; the source, which whoever mounts a FUSE file system names, made text lossily |
| `/etc/passwd` | passwd(5) | a uid's account name; a line that names no account (`compat`'s `+`) passed over |
| `/sys/class/net/<name>/device`, `/sys/block/<name>` | sysfs-class-net, sysfs-block | whether an interface is a device and a block device a whole disk |

A process's CPU share is its `utime + stime` between two looks over all
processors' ticks between them, times 100 -- upstream's default, the share
divided by the processors' count ("Solaris mode") -- clamped to 100. Its
memory is upstream's "Memory": resident less shared. Memory in use is
`MemTotal - MemAvailable`, as `free(1)` counts it; the cache is
`Buffers + Cached + SReclaimable`.

## 4. Windows and dialogs

- **The window** (`data/interface.ui`): an `AdwToolbarView` with an
  `AdwHeaderBar` holding the `AdwViewSwitcher` of the three pages
  (Resources, Processes, File Systems, upstream's order and titles), the
  search toggle (`win.search`, Ctrl+F), the kit's view options with the
  whose-processes group, both shown on the Processes page only, and the
  primary menu with **Refresh** (`win.refresh`, Ctrl+R); an
  `AdwViewSwitcherBar` at the bottom below the kit's narrow width.
- **Processes**: the columns upstream shows at first -- Process Name, CPU,
  ID, Memory, Disk Read, Disk Write -- sorted by CPU, the largest first; the
  search bar under the header; the row's context menu and the action bar's
  **End Process...** with upstream's four actions in its **More Actions**
  menu, `win.send-signal` with `'end'`, `'force-stop'`, `'pause'` and
  `'resume'`, and their keys (Ctrl+T, Ctrl+K, Ctrl+S, Ctrl+C); the list
  takes several rows. Ctrl+C, upstream's Resume and everywhere else copy,
  is the list's own shortcut, reached only while the list has the focus:
  GTK runs an application's accelerators in the window's capture phase,
  before the focused widget's own keys (GTK 4.18.6, `gtk/gtkwindow.c`
  2882-2886 and `gtk/gtkmain.c` 1909ff), so as an accelerator it would
  resume the selection where the search's Ctrl+C copies. The view options' group **Active Processes**, **All
  Processes**, **My Processes** (`win.show-whose-processes`): the
  conformance check refuses a setting with a state in the primary menu.
- **The confirmation** (`src/procdialogs.cpp`): an `AdwAlertDialog`,
  "End %s?", "Force Stop %s?", "Temporarily Stop %s?", with upstream's
  secondary texts and its destructive response; Cancel the default and the
  close response. **Cannot Kill Process** with the reason where the signal
  fails.
- **Resources**: the CPU, Memory and Swap, Network and Disk sections, each
  a graph and its legend; upstream's expanders kept closed or open as upstream.
- **File Systems** (`data/disks.ui`): Device, Directory, Type, Total,
  Available, Used with a level bar.
- **About, Help, Keyboard Shortcuts**: the kit's (R23.2).

## 5. Settings

Upstream's schema has 70 keys; the port keeps two and the kit's window
state (R23.13), in `de.ts13.atomos.SystemMonitor`:

| Key | Upstream | Default |
|---|---|---|
| `current-tab` | `current-tab` | `'resources'` |
| `show-whose-processes` | `show-whose-processes` | `'user'` |
| `window-width`, `window-height`, `window-maximized` | the kit's, in place of `window-width`, `window-height`, `maximized` | `-1`, `-1`, `false` |

The intervals are fixed at upstream's defaults -- processes every 3 s,
graphs every 1 s, file systems every 5 s, 60 points -- until the
preferences are ported (section 9).

## 6. Command line

`--version` alone, as every app's. Upstream's `--show-processes-tab`,
`--show-resources-tab` and `--show-file-systems-tab` (`-p`, `-r`, `-f`)
are D items: the page last shown is remembered anyway.

## 7. Tests

Upstream has no tests of its own. The port's:

- **Model**: unit tests of every parser against kernel output recorded on
  a machine (the fixtures name the kernel), each refusal, and each column's
  order; property tests that every parser ends on any bytes and that a
  `comm` holding `)` and spaces reads back whole; a `/proc` laid out under
  a `TempDir` that the reader reads as the kernel's, a process vanishing
  between its listing and its files among the cases; the signal path
  against a child the test starts -- ended, stopped, continued -- and a
  reused pid refused by its start time.
- **Fuzz**: `read_proc`, every parser of `proc`.
- **Window**: every template constructed; the pages driven by a source of
  the test's own (sorting, searching, the three views of whose processes,
  a selected process kept through an update, the confirmation's responses,
  the actions withheld for another user's process); reference pictures of
  each page in English and German and at 360x294; the accessibility tree of
  each; `conformance::violations` on the main window.
- **Translations**: `tests/translations.rs`, the template and every
  catalogue held to the sources (R9.4).

## 8. Translations

The domain `atomos-system-monitor`, its catalogues taken from upstream's 99
`po/*.po` by context and identifier, each header cut to the fields the port
keeps and every translator named without an address. The messages the
port adds are listed in `po/untranslated.tsv` with why; a language ships
(`po/LINGUAS`) when it translates every other message. The messages of the
dropped dialogs leave the catalogues with them.

## 9. Dropped, and why

- **libgtop**: the kernel's files are read by the model's parsers, held by
  tests and fuzzed. libgtop's server, its own setuid helper and its silent
  zeros on an unreadable file go with it.
- **The privileged helpers** `gsm-kill`, `gsm-renice` and `gsm-taskset`
  under pkexec, and their polkit policy: an app that can signal another
  user's process is a privilege any of its bugs inherits. The port signals
  the person's own processes alone. A process of another user or of the
  system is reached later, if at all, only through the row's privileged
  read-only interface and caller-checked signal method (M22.29, after
  M22.2's caller identity and M22.3's confinement) -- none by default.
- **Not in the first slice** (D, upstream's behaviour to come back):
  the dependencies tree (`show-dependencies`, Ctrl+D); the process
  properties (Alt+Return), memory maps (Ctrl+M), open files (Ctrl+O) and the
  search for open files (`lsof`); the priority and the affinity; the
  preferences and their intervals, colours, scales and units; the column
  chooser and the columns' widths, order and visibility kept; the command
  line's page options.
- **The legacy `GtkTreeView` code** (`src/legacy/`), the colour buttons
  (`gsm_color_button.c`) and `GtkExpander`'s persistence keys.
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
  headers are not yet: GTK 4.18's `GtkColumnViewColumn` offers no
  alignment of its header's title, only its text.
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
- **D1** Kernel threads in All Processes (#37): kept, as upstream.
- **D2** Copy a process's ID (#377, #100): not yet.

### 10.2 Resources

- **F9** The graphs keep their histories while another page is shown, so
  switching pages leaves no gap (#372); only their drawing waits.
- **F10** The rates are computed by the time between two looks as the
  kernel's own uptime says it, not by the interval a timer was asked for:
  a late timer does not inflate the rate (#193, #225).
- **F11** The network graph counts the interfaces that are devices
  (`/sys/class/net/<name>/device`): a VPN, a bridge, veth and WireGuard are
  not counted beside the device their traffic crosses (#270, #257, #220).
  The disk graph counts whole disks, never a partition beside its disk.
- **F12** The rate graphs' scale is a 1-2-5 step at or above the minute's
  largest value, so it does not alternate between two scales (#380).
- **F13** Memory in use is `MemTotal - MemAvailable`, the cache apart
  (#222, #231).
- **F14** The CPU legend wraps in a flow box to the window's width, so a
  machine of 128 processors does not force a wide window, nor 6 processors
  two rows (#383, #364).
- **F15** Each graph has an accessible name and a description of its
  current values, updated with them (#12).
- **F16** The look at the kernel is asked once a second for all four
  graphs together, on a worker thread, drawn only when the page is shown
  (#84, #31, #319). The processes and the accounts are read only for a
  table, every third look; a table, and a graph's point, is measured only
  against a look at least half a second older, so a refresh or the one
  after a signal never divides by hundredths of a second.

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
before its standard group, the whose-processes choice in the kit's view
options beside the content; Ctrl+W closes the window, Ctrl+Q quits; Help
opens `desktop/system-monitor`; the window fits 360x294, the view switcher
moving to the bottom bar below the kit's narrow width and the process list
keeping Process Name and CPU there; no colour scheme setting of its own.
The destructive actions ask first, name the process, and default to Cancel.
