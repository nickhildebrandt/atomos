# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-system-monitor | git+https://gitlab.gnome.org/GNOME/gnome-system-monitor | d464bed88296cf219564e28a1232d151f801ab50 | d464bed88296cf219564e28a1232d151f801ab50 | GPL-2.0-or-later |

This crate, the model of the System Monitor of the atomos Desktop, is a
port of parts of **GNOME System Monitor**, as its `main` branch stands at
the point the manifest follows (repository
<https://gitlab.gnome.org/GNOME/gnome-system-monitor>): what upstream
decides without GTK, with the kernel read in place of libgtop.
`docs/desktop/ports/system-monitor.md` says why the port follows `main`.
GNOME is named here as the origin only. Everything that needs GTK is the
program's (`atomos-system-monitor`), whose `ATTRIBUTION.md` names what of
upstream the app does not take.

## Licence

GNOME System Monitor is licensed GPL-2.0-or-later (`COPYING`, the files'
SPDX lines and licence headers). This crate is GPL-3.0-or-later, as every
port of the atomos Desktop is (decision 0103), which that allows; the text
is in `LICENSES/GPL-3.0-or-later.txt`.

`src/procinfo.cpp`, `src/proctable.cpp` and `src/procdialogs.cpp` carry
Copyright (C) 2001 Kevin Vandersloot.

### Authors

As upstream's about dialog names them: Kevin Vandersloot, Erik Johnsson,
Jorgen Scheibengruber, Benoît Dejean, Paolo Borelli, Karl Lattimer, Chris
Kühl, Robert Roth, Stefano Facchini, Jacob Barkdull and Ondřej Míchal
(developers); Bill Day and Sun Microsystems (documenters); Baptiste
Mille-Mathias (artist). Copyright 2001-2004 Kevin Vandersloot, 2005-2007
Benoît Dejean, 2011 Chris Kühl.

## What atomos changed

- What upstream asks libgtop -- a process's `stat`, `statm`, `status`,
  `io`, command line, memory maps, open files and control groups, the
  processors' times, memory, the interfaces' and disks' counters, the mount
  list and each file system's usage -- is read here from the kernel's own
  files (`proc`, `reader`), with nothing of libgtop's code taken; every
  file of a process is read through one descriptor of its directory.
- A signal is sent through a pidfd, the process's start read again and
  held to the one the list showed, and only to the person's own processes;
  upstream's `kill(2)` by ID and its `pkexec` helpers are left behind.
- An open file's socket is named by its addresses in the process's own
  network namespace, never looked up by name.
- Memory in use is the total less what is available, a rate is measured
  by the kernel's clock, only physical interfaces and whole disks are
  counted, the rate graphs' scale moves by steps of one, two and five, and
  the history is kept while the page is not shown (upstream's issues #222,
  #231, #225, #201, #270, #257, #220, #380 and #372).
- Changing a process's priority and affinity, the Unit, Session, Seat and
  Owner columns and the search for open files wait for the port's later
  rows (roadmap M22.143 to M22.145).
- Upstream's tests do not cover these parts; the tests here are the port's
  own, beside upstream's control-group cases.

## Not taken

None.

## Files

- `gnome-system-monitor:src/procinfo.cpp` -> `src/accounts.rs` -- the user lookup, a uid's name read from `/etc/passwd` by the model, an account not in the file shown by its number: no `getpwuid(3)` through the C library
- own -> `src/command_line.rs`
- `gnome-system-monitor:src/disks.c` -> `src/file_systems.rs` -- `fsusage_stats` and `handle_entry`, from the kernel's mount table and `statvfs(3)`; a mount whose usage cannot be read passed over without a word and a file system mounted at several places listed once: upstream's issue #342, and its sizes are the same numbers at each place
- own -> `src/lib.rs`
- `gnome-system-monitor:src/open-file.cpp` -> `src/open_files.rs` -- an open file's kind and object; what the socket tables do not name listed by its link's text: upstream left it out
- `gnome-system-monitor:src/openfiles.cpp` -> `src/open_files.rs` -- the window's descriptors and their objects, no peer looked up by name: upstream's `getnameinfo` waited on the network and told it which peers were looked at
- `gnome-system-monitor:src/util.cpp` -> `src/priority.rs` -- `get_nice_level`'s five words: unchanged, the Priority column and the properties show them
- `gnome-system-monitor:src/cgroups/gsm-cgroups.c` -> `src/proc/cgroup.rs` -- `extract_name`, the control groups named as upstream names them, from the kernel's file: no parser that can fail (CONTRIBUTING §5d rule 17)
- `gnome-system-monitor:src/cgroups/test.c` -> `src/proc/cgroup.rs` -- upstream's test cases, beside the port's: they hold the naming to upstream's
- own -> `src/proc/cmdline.rs`
- own -> `src/proc/cpu.rs`
- own -> `src/proc/diskstats.rs`
- own -> `src/proc/inet.rs`
- own -> `src/proc/io.rs`
- `gnome-system-monitor:src/mem-map.c` -> `src/proc/maps.rs` -- a map's fields, read from `smaps` by the model's parser: libgtop's `procmap` not taken
- `gnome-system-monitor:src/memmaps.cpp` -> `src/proc/maps.rs` -- the Memory Maps window's values and the writable memory summed: `smaps_rollup` read in place of every map (the port record's F22)
- own -> `src/proc/meminfo.rs`
- own -> `src/proc/mod.rs`
- own -> `src/proc/net_dev.rs`
- `gnome-system-monitor:src/util.cpp` -> `src/proc/stat.rs` -- `format_process_state`, a state's name; the `stat` line read from the last `)`: a process's name cannot forge its fields (the port record's F3)
- own -> `src/proc/statm.rs`
- own -> `src/proc/unix.rs`
- own -> `src/proc/uptime.rs`
- `gnome-system-monitor:src/proctable.cpp` -> `src/processes.rs` -- `update_info`'s processor share, Memory column and storage rates, `iter_matches_search_key`'s search, `show-whose-processes`' three choices, the columns' titles and notes and `insert_info_to_tree`'s tree: the search matches words as text, folded by the desktop's one folding (decision 0205), and the tree is a forest whatever the order
- `gnome-system-monitor:src/procinfo.cpp` -> `src/processes.rs` -- `get_process_name`: unchanged, a name made text lossily from the kernel's bytes
- own -> `src/ratio.rs`
- own -> `src/reader.rs`
- `gnome-system-monitor:src/load-graph.cpp` -> `src/resources.rs` -- the memory, swap, network and disk loads, the logarithmic memory scale and the stacked chart: memory in use, rates, devices counted and the scale as upstream's issues #222, #231, #225, #270 and #380 ask
- own -> `src/sample.rs`
- `gnome-system-monitor:src/procdialogs.cpp` -> `src/signal.rs` -- the questions, warnings and buttons before a signal is sent: unchanged, untranslated
- `gnome-system-monitor:src/procactions.cpp` -> `src/signal.rs` -- the failure's heading and text; the signal sent through a pidfd held to the process's start: a signal by ID reaches whatever process the ID was given to since
- `gnome-system-monitor:src/action-impls/gsm-kill.c` -> `src/signal.rs` -- the failure's text; no privileged helper: the System Monitor signals only the person's own processes
- `gnome-system-monitor:src/smooth_refresh.cpp` -> `src/smooth.rs` -- the table's interval lengthened and shortened by a tenth while the monitor is busy, two looks agreeing: one spike does not move it
- `gnome-system-monitor:src/util.cpp` -> `src/text.rs` -- `format_duration_for_display` and the messages' notes, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
