# 0172 -- The Settings' sound client: libpipewire, libpulse or atomos's own

**Date:** 2026-12-21
**Question:** Which client should the Settings' Sound page (roadmap M22.75,
decision 0241) speak to PipeWire with: a binding of libpipewire (PipeWire's
native protocol), a binding of libpulse (the `PulseAudio` protocol, which
PipeWire's own `pipewire-pulse` serves), or atomos's own client of the
`PulseAudio` protocol in Rust -- measured by start time, memory and the
code's unsafe surface?
**Answer:** **atomos's own client: 0.83 ms from a process's start to the
three replies (median, p90 0.93 ms), 1.8 MiB at most resident, two shared
objects (the C library's) and no `unsafe` line.** libpulse took 2.1 to
2.4 ms and 4.9 MiB, mapped 21 shared objects -- eight audio codec libraries
among them, which its common library needs and a device list does not --
and its Rust binding has 514 `unsafe` lines and 382 foreign functions. The
libpipewire clients took 3.4 to 4.1 ms and 6.1 to 6.6 MiB, loaded seven
PipeWire modules and three SPA plugins into the process, and the
`pipewire` binding family has 447 `unsafe` lines beside the bindings that
bindgen generates at build time, which needs libclang, a C compiler and two
development packages on every build machine.

---

## Input and hardware

The workstation the change was made on: an AMD Ryzen 7 PRO 8700G (16
threads), Linux 6.12.121+deb13-amd64, Debian 13, PipeWire 1.4.2
(`libpipewire-0.3-0t64` 1.4.2-1), libpulse0 17.0+dfsg1-2+b1, Rust 1.100.1.
Other lanes ran on the host (load average 1.5 to 2.6), every run under
`nice -n 19`.

The server: a private `pipewire` daemon, started with the configuration of
the Settings' own protocol test (`crates/atomos-system-settings/tests/window/daemon.rs`):
the native protocol, a driver, the default metadata, one null sink, one
null source, and the PulseAudio module listening on a socket of its own,
with no session manager and no D-Bus. Every client found one sink and two
sources (the second the sink's monitor). Each client is a fresh process
that connects, asks and exits.

| Candidate | What ran |
| --- | --- |
| A1 libpipewire | `pw-dump -r pipewire-0` (pipewire-bin): binds every object and enumerates its parameters, 41 here, an upper bound for what a Settings page asks |
| A2 libpipewire | `pw-cli -r pipewire-0 ls Node`: the nodes alone |
| B libpulse | a C program on `pa_mainloop`: `pa_context_connect`, then the server's information, the sink list and the source list |
| C atomos | a release binary of the protocol module (then `atomos-system-settings-model`'s `pulse`, now `atomos-pulseaudio`) on a blocking Unix socket, the project's release profile: authenticate, name, subscribe, server, sinks, sources |

No development package of PipeWire's was installed for the measurement: A
is measured through PipeWire's own clients, which load what any libpipewire
client loads with Debian's `client.conf` (seven modules). A purpose-built
client could load fewer, but never less than `libpipewire-0.3.so.0`,
`libspa-support` and the native protocol's module.

## Method

- Wall time: `hyperfine -N --warmup 3 --runs 30` (no shell; a non-zero
  exit fails the run).
- Resident memory: a small static launcher that forks, executes and reads
  `ru_maxrss` from `wait4`, 3 warm-ups and 30 runs. A dynamically linked
  `/bin/true` reaches 1,264 KiB through it: compare differences.
- Shared objects: `LD_DEBUG=files`, one run each (`ld.so` and the vDSO not
  counted).
- Unsafe surface: the newest published crates of each binding family,
  lines matching `unsafe ` in their sources outside tests, examples and
  benchmarks; the foreign functions a `-sys` crate declares by hand are
  counted apart, the ones bindgen generates at build time are not counted.

## Results

| Candidate | Wall time, median | p90 | Resident, median (KiB) | Shared objects | Of them beyond GTK 4's own |
| --- | ---: | ---: | ---: | ---: | --- |
| A1 pw-dump | 4.104 ms | 4.304 ms | 6,100 | 18 (7.8 MB) | 14 (3.9 MB) |
| A2 pw-cli | 3.438 ms | 3.564 ms | 6,550 | 21 (8.4 MB) | 17 (4.5 MB) |
| B libpulse | 2.385 ms | 2.501 ms | 4,918 | 21 (13.1 MB) | 15 (8.6 MB) |
| B libpulse, `DISPLAY` unset | 2.094 ms | 2.289 ms | 4,930 | 21 | 15 |
| C atomos | **0.825 ms** | **0.929 ms** | **1,826** | 2 (2.2 MB) | 0 |

libpulse reads the X server's root window for its client configuration
where `DISPLAY` is set, a round trip the second B row leaves out; it also
reads `$XDG_CONFIG_HOME/pulse/cookie`. Its common library links libsndfile,
libFLAC, libmp3lame, libmpg123, libogg, libopus, libvorbis and libvorbisenc
(6.2 MB), which a list of devices never uses. A libpipewire client loads
`libpipewire-0.3.so.0` (986 kB), the modules `rt`, `protocol-native`,
`client-node`, `client-device`, `adapter`, `metadata` and
`session-manager` (1.2 MB) and the SPA plugins `support`, `journal` and
`dbus` (0.2 MB) into its own address space.

| Binding family | Crates (version) | `unsafe` lines | Foreign functions | Builds with |
| --- | --- | ---: | ---: | --- |
| pipewire-rs | pipewire, pipewire-sys, libspa, libspa-sys (0.10.1, 2026-08-19) | 447 | generated by bindgen | libclang, a C compiler (libspa compiles a C file on every build), libpipewire-0.3-dev and libspa-0.2-dev |
| libpulse-binding | libpulse-binding 2.30.1, libpulse-sys 1.23.0, libpulse-glib-binding 2.29.0, libpulse-mainloop-glib-sys 1.22.0 (last released 2025-04) | 514 | 382, by hand | pkg-config and libpulse-dev |
| atomos | `atomos-pulseaudio` (then the model's `pulse`), `atomos-system-settings::pulse` | 0 (`forbid(unsafe_code)`) | 0 | the standard library and GIO, which the program has |

## Reading

The times are a cold process's, dominated by loading libraries and setting
up the connection; a Settings window that stays open pays them once, so
the difference that remains in use is the memory, the code in the process
and its unsafe surface. On each, atomos's own client is the smallest by a
wide margin, and it is the only candidate that adds no C library -- and no
parser written in C of what the sound server sends -- to the Settings'
process: what the server sends is read by bounded Rust that is fuzzed
(`read_settings_answers`) and held to PipeWire's own server by a test.

What the `PulseAudio` protocol does not carry is PipeWire's own graph
beyond it: routes, profiles and nodes as PipeWire has them. The Sound page
of this slice needs devices, their volumes, their muting and the defaults,
which the protocol carries whole, as GNOME Settings' `libgvc` reads them
over it today. Should a later page need PipeWire's own objects, that page's
measurement is taken again.

## Caveats

- A was measured through PipeWire's own programs, not a minimal client of
  atomos's: its numbers are upper bounds.
- The test server has no session manager, so its nodes have no format and
  its lists are short; with WirePlumber and real hardware each list grows,
  and each candidate's time with it.
- Runs went one candidate after another, not interleaved, on a shared
  machine.
