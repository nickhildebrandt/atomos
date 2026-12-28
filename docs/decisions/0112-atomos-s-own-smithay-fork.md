# 0112 -- atomos's own Smithay fork serves the Wayland protocol, and the compositor ports Mutter on it

**Date:** 2026-12-18 · **Status:** amended; accepted (the owner's decision
of 2026-12-18: Smithay as atomos's own trimmed fork in the monorepo, Mutter
and gnome-shell ported on top, no X11 session) · **Amended by:** [decision
0157](0157-kernel-mode-setting-through-atomos-syscall.md), the `drm` crate
replaced by atomos-syscall's KMS calls, and on 2026-12-21 hot plug heard
from udev's monitor group (below); 2026-12-23, its reader shared, in
atomos-syscall (below);
[0149](0149-the-event-loop-adopted-from-calloop.md);
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: GTK's own libwayland connection ends with each port;
D-20261227-1953-2 (the owner, 2026-12-27 19:53: quick-xml replaced by
atomos's own XML reader, below);
[0023](0023-the-command-line-shows-and-says.md) as amended 2026-12-28:
point 5's refusal of tracing's `log` ends ·
**Paragraphs:** §3, §4, §5, §11 · [the porting
record](../desktop/ports/compositor.md) · **amended 2026-12-20** by
[decision 0149](0149-the-event-loop-adopted-from-calloop.md)

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): atomos's applications leave GTK
> for atomos's own user interface library, whose `atomos-display` speaks
> Wayland through the generated client of `atomos-wayland-protocols`
> (04-coreclient, block uidisplay1). The clause of point 4 below that GTK
> keeps its own libwayland connection holds for each GTK application until
> its port lands. Debian's Mesa still maps libwayland-client into a
> process; our code calls none of it.

> **Amendment of 2026-12-20** (decision 0149, Q-596). Superseded in its
> words and its point 5 by the owner's rule on adopted code (voice,
> 2026-12-20): code taken in is *adopted*, atomos's own, never a fork.
> `atomos-wayland` is Smithay's protocol frontend adopted, as point 1
> made it in substance; "fork" below means that. Point 5 is ended:
> `forks/`, `[patch.crates-io]`, `ci/forks.tsv`, `ci/forks/`,
> `ci/forks.py` and `check_forks` are gone, and calloop is adopted as
> `atomos-event-loop` on `atomos-syscall` (point 4's `calloop` entry
> with it). The rest stands.

> **Amended 2026-12-24** (recordsconform): the title above, kept because it
> is the record's name and its file's, is read the same way: Smithay's
> protocol frontend is adopted as atomos's own code, not forked (Q-596).

## Context

The atomos Desktop needs a compositor that looks and moves like GNOME's,
draws on the GPU and never drops a frame. The owner decided:

- Smithay, the Rust compositor library, becomes atomos's own fork.
- Mutter and gnome-shell are ported on top of it.
- The port improves on what it takes, never just adopts it.

The research behind the desktop (`rust-desktop.md`, `desktop-quality.md`,
strand `unsafe`) read Smithay at `master` and measured it:

- It has 112,543 lines.
- Its `unsafe` lies in its renderer, its `wl_shm` pools and its user-data
  map.
- It has defects that end a compositor:
  - an `accept(2)` failure ends the event loop;
  - a `SIGBUS` handler guards mapped client memory;
  - per-client resources are unbounded.

The porting record lists them, F-1 to F-10.

## Decision

> **Amended 2026-12-27** (roadmap M22.262, block desktopshell): the
> protocol this record calls `atomos_shell_v1` is `atomos_desktop_shell_v1`
> (`protocols/atomos-desktop-shell-v1.xml`, the module `desktop_shell`),
> the protocol of the desktop shell, so that "the atomos Shell" names the
> adopted fish alone (D-20261223-0426); no former name is kept (decision
> 0082).

1. **`atomos-wayland`** is the fork of Smithay's protocol frontend, at
   commit `c132890145517efe8a114767357afa392b7862dc`. It holds:
   - `wl_compositor`, `wl_subcompositor`, `wl_shm`, `wl_output`;
   - xdg-shell at version 6;
   - the listening socket.

   Each module was rewritten along Smithay's design:
   - typed state, with no `Any`, `TypeId` or `UserDataMap`;
   - every per-client resource bounded (`quota`);
   - `pread` instead of mapped pools;
   - a pool's file taken only where it is memory (F-12);
   - a socket that backs off;
   - poisoned locks taken over;
   - no `tracing`, and `#![forbid(unsafe_code)]`.

   Licence: Apache-2.0, carrying Smithay's MIT notice in its
   `ATTRIBUTION.md` and in each file's header. Nothing of it is GPL, so
   decision 0103's boundary does not reach it.
2. **`atomos-compositor`** is the program and the port of Mutter and
   gnome-shell, GPL-3.0-or-later from its first commit (decision 0103).
   - Its first ported part is Clutter's frame clock.
   - It draws through `atomos-graphics` (decision 0113), on a headless
     screen or one DRM monitor.
   - `#![forbid(unsafe_code)]`.
3. **The fork is atomos code** (CONTRIBUTING §3): it is held to every
   paragraph. Upstream Smithay is neither followed nor offered back. A fix
   upstream makes is read and ported by hand when it touches what the fork
   kept, and the porting record names the commit.
4. **New dependencies**, each the newest on crates.io when it was added:
   - **`wayland-server` 0.31.14** and **`wayland-backend` 0.3.17** under
     it, without the `server_system` feature: the wire protocol and object
     map in pure Rust, as Smithay uses them. libwayland-server is not
     linked.
   - **`wayland-protocols` 0.32.13** (`server`; `client` for tests): the
     generated bindings of xdg-shell and later protocols. Replaced on
     2026-12-21 by the checked-in code of `atomos-wayland-protocols` (see
     the amendment below).
   - **`calloop` 0.14.5**: the event loop Smithay and `wayland-server`'s
     users share. The compositor uses its `Generic` sources, and its
     `signals` feature (`signalfd` through `nix` 0.31) for SIGTERM and
     SIGINT. On either, the program stops cleanly, as Mutter's does, and
     removes its socket.
   - **`drm` 0.15.0**: mode setting and page flips, safe, over `rustix` 1.
     A scanout buffer's framebuffer is made of the handle GBM holds for it
     on the same open of the device, as Mutter's is, read through
     `atomos-graphics`; so `gbm` goes without its `drm-support`, whose
     drm 0.14 would bring rustix 0.38. (A dma-buf import on that open
     would return Mesa's own handle, and closing it would break Mesa; a
     second open would need DRM's legacy authentication.) drm-sys 0.8 under it brings `linux-raw-sys` 0.9 beside
     rustix's 0.12: the kernel's constants and structures, no code. This
     is `deny.toml`'s one skip in a shipped binary, with its reason.
     *Amended by decision 0157:* `drm` is gone, and the skip with it; the
     compositor sets its mode through `atomos-syscall`.
   - **`wayland-client` 0.31.15**: the compositor's protocol tests only.
     *Amended 2026-12-21 (block shell1, Q-641):* the shell's components
     (`atomos-shell`) speak `atomos_shell_v1` on it too, over the socket
     the compositor hands them; GTK keeps its own libwayland connection.
   - **`wayland-scanner` 0.31.11** (*added 2026-12-21, block shell1;
     temporary, removed by M22.74*): the procedural macros that generate
     `atomos_shell_v1`'s server side in `atomos-wayland` and its client
     side in `atomos-shell` and the protocol's tests from the one XML file,
     at compile time, as `wayland-protocols` is generated; nothing of it is
     linked. This is not the design: the owner decided on 2026-12-21
     (D-20261221-0749) that
     protocol code is never generated at build time, but once, by atomos's
     own generator, and checked in (roadmap M22.74, block waylandgen). Until
     that block lands, these invocations are the debt it removes, and
     `atomos-wayland/src/shell.rs` carries a temporary coverage exception
     that fails once M22.74 is done. *Removed 2026-12-22 (block
     waylandgen):* `atomos_shell_v1` is generated with the other
     protocols, both sides, into `atomos-wayland-protocols`, its XML
     pinned there; the macros, the dependency and the exception are gone.
   - *Added by block M22.5 (2026-12-21; carried onto block waylandgen
     2026-12-22):* the protocols the compositor serves beyond xdg-shell --
     viewporter, presentation-time, fractional-scale, xdg-activation,
     ext-session-lock, security-context, and wlroots' `zwlr_layer_shell_v1`
     at version 5 behind the privileged-role gate
     (`atomos_wayland::access`) -- are generated into
     `atomos-wayland-protocols` with the others, both sides, each XML pinned
     there by its SHA-256. No crate of upstream bindings is a dependency:
     neither `wayland-protocols` nor `wayland-protocols-wlr`. The wlroots
     XML is the one of the signed wlroots release the input method's
     protocols are pinned from (decision 0222), byte for byte. *(No
     wlroots release is pinned since 2026-12-28: the input method's
     protocols left, decision 0222 as amended.)*
     cursor-shape, whose XML names the tablet's tool
     (`zwp_tablet_tool_v2`), is not served yet. *Removed 2026-12-24
     (block layershellout; the owner, 2026-12-23, D-20261223-0251-2,
     decision 0232's amendment):* `zwlr_layer_shell_v1`, its XML and its generated code;
     the compositor offers no layer shell.

   Each is MIT. `cargo deny` and `cargo audit` hold them like every
   dependency; calloop, a path source since point 5, by point 5's audit.
5. *Amended 2026-12-28 (decision 0023 as amended that day, the block
   ownevents):* no member links tracing any more -- what the build side
   says is an entry of `atomos-journal`, and `deny.toml` refuses tracing,
   its core, its macros and its subscriber to every member (REQ-DEP-290)
   --, and the manual's toolchain, which alone still brings it, turns its
   `log` feature on nowhere. The refusal of that feature this point began
   (`[[bans.features]]`, REQ-DEP-5) guarded a fallback no graph can have
   and is gone with it.

   **calloop is forked by one line of its manifest.** calloop 0.14.5 asks
   for tracing with its `log` feature, and no feature of calloop's turns it
   off. Cargo unifies features over a workspace, so every crate's tracing
   got it. Every event macro then compiles a second expansion, a fallback
   to `log` for a program with no tracing subscriber. Two harms follow:
   - Every program of a workspace build carried a fallback no atomos crate
     asked for.
   - The fallback is a branch no test under a dispatcher runs, so llvm-cov
     counted 41 argument lines of atomos-engine's `info!` and `debug!`
     uncovered once the compositor joined the workspace.

   Nothing relied on it. No atomos program installs a `log` logger, and
   the desktop crates use no tracing at all; calloop's own few events had
   nowhere to go before, and have nowhere now. The fork is therefore a
   different kind from `atomos-wayland`: not atomos code rewritten, but
   the published crate kept as it is.
   - **Where it lives:** `forks/calloop/` is the `.crate` file crates.io
     serves for calloop 0.14.5 (SHA-256
     `43b32313e937c8721c9d17ee9bf60699a6402b4b7c2cb6ac1bee0ffcaa4b4e5e`, the
     checksum `Cargo.lock` held), unpacked, all 36 files. Both `Cargo.toml` and
     `fuzz/Cargo.toml` put it in place of the published crate with
     `[patch.crates-io]`. It is no member of either workspace, and no check
     of atomos code reads it: its `unsafe` and its style are upstream's.
     Only the scans of the whole tree, for secrets and stale components,
     read it, as they read every file. CONTRIBUTING §5d rule 47 makes this
     the one way to change another's crate.
   - **The change, its whole diff to upstream** (`ci/forks/calloop.diff`):

     ```diff
     --- a/Cargo.toml
     +++ b/Cargo.toml
     @@ -114,7 +114,6 @@
      
      [dependencies.tracing]
      version = "0.1.40"
     -features = ["log"]
      default-features = false
      
      [dev-dependencies.criterion]
     ```

   - **How it is checked, at every run of the `deps` stage:**
     - `ci/forks.py` undoes the recorded diff and compares every file with
       the SHA-256 of the published one (`ci/forks/calloop.sha256`). A file
       more or less, a link, or any other change fails. So does anything
       under `forks/` that `ci/forks.tsv` does not record, and a manifest
       that does not patch calloop to the fork. The fork is read as git
       sees it, so a file its own `.gitignore` would keep out of a commit
       is missing. Where cargo's cache holds the `.crate`, its checksum and
       its files are held to the record too. With the patch in place cargo
       never fetches it again, so on a machine whose cache lacks it the
       record is taken as `forks.py record` wrote it, and a change of the
       fork and its list together is a change review has to see.
     - `cargo tree` shows tracing's features in both lock files, on every
       target and with every feature. A `log` feature anywhere fails.
     - A path source hides a crate from `cargo audit` and `cargo deny`, so
       the published calloop 0.14.5 is audited by name and version from a
       lock file `ci/forks.py` writes, with `--deny warnings`: an
       advisory, or a yanked, unmaintained or unsound release, fails as
       `deny.toml` fails it for every other crate.
     - A change under `forks/` makes the `affected` stage test every crate,
       as a change of `Cargo.lock` does. The Debian copyright file names a
       fork where the source tree holds it (`forks/calloop/*`), with its
       licence, once a shipped program links it.
   - **On each calloop update:** write the new version and the checksum
     the crates.io index gives into `ci/forks.tsv`, and fetch the `.crate`.
     `python3 -I ci/forks.py record . <calloop>-<version>.crate` refuses a
     file of any other checksum, and writes `ci/forks/calloop.sha256` from
     it. Unpack it into `forks/calloop/` and apply the recorded diff. If the
     diff no longer applies, or upstream has made `log` optional, the fork
     is reconsidered rather than carried.
   - **What no check does:** with the patch in place, `cargo update` no
     longer offers calloop's releases, and nothing reports a newer one.
     calloop's releases are followed by hand, as its repository announces
     them.
   - **Upstream:** a request to make `log` optional is written, kept with
     the block's records outside the repository, and filed only with the
     owner's permission. Once calloop makes `log` a feature, the fork is
     dropped.

## Consequences

- **wayland-backend's own defects are out of the fork's reach**: an
  unbounded queue of received file descriptors, no `wl_display.error` for a
  malformed message, and unaligned sizes accepted (D-1, D-2 of the porting
  record). Fixing them means forking wayland-backend's server side as
  atomos code; that is a question to the owner.
  *Amended 2026-12-26 (block wlbackend, roadmap M22.5):* the owner
  answered it (Q-596, Q-615: adopted, not forked), and the server's side
  is atomos code now, `atomos-wayland-server`: the descriptors a client
  sends count against its bound, a malformed message ends its client with
  `wl_display.error` `invalid_method`, and the outgoing queue grows to a
  bound (the porting record's D-1, closed). An unaligned size word is read
  as its frame's length still, no argument reaching past it.
  *Recorded 2026-12-27 (block wlbackend's review; roadmap M22.5):* the
  server's side still depends on wayland-backend for its vocabulary --
  `protocol::Message`, `Argument`, `Interface` and the rest, re-exported
  as `atomos_wayland_server::protocol` --, so wayland-backend's own server
  half, with its unbounded queue of received descriptors and its `unsafe`,
  stays compiled and reachable as `wayland_backend::rs::server`. It goes
  with roadmap M22.132, which makes the vocabulary atomos's own and takes
  wayland-backend out, by 2027-01-31 (the coordinator, 2026-12-27; carrier:
  the brief 04-coreclient); no new use of its server half is made, and
  until then the `deps` stage's rule C-ADOPTED-1
  (CONTRIBUTING §5d rule 47) holds that no Rust of atomos's names that
  server half.
- Every protocol the desktop serves later is added to `atomos-wayland` with
  its quotas and its errors tested. Every part of Mutter is ported into
  `atomos-compositor` and named in its `ATTRIBUTION.md`.
- Reversing this means taking Smithay as a dependency again, its `unsafe`
  and defects with it.

## Alternatives

- **Smithay as a dependency.** Its `unsafe` (the user-data map, the shm
  `SIGBUS` handler, the renderer) and its defects F-1 to F-8 would be
  atomos's, unfixable but by upstream, and A-3 rules out contributing.
- **A verbatim copy of Smithay's tree, trimmed.** 112,543 lines to hold
  to 100 % coverage, with the type-erased state and the panicking hooks
  kept. The rewrite along its design is 4,516 lines for the same protocols.
- **The fork under GPL-3.0-or-later**, as the brief put it. CONTRIBUTING
  §11 draws the boundary no wider than the port, and Smithay is MIT.
- **libwayland-server through `server_system`.** It is C, and it is the
  code whose `SIGBUS` handler F-4 removes.
- **calloop as published, its `log` fallback accepted.** The fallback's
  lines would be excepted from coverage, or the gaps raised, in every crate
  that logs. Lists of gaps are only lowered, and the fallback would stay in
  every program.
- **An event loop of atomos's own on epoll instead of calloop.** That is
  more code to own and test than one line of a manifest, for the same
  result.

## Amendment: kernel mode setting through atomos-syscall

[Decision 0157](0157-kernel-mode-setting-through-atomos-syscall.md)
replaces point 4's `drm` crate with `atomos_syscall::drm`, as decision 0125
asks of every system call atomos makes. It records why, where it departs
from what `drm` did, and how it is tested on vkms ([measurement
0143](../measurements/0143-kernel-mode-setting-on-vkms.md)).

## Amended 2026-12-21: the protocols' code checked in

By the owner's decision of 2026-12-21 (roadmap M22.74), the protocols'
code is generated once into readable files the repository checks in --
never at build time by a macro, never edited by hand -- and atomos's
changes live in the layer above it, this fork. `wayland-protocols` and
wayland-server's own generated `protocol` module are no longer used: the
core protocol's server side, xdg-shell's server and client sides and
atomos's own `atomos_shell_v1`, both sides, are
`atomos-wayland-protocols`, generated by `atomos-wayland-scanner`
(wayland-scanner 0.31.11, adopted) from XML pinned by SHA-256, and held to
the generator byte for byte by the contract stage's check. `cargo xtask
wayland update` takes a newer upstream release only where its tarball's
signature holds for a key the pins name. The generated enumerations are
exhaustive, so the handlers here name every request: the wildcard arms
are gone, and with them the coverage exceptions of `data_device.rs`,
whose manager is served at version 4 now, and of `compositor/surface.rs`.
`wl_compositor` is served at version 7: its destructor, and
`wl_surface.get_release`, whose callbacks the compositor answers when it
is done with the buffer of their commit -- when a frame has read it, or a
later commit superseded it, the same buffer attached again staying in use.

**A departure, until roadmap M22.132.** Two crates atomos depends on still
run wayland-scanner's macros at build time, inside themselves, for the
core protocol: `wayland-client`, whose client side of the core the
generated xdg-shell client code and every test client use, as its
connection hands out its own display and registry; and `wayland-server`,
whose core module atomos never uses. The owner's decision names protocol
code atomos builds on; these two are third-party internals, recorded here
rather than hidden. M22.132 generates the core client side like the
server side, over `wayland-backend`, and drops `wayland-client`;
`wayland-server`'s stays until the fork leaves `wayland-server`.
*Amended 2026-12-26 (block wlbackend, roadmap M22.5):* it has left it:
`wayland-server` is adopted as `atomos-wayland-server`, whose core module
is no generated code but the three interfaces it serves itself, and is
gone from the dependency graph; `wayland-client` is the one crate left
that runs the scanner at build time.

The generator's dependencies, each a choice of this amendment:

- **Amended 2026-12-28 (D-20261227-1953-2, the owner, 2026-12-27
  19:53; block ownxml):** the generator reads the protocols' XML through
  `atomos-xml`, the one XML reader, whose tokeniser is adopted from
  quick-xml 0.43.0; no crate of the workspace depends on quick-xml, which
  stays in the build only beneath `wayland-scanner` until `wayland-client`
  and `wayland-server` leave (M22.132). The choice below is history.
- **`quick-xml`** reads the protocols' XML. It is a pull reader: the
  generator's reader walks the events itself and refuses whatever
  `wayland.dtd` does not allow as it reads, at the byte it is found.
  wayland-scanner uses it too. The alternatives: `roxmltree` builds the
  whole document as a tree first, a second form to walk for nothing the
  reader needs; `xml-rs` is a pull reader as well, and a much slower one;
  a reader of atomos's own would be one more XML parser to own and fuzz.
- **`proc-macro2`**, **`quote`** and **`syn`** build the generated code
  as a token tree, the way wayland-scanner does, so that every name and
  path is a token and never text pasted together; `syn` also tells a Rust
  keyword from an identifier. They are the standard crates of Rust code
  generation; the alternative, writing Rust as strings, is what makes
  generated code break on the first keyword a protocol names.
- **`prettyplease`** formats the token tree as readable Rust, as a
  library: no program is run (§3), and the same tokens give the same
  bytes whatever toolchain is installed, which the byte-for-byte check
  needs. The alternative, rustfmt, is a binary of the toolchain whose
  output changes with its version and with `rustfmt.toml`; the generated
  directory is marked `#[rustfmt::skip]` so `cargo fmt` leaves it alone.

## Amendment of 2026-12-21: hot plug heard from udev's monitor group

The compositor learns of a monitor plugged in or out as Mutter does,
through `GUdev` and so libudev: from udev's monitor group (2) of
`NETLINK_KOBJECT_UEVENT`, not from the kernel's own group (1). The
kernel's group carries every device's event of the machine as it happens
-- a battery's charge, a backlight, USB and thermal events -- as plain
text, which gives a socket filter no field at a fixed place to keep
`drm`'s by, so a socket on it wakes the compositor for each, against the
wakeup budget of the desktop rules' SP-11. udev sends an event on its
group once it has handled it, in libudev's message (`sd-device-monitor`):
a header -- the prefix `libudev`, the magic `0xfeedcafe` and the
`MurmurHash2` of the device's subsystem, both in network order, and where
the properties are -- then the properties as `KEY=value` strings. The
compositor, with no libudev -- in Rust through atomos-syscall, as decided
on 2026-12-21 in the review of roadmap M22.9's first slice --, does what
libudev's monitor does:

1. **A socket filter.** `udev_monitor_filter_update`'s program, a classic
   BPF program the kernel runs on each message before it is queued: a
   message of another magic, or whose subsystem hash is not `drm`'s, is
   dropped, and never wakes the compositor. It is attached and locked
   through `atomos_syscall::net::filter::attach_and_lock` -- no later
   call replaces or removes it -- since roadmap M21.7 (2026-12-23), the
   one attach of the workspace; first through `net::sockopt`'s
   `attach_socket_filter` (decision 0125's amendment of that day).
2. **The sender's credentials.** `SO_PASSCRED` has the kernel add each
   message's `SCM_CREDENTIALS`, and a message not from uid 0 -- udev -- is
   passed over before it is read, as libudev passes it over; a process
   that may send on the group (`CAP_NET_ADMIN` in the network namespace)
   but is not root of the initial user namespace cannot make the
   compositor read its message.
3. **A hint, nothing more.** A message read is a hot plug only when it is
   a `change` of the compositor's own card (`MAJOR`, `MINOR`) with
   `HOTPLUG=1`; the compositor then reads the connectors from the device
   again, after 200 ms in which further hot plugs are taken with it, and
   only what the device says counts.

The hash is libudev's `string_hash32`: `drm`'s `0x16664179`,
`power_supply`'s `0xb1acbcca` and `input`'s `0xc1a28470`, read from the
program libudev 1.7.10 itself attaches (`SO_GET_FILTER`), are held in the
unit tests. The header is read by `atomos_syscall::net::netlink::udev`
(moved there on 2026-12-23, below), fuzzed as `read_udev_event`; a test
counts the wakeups of an event loop on a filtered socket -- a hundred
battery messages and the kernel's own form wake it never, a card's hot
plug once.

**Caveats.** libudev's message is systemd's format, not the kernel's
interface: systemd keeps it for every libudev and `GUdev` reader, and a
change of it would be read as no hot plug -- the monitors would then be
read again only when the session comes back to the front. Without udev
running no hot plug is heard at all, as with Mutter. The socket needs
`AF_NETLINK` where the compositor's unit narrows its address families
(roadmap M22.9's row).

## Amendment of 2026-12-23: one reader of udev's group, in atomos-syscall

The Network Manager hears the network cards udev handles on the same
group (roadmap M21.3, the owner's rule of 2026-12-23 against makeshift),
and two readers of one format are one too many. So the socket, the
filter, the reading of libudev's message and the sender's check are
`atomos_syscall::net::netlink::udev`, parameterised by the subsystem
(`drm` here, `net` there). Its code is atomos's own -- the compositor's
reader ported no GNOME file, and its `ATTRIBUTION.md` names none for it
-- and is published there under Apache-2.0 by its author, rewritten to
that crate's terms, so that decision 0103's direction holds: nothing of
Mutter's or GNOME's reaches an Apache-2.0 crate. The compositor keeps
what a hot plug means to it -- a `change` of its card with `HOTPLUG=1`
-- in `kms::udev`. A message of root's the reader refuses is taken as a
hot plug that may have been, and each kind of refusal is said once at
`warning`, so that udev's form departing from the reader's is seen and
never silences the hot plug. Two things are
now read as libudev reads them where the compositor's own reader was
laxer: a field that is no `KEY=VALUE` refuses the message, as do a
missing `ACTION`, `DEVPATH`, `SUBSYSTEM` or `SEQNUM` (libudev's
`device_new_from_nulstr` and `device_verify`); and a value is bytes, not
text that must be UTF-8.
