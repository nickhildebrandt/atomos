# 0112 -- atomos's own Smithay fork serves the Wayland protocol, and the compositor ports Mutter on it

**Date:** 2026-12-18 · **Status:** accepted (the owner's decision of
2026-12-18: Smithay as atomos's own trimmed fork in the monorepo, Mutter and
gnome-shell ported on top, no X11 session) · **Amended:** 2026-12-20, the
`drm` crate replaced by atomos-syscall's KMS calls; 2026-12-21, atomic
KMS alone, and hot plug heard from udev's monitor group (all below) ·
**Paragraphs:** §3, §4, §5, §11 · [the porting
record](../desktop/ports/compositor.md)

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
     generated bindings of xdg-shell and later protocols.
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
     *Amended 2026-12-20:* `drm` is gone, and the skip with it; the
     compositor sets its mode through `atomos-syscall` (see the amendment
     below).
   - **`wayland-client` 0.31.15**: the compositor's protocol tests only.

   Each is MIT. `cargo deny` and `cargo audit` hold them like every
   dependency; calloop, a path source since point 5, by point 5's audit.
5. **calloop is forked by one line of its manifest.** calloop 0.14.5 asks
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
     read it, as they read every file. CONTRIBUTING §5d rule 4 makes this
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

## Amendment of 2026-12-20: kernel mode setting through atomos-syscall

Decision [0125](0125-atomos-syscall.md) made `atomos-syscall` the one crate
of atomos's system calls, and said that a call atomos needs later is added
there, never by a second crate of system calls. The `drm` crate was one:
point 4 above had chosen it before that rule. The simplification audit of
2026-12-20 (its items E4 and D5, in the research kept with the project's
records outside the repository) found it the compositor's only use of six
crates --
`drm`, `drm-ffi`, `drm-sys`, `linux-raw-sys` 0.9, `bytemuck` and
`bytemuck_derive` -- for seven `ioctl` requests in one file. Its
`linux-raw-sys` 0.9 was the one second version of a crate in a shipped
binary, and `drm` and `drm-ffi` two of rustix's remaining dependents.

**What replaces it.** `atomos_syscall::drm` makes the requests the
compositor's one monitor needs, each a function named for its
`DRM_IOCTL_MODE_*`: `get_resources`, `get_connector`, `get_encoder`,
`add_framebuffer` (`ADDFB2`), `remove_framebuffer`, `set_crtc` and
`page_flip`, and `Flip::read_from` reads the events that say a flip
completed. Its `raw` module declares the kernel's structures field for
field and makes one call each, under SC-7, which now also says how a
structure that carries arrays by their address and count is filled (from
one slice each, borrowed for the call). The six crates leave both lock
files, and `deny.toml` has no skip in a shipped binary.

**Where it departs from what `drm` did, and why:**

- **A connector is probed at the start, once.** `drm` asked with room for
  one mode, so that the kernel did not probe; the kernel's documentation of
  `DRM_IOCTL_MODE_GETCONNECTOR` says a program must force a probe at its
  start and after a hot-plug event, and the first asking now has no room
  for a mode, as libdrm's `drmModeGetConnector` has. Every later asking has
  room for one at the least, as libdrm's has, so that a connector without
  modes is not probed again. The kernel probes only for DRM's master, so
  an open beside the compositor's never does.
- **A list that grew between two askings is asked again**, at most eight
  times, then `EAGAIN`. drm-ffi asked a connector again until it settled,
  without a bound; but it asked the device's resources twice and then set
  each vector's length to the count the second answer said -- past the
  elements the kernel wrote, and past the room reserved, where a connector
  came in between: undefined behaviour in `unsafe` code beneath the
  compositor, which this replaces.
- **A framebuffer is made by `ADDFB2`** with the buffer's own fourcc
  (XRGB8888) and no modifier, as Mutter's `drmModeAddFB2` without
  modifiers is, instead of the legacy `ADDFB` with a depth of 24 and 32
  bits a pixel, which the kernel turns into the same XRGB8888. The format
  is now said, not implied.
- **A mode is only one the kernel listed**: `Mode` has no constructor, so
  `set_crtc` is never handed one made up.
- **An empty read of a device that does not wait is no error**: `EAGAIN`
  is no flips, rather than a failure that would end the session.
- **A handle of 0** is no longer refused by the compositor before the
  kernel (`Error::NoHandle` is gone): the kernel refuses it with `EINVAL`
  (`framebuffer_check`), as it refuses a handle that is no buffer object
  of the open with `ENOENT`.

**How it is tested.** Every structure's members, offsets and size are held
to `/usr/include/drm/drm_mode.h` and `drm.h`, Debian's `linux-libc-dev`,
by a reader of the header in the tests, and every request number to its
`DRM_IOWR` there; the lists' asking again by a model of the kernel's two
ways of filling them (`drm_mode_getresources` writes what fits,
`drm_mode_getconnector` all or nothing) with lists that grow, shrink and
never settle; the events' reader by unit and property tests and the fuzz
target `read_drm_events`; and every request on `/dev/null`, which the
kernel answers `ENOTTY`. Against a real KMS driver, the `kms` feature's
tests run on vkms: in a QEMU guest of Debian's own 6.12 kernel with vkms
built from Debian's kernel source -- no build machine has a DRM device,
the build VMs' cloud kernel has no DRM at all, and Secure Boot refuses an
unsigned module there -- the mode is set, eight flips each complete at a
vertical blank a whole frame (16,665 or 16,666 us) after the one before,
each event naming its CRTC and stamped by `CLOCK_MONOTONIC`; a second
flip while one waits is `EBUSY`; an open beside the master is refused a
mode and a flip with `EACCES` -- the refusal the compositor takes for its
session's being away -- and what the card does not have is `ENOENT`; a
framebuffer of handle 0 or of a fourcc the kernel does not know is
`EINVAL`. Roadmap M22.31's harness makes those tests a gate; until then
they are run by hand.

**Alternatives.** Keeping `drm` would keep a second crate of system calls
against 0125, the duplicate in a shipped binary, and code that probes too
little. A fork of `drm` (`forks/`) keeps all of it. libdrm through FFI is C
the compositor would call with `unsafe` of its own, which §3 does not
allow outside its four exceptions, for seven requests.

## Amendment of 2026-12-21: atomic kernel mode setting alone

Roadmap M22.9's first slice drives every monitor of the card, and does so
through the atomic interface alone, as Mutter's KMS back end does where the
driver offers it (`meta-kms-impl-device-atomic.c`): the client
capabilities for universal planes and atomic commits are set at the start,
each CRTC's, connector's and plane's properties are read by name, a modeset
of the whole state is tried with `DRM_MODE_ATOMIC_TEST_ONLY` before it is
committed, and each frame is a nonblocking commit of its head's primary
plane with a page-flip event. Each such commit carries a number of its own
in the request's `user_data`, which its event carries back
(`Flip::number`): an event is matched to the commit that asked for it, so
the late event of a head given up is never taken for the frame of the head
that took its CRTC. So `atomos_syscall::drm` gains the requests
that needs -- `SET_CLIENT_CAP`, `GETPLANERESOURCES`, `GETPLANE`,
`OBJ_GETPROPERTIES`, `GETPROPERTY`, `GETPROPBLOB`, `CREATEPROPBLOB`,
`DESTROYPROPBLOB` and `ATOMIC` -- and loses `set_crtc` and `page_flip`,
which nothing calls any more. A structure that carries arrays by their
address and count is filled as SC-7 says, and where the kernel would read
several arrays of one count -- an object's properties and their values, an
atomic request's objects, counts, properties and values -- slices whose
lengths do not agree are refused with `EINVAL` before the call.

**Why atomic alone.** The legacy requests set one CRTC at a time and know
no planes: a second monitor's mode could leave the first set and the
second refused, with nothing tried first; a cursor or overlay plane, the
link's state after a failed training, and variable refresh are properties
only the atomic interface sets. Every driver a supported machine has --
i915, amdgpu, nouveau's newer chips, virtio-gpu and vkms -- offers it; a
driver without it is refused at the start, and the compositor says so,
rather than kept on a second path that the tests would seldom reach (one
code path per function).

**How it is tested.** The new structures are held to `drm_mode.h` as the
old were, and their request numbers to `DRM_IOW` and `DRM_IOWR` there;
every request on `/dev/null` is `ENOTTY`; a simulated kernel answers the
property and blob readings. On vkms, in the same QEMU guest: the
capabilities set, a mode blob made, the modeset tested and committed, and
flips each a vertical blank after the one before (16,665 and 16,666 us),
each event carrying its commit's number back;
an `FB_ID` that is no framebuffer is `EINVAL`, the kernel's
`drm_property_change_valid_get`, and an object the card does not have
`ENOENT`. vkms in 6.12 has one connector, so two monitors and a hot plug
are tried on two virtio-gpu heads in QEMU.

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
   dropped, and never wakes the compositor. It is attached through
   `atomos_syscall::net::sockopt::attach_socket_filter`, whose
   instructions are only the three this program is made of (decision
   0125's amendment of that day).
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
unit tests. The header is read by `atomos_compositor::kms::udev::read`,
fuzzed as `read_udev_event`; a test counts the wakeups of an event loop on
a filtered socket -- a hundred battery messages and the kernel's own form
wake it never, a card's hot plug once.

**Caveats.** libudev's message is systemd's format, not the kernel's
interface: systemd keeps it for every libudev and `GUdev` reader, and a
change of it would be read as no hot plug -- the monitors would then be
read again only when the session comes back to the front. Without udev
running no hot plug is heard at all, as with Mutter. The socket needs
`AF_NETLINK` where the compositor's unit narrows its address families
(roadmap M22.9's row).
