# 0081 — A minimal GNOME

**Date:** 2026-11-03
**Question:** The desktop starts with a measurement, not code (round 15,
V8): the owner's hand-picked GNOME 48 list, from Debian 13, without
recommends -- what does it pull in, how large are the installed system, the
packed root and the boot image, how much memory does a desktop machine use
idle and with applications open, and does it run without Xwayland? The
owner's research expects 1.5–2.2 GB installed and 500–730 MB as squashfs.
**Answer:** **Smaller than the research expects, and not without Xwayland.**
761 packages, **1,320 MiB installed, a packed root of 449 MiB and a boot
image of 491 MiB** -- an eighth of the 4 GiB a UKI may be. GDM's login
screen holds **1.2 GiB** of a 4 GiB machine, a session with four
applications open **1.6–1.7 GiB**, the packed root among it. But Debian's
GNOME 48 does not run without Xwayland: `gnome-session` depends on it, GDM
offers a Wayland session only where `/usr/bin/Xwayland` is, and the login
screen's shell starts it at once and dies where it cannot. And it did not
run on atomos at all until each login's own `/tmp`, which atomos gives every
login but root's, had the X11 and ICE socket directories in it.

---

## Input

The owner's list (round 15, [the desktop](../planning/decided.md#the-desktop)),
as a machine's `packages`, which installs without recommends: gnome-shell,
gnome-session, gdm3, gnome-control-center, gnome-console, nautilus,
gnome-text-editor, papers, loupe, showtime, gnome-calculator, simple-scan,
baobab, gnome-disk-utility, gnome-system-monitor, gnome-clocks,
fonts-cantarell and pipewire -- **list A**. **List B** is the same with
`gnome-session` replaced by what it depends on but `xwayland`:
gnome-session-bin, gnome-session-common, adwaita-icon-theme and
xdg-desktop-portal-gnome. Both on `target: vm`, without a pool, in a project
of their own; Debian 13.7 as the archive answered on the day.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; QEMU 10.0 on KVM. The machine:
4 vCPUs, 4 GiB (3,913 MiB as the guest counts it), `virtio-vga` without
virgl -- Mesa renders in software, `kms_swrast` -- and a `virtio-balloon`
device, which the guest's kernel reports its memory through.

## Method

**The closure:** `apt-get -s --no-install-recommends install <list>` against
an empty package status, as an unprivileged user, so that nothing the host
has counts as installed; who pulls what in, from the `Depends` and
`Pre-Depends` of every package in it.

**The sizes:** `atomos build`, as the summary says them -- the root
filesystem as packed, the boot image -- and the record's 761 packages'
`Installed-Size` summed, which is what they hold unpacked.

**Whether it runs, and why not:** the operator's own `tests:` ([your own
tests](../schema/README.md#where-your-own-assertions-fit)), each a command
that prints one fact of the journal and fails, so that the test's report says
it -- 60 characters each -- in the image `atomos build --test` makes, booted
by hand with the graphics device, which the acceptance harness's machine does
not have. What it shows: QMP's `screendump`.

**The memory:** the guest's `MemAvailable`, as the balloon driver reports it
every five seconds, read over QMP every ten for four or five minutes: the
login screen, and a user logged in by GDM's automatic login with Console,
Text Editor, Files, Image Viewer, Calculator and System Monitor started by
`/etc/xdg/autostart`. Used is the total less what is available.

## Raw numbers

| | List A | List B |
| --- | ---: | ---: |
| Packages in the closure (`apt-get -s`) | 703 | 695 |
| Packages in the image, the base's among them | 761 | 754 |
| Installed size (`Installed-Size`) | 1,320 MiB | -- |
| Root filesystem, packed (squashfs, zstd) | 449.0 MiB (470,781,952 bytes) | 445.3 MiB (466,964,480 bytes) |
| Boot image (UKI) | 490.8 MiB (514,652,672 bytes) | 487.2 MiB (510,836,736 bytes) |
| qcow2 | 492.4 MiB | -- |
| Build, nothing cached | 2 min 27 s | 1 min 35 s |

The largest packages, unpacked:

| MiB | Package | Pulled in by |
| ---: | --- | --- |
| 123.7 | libllvm19 | Mesa (`mesa-libgallium`), which also brings libz3-4 (26.5) |
| 40.6 | mesa-libgallium | `libegl-mesa0`, `libgbm1`, `libglx-mesa0` |
| 36.5 | libicu76 | many |
| 34.7 | libmozjs-128-0 | GJS, which GNOME Shell is written in |
| 33.7 | cpp-14-x86-64-linux-gnu | `gdm3` → `x11-xserver-utils` (for `xrdb`) → `cpp` |
| 28.6 + 19.5 | libperl5.40, perl-modules-5.40 | `simple-scan`, `colord` → `libsane1` → `libsnmp40t64` |
| 25.3 | samba-libs | `gnome-control-center`, `gvfs-backends` → `libsmbclient0` |
| 21.3 | desktop-base | `gnome-control-center` |

What the research left out, against what ships:

| Left out | In the image |
| --- | --- |
| evolution-data-server | its data, `evolution-data-server-common` (9.3 MiB): `gnome-shell` depends on `libedataserver`; the daemon does not ship |
| `tracker-miners`, the indexer | `tracker-extract`: `nautilus` depends on `localsearch`, which it provides |
| gnome-keyring, avahi, CUPS | none of their daemons; `libcups2t64` and `libavahi-client3`, the client libraries GTK links |
| gnome-remote-desktop, gnome-user-share, rygel, gnome-initial-setup, gnome-tour, locales-all, gnome-user-docs, orca, gnome-software | none |
| Xwayland | `xwayland` and `xserver-common` in A, through `gnome-session`; neither in B |

Memory, of 3,913 MiB:

| | Available | Used |
| --- | ---: | ---: |
| List A, the login screen, four minutes | 2,696 MiB | 1,217 MiB |
| List A, logged in, four applications' windows open, the first five minutes | 2,352 → 2,242 MiB | 1,561 → 1,671 MiB |

Nothing was swapped out, and no allocation stalled. System Monitor did not
open, and Calculator's window was not on the screen at the end.

What GDM and the login screen's shell said, in order:

| Image | Said |
| --- | --- |
| A and B, as atomos builds them | `traps: gdm3 ... trap int3` every eleven seconds, from GLib: GDM aborting |
| the acceptance harness's machine, no graphics device | `GdmSession: no session desktop files installed, aborting` -- the seat `CanGraphical=no`, so no Wayland session, and there is no X one |
| A, with a graphics device | `Failed to start X Wayland: Directory "/tmp/.X11-unix" is not writable`, the shell killed, `Unrecoverable failure in required component org.gnome.Shell.desktop`, `GdmDisplay: Session never registered, failing` |
| A, each login's `/tmp` given the two directories | the login screen, and with the automatic login a session |
| B, the same | `GdmSession: no session desktop files installed, aborting`, though `gnome.desktop` was copied in |
| B, with a `/usr/bin/Xwayland` that fails | the shell: `Using public X11 display :1024`, then the failure, then `failed to register`; a console on the screen |
| B, the same, with a drop-in running the shell `--no-x11` | the same: the login screen's shell does not start as the user unit |

## What it means

**The sizes are no obstacle.** The research expects 1.5–2.2 GB installed and
500–730 MB packed; the build has 1,320 MiB (1.38 GB) and 449 MiB (471 MB) --
atomos's own `path-exclude` keeps the translations out, and nothing else of
the research's list is there. The boot image is 491 MiB, an eighth of what
FAT32 and the firmware allow; Mesa is the largest part, as the research says:
`libllvm19` and its `libz3-4` are 150 MiB. That they could go on a machine
whose card needs no LLVM is not so with Debian's packages:
`mesa-libgallium`, every Gallium driver in one library, depends on
`libllvm19` whatever the card -- and without a card, software rendering
needs it most.

**The promise "no X server, no Xwayland" cannot be kept with Debian's GNOME
48 as it is packaged.** Three things hold Xwayland in: `gnome-session`
depends on it; GDM offers a Wayland session only where `/usr/bin/Xwayland`
exists, which is how it says "no session desktop files" on B; and the login
screen's shell starts Xwayland at once -- not on demand, as a user's session
does -- and is given up as failed where it cannot. Running the shell
`--no-x11` would keep the promise, if the login screen's session can be made
to start it so: under GDM here it does not start the shell as the systemd
user unit a drop-in reaches (`Could not check if unit
gnome-session-wayland@gnome-login.target is active`). That is the desktop
module's to find out, and the owner's to decide what is promised meanwhile:
[Q-301](../QUESTIONS.md#q-301--whether-a-desktop-runs-without-xwayland).
What X costs, in packages: `xwayland` and `xserver-common`, 4.8 MiB of the
1,320.

**The research was wrong, besides, on these:**

- the indexer cannot be left out while Nautilus stays: it depends on
  `localsearch`, and `tracker-extract` provides it;
- evolution-data-server's data ships with GNOME Shell, though its daemon does
  not;
- GDM brings a C preprocessor, 34 MiB, for `xrdb`; the scanner brings Perl,
  48 MiB, through SANE's SNMP backend; the settings and the file manager's
  network places bring Samba's libraries, 25 MiB -- each a hard dependency;
- **the list of a read-only root's traps misses atomos's own**: every login
  but root's gets a `/tmp` of its own, empty (`pam_namespace`, the `memory`
  module), and a shell under GDM, which makes `/tmp/.X11-unix` itself there
  as GDM's account, refuses it as not writable; GDM's login screen never
  comes up. Each new `/tmp` given `.X11-unix` and `.ICE-unix`, root's and
  1777, by `pam_namespace`'s init script -- as systemd's `tmpfiles.d` gives
  the machine's own -- fixes it, and is the desktop module's first piece.

**How much memory a desktop machine needs:** a login screen holds 1.2 GiB,
a session with a handful of GNOME's own applications 1.7 GiB, each the 449
MiB root, which an atomos machine holds in memory, among it. **4 GiB is the
least for a desktop**, with room for files and a document; a browser comes
on top (V10, not measured here), so **8 GiB for a machine somebody works
at**.

## What is not measured here

The memory of list B's session -- it does not run -- and so what Xwayland
itself holds; a real graphics card's driver and its Mesa share, which
`drivers:` decides; a browser; anything over five minutes; the shader cache's
growth; the home on a pool. Each is the desktop module's to measure as it is
built.
