# 0187 -- The firmware's logo through Debian's kernel, and the handover frame on the reference VM

**Date:** 2026-12-22
**Question:** Does the firmware's logo stay on the screen from power-on
until atomos's compositor takes it, on Debian 13's own kernel, and what
does it take? Where does the screen go black on the way? Does the
compositor's handover frame (decision 0269) take the screen with no black
picture between, and how long from the kernel's start?
**Answer:** **Debian's kernel wipes the logo 0.46 s after it starts; with
`fbcon=map:9` it keeps it, pixel for pixel, through the kernel and the
GPU driver's load; the screen goes black again only when the DRM device's
last open file is closed.** The atomos Desktop's QEMU test then sees the
logo held, to the pixel, until the compositor reveals the session from
its first frame, and no black picture but at the compositor's mode set,
which QEMU's standard VGA clears (0.13 to 0.30 s); on a virtio GPU,
which clears nothing, not one. The compositor's first frame comes 0.85
to 1.47 s after its process starts, EGL's creation within it, at 97 to
107 MiB proportional set size (the numbers below).

## Method

**The lab** (atomos-build2, 2026-12-22): Debian's own
`linux-image-6.12.122-1` and the matching `linux-source-6.12`, a guest of
KVM, q35, 2 processors, 1 GiB, OVMF (`OVMF_CODE_4M.fd` and a copy of its
variables), QEMU's standard VGA (Linux's `bochs-drm`), no display. The
initramfs held Debian's static busybox and `bochs-drm` with its
dependencies; its init said the BGRT's files on the serial line, loaded
`bochs-drm` after 4 s, held `/dev/dri/card0` open for 1 s and closed it.
QMP's `screendump` every 0.5 s from QEMU's start; for each picture the
share of pixels not black (a channel above 16), their bounding box, and
the pixels that differ from the first picture with the logo. Three
command lines:

- A: `console=ttyS0 console=tty0 quiet` (the words an image has today,
  as far as the screen is concerned);
- B: A and `loglevel=3 vt.global_cursor_default=0 fbcon=map:9`;
- C: B without `console=tty0`.

The configuration of Debian's kernel was read from `/boot/config-6.12.*`:
`# CONFIG_FRAMEBUFFER_CONSOLE_DEFERRED_TAKEOVER is not set`,
`# CONFIG_DRM_SIMPLEDRM is not set`, `CONFIG_FB_EFI=y`,
`CONFIG_FRAMEBUFFER_CONSOLE=y`, `CONFIG_DRM_FBDEV_EMULATION=y`,
`# CONFIG_DRM_PANIC is not set`, `CONFIG_CONSOLE_LOGLEVEL_QUIET=4`,
`# CONFIG_LOGO is not set`, `CONFIG_ACPI_BGRT=y`; the kernel image holds
no "Deferring console take-over" string and no `efifb` BGRT redraw.

**The desktop** (atomos-build3, 2026-12-22): the QEMU test
`a_desktop_machine_keeps_the_firmware_s_logo_until_its_session_fades_in_through_it`
-- the bounded fixture with a desktop session, under Secure Boot, KVM, 2
processors, 3 GiB, standard VGA, Mesa's softpipe -- reads the screen by
QMP as fast as QEMU answers, from just after the machine starts until
3 s after the compositor said it revealed the session; each picture is
judged as it is taken (black; the logo's cells unchanged; changed). Its
twin `on_a_gpu_that_keeps_its_buffer_the_handover_shows_no_black_picture_at_all`
does the same on `virtio-vga` (Linux's `virtio_gpu`; OVMF draws the
logo there too, and the kernel keeps it on `efifb`, as a probe of both
cards under OVMF with `fbcon=map:9` showed). Both then read, as the
person over SSH, the compositor's process start
(`/proc/<pid>/stat`, field 22, in the kernel's 100 ticks a second) and
its proportional set size (`/proc/<pid>/smaps_rollup`); the first then
kills the compositor each time systemd starts it again, until the
session's unit fails for good, and reads the consoles' unit and
`/sys/class/vtconsole`.

## Results

**The firmware.** OVMF publishes a BGRT (`ACPI: BGRT ... (v01 INTEL
EDK2)`): version 1, status 1, type 0, the TianoCore logo of 193x58
pixels at 543,371 on a screen of 1280x800 (`2 x 543 + 193 = 1279`:
centred), an image of 33,694 bytes, a 24-bit bitmap. Every file of
`/sys/firmware/acpi/bgrt` is `-r--r--r--` (`bgrt.c`: `__ATTR_RO`,
`BIN_ATTR_SIMPLE_RO`), so the compositor reads it as the person it runs
as. The logo first shows about 1.1 s after QEMU starts.

**A, Debian's line.** `[0.463302] Console: switching to colour frame
buffer device 160x50`: the framebuffer console takes `efifb` over 0.46 s
after the kernel starts and clears the screen. Every picture after is
black, with a blinking cursor of 16 pixels at the top left; at
`bochs-drm`'s load the console takes its framebuffer over too
(`fbcon: bochs-drmdrmfb (fb0) is primary device`), and the screen stays
black. The console's mode set at that load took 0.57 s.

**B and C, `fbcon=map:9`.** No `fbcon:` line; `/sys/class/vtconsole`
holds `vtcon0`, `(S) dummy device`, and no framebuffer console. Every
picture from the logo's first until the device's close differs from the
first by 0 pixels, and each from the one before by 0: through `efifb`'s
registration, `bochs-drm`'s load, and the second card0 was held open.
`bochs-drm`'s module chain loaded in 0.11 s against A's 0.67 s. With and
without `console=tty0` the screen is the same.

**The last close.** When the last open file of card0 is closed, the
screen is black within a picture (11,194 pixels differ from the logo's),
in B and C alike: `drm_lastclose` (`drm_file.c:389`) restores the fbdev
emulation's framebuffer (`drm_client_dev_restore`,
`drm_fbdev_ttm_client_restore`,
`drm_fb_helper_restore_fbdev_mode_unlocked`, a commit at
`drm_fb_helper.c:233`), with no check whether a console is bound; that
framebuffer is black. `drm_fb_helper_initial_config` itself commits no
mode; `bochs-drm`'s probe touches no register that blanks.

**The source** (`linux-source-6.12` 6.12.122-1): `fbcon.c:473` reads
`map:` into `con2fb_map_boot` for every console; `do_fb_registered`
(`fbcon.c:3112`) takes a framebuffer over only where a console maps to
its index, so framebuffer 9, which no driver registers, means none;
`fbcon_select_primary` (`fbcon.c:3062`) is skipped once the map is
overridden.

**The consoles mapped back** (atomos-build2, 2026-12-22, the lab's
setup with the kernel by `-kernel`, which OVMF shows the same logo for,
and B's line; a static program of the lab's own made the call). With
`fbcon=map:9`, `con2fb_map[]` holds -1 for every console
(`fb_console_init`, `fbcon.c:3515`; `map:` writes only the boot map), so
`FBIOPUT_CON2FBMAP` with console 1 and framebuffer 0, asked of
`/dev/fb0`, takes the takeover branch of `set_con2fb_map`
(`fbcon.c:898`): `do_fbcon_takeover(0)` maps every console to
framebuffer 0 and binds the framebuffer console. The call answered 0
with `efifb` as fb0, in 10 to 30 ms, and with `bochs-drm`'s framebuffer,
in 80 to 90 ms; the kernel said `Console: switching to colour frame
buffer device 160x50`, and `/sys/class/vtconsole` went from `vtcon0 (S)
dummy device` bound to `vtcon1 (M) frame buffer device` bound. The logo
stayed to the pixel until the call; the first picture after it showed
the lines written to `/dev/console` before the call -- the console's
own buffer, drawn -- and the lines written after it followed. Read every
25 ms, `efifb`'s screen went from the logo to the text in one picture;
`bochs-drm`'s showed the logo half erased, then black, then the text,
within 50 ms. A GPU driver loaded after the call takes the console back
to the dummy device, and its framebuffer is not taken over: the call is
made where the boot stops, after which nothing loads.

**The desktop on the reference VM** (atomos-build3 and atomos-build12,
2026-12-22, build VMs other lanes shared, so a second either way is the
machine's load). The firmware's logo is on the screen 1.5 to 2.7 s after
QEMU starts and stays, untouched in its cells, through systemd-boot, the
kernel and 115 to 151 pictures until the compositor's reveal; OVMF's own
line of text in a corner comes and goes beside it. The image's session
starts no client of the compositor's own until the shell is wired
(M22.166), so the compositor reveals from its first frame. From the
kernel's start, the last run of each card:

| | standard VGA (s) | virtio-vga (s) |
| --- | --- | --- |
| the compositor's process starts (`/proc/<pid>/stat`) | 7.55 | 9.25 |
| it serves and draws its first frame, the handover frame: the firmware's picture, to the pixel in the logo's cells | 8.40 | 10.72 |
| the reveal starts, from that first frame | 8.41 | 10.77 |
| the reveal: how long, in how many frames of the software rasteriser | 0.698, 3 | 0.544, 5 |
| black pictures between the logo and the session | 2, at the mode set | none |
| the compositor's proportional set size once revealed | 98,696 KiB | 107,350 KiB |

The reveal's row is the first passage's, 500 ms on `EASE_OUT_QUAD`; the
passage is the desktop's one fade since (decision 0257), 200 ms. With it
(2026-12-23, the block's last runs, on loaded build machines) the reveal
took 576 ms in 2 frames on the standard VGA and 209 to 269 ms in 3 or 4
frames on virtio-vga over four runs; a compositor asked to stop while in
front concealed over 694 and 1,015 ms in 2 frames -- the software
rasteriser drawing one frame of the whole screen, with the session's apps
open, in 0.69 to 1.02 s (decision 0294's stop bound).


**Which compositor the test's line is of (desktopafterclaims,
2026-12-26).** Where a claim at boot stops the workload and starts it again
(`layers:lower_layers_serve`, decision 0152), the person's session and its
compositor start a second time before the claims are told, and the test,
which reads the cost only once they are, reads it of the compositor that
serves then: started again, its libraries and caches warm from the first.
Its line names which it is -- "the boot's first, cold, as measurement 0187
records it", or "started again ...: warm, not measurement 0187's cold
start" -- and only the first is the quantity of the figures below.

Over the four runs that measured it, the compositor's first frame
came 0.85 to 1.47 s after its process started, its EGL display's and
context's creation, its renderer's shaders and the logo's read within it
-- not told apart, as nothing in the compositor stamps them yet -- at 97
to 107 MiB proportional set size; virtio-vga showed no black picture in
three runs, the reveal in 5 to 11 frames. The first runs, before the
compositor revealed from its first frame where it awaits no client,
held the screen covered for the 3 s deadline: revealed at 13.47 s from
the kernel's start, 3.2 s after the first frame at 10.24 s -- the time
this fix took out of every start.

The compositor reads the BGRT as 193x58 at 543,371, as the lab did, and
`desktop:screen/console` holds on the machine. GNOME 48 takes 1.29 s
from GDM's start to its greeter and 1.13 s from Enter to the session's
first frame on the reference VM (the desktop-quality research,
startup-power §3) -- what atomos's greeter and its login take waits for
them (M22.16, M22.17). The kernel's start to the first frame, 8.4 to
10.7 s against GNOME's 5.64 s to its greeter, is not the compositor's:
the most of it passes before systemd starts the session, through this
fixture's Secure Boot, the vault, the verified root and the test
daemon's claims.

**A session that cannot start.** Its compositor killed each time systemd
started it again, the session's unit failed for good once its restarts
passed systemd's start limit; its `OnFailure=` started
`atomos-consoles.service`, which ended with status 0, and
`/sys/class/vtconsole/vtcon1` then read `1 (M) frame buffer device`:
the consoles on the screen, not the logo. The first try failed two ways
that the test caught: the unit ran `atomos-init` as the first process of
its own PID namespace, which took it for the machine's init and was
killed by its system-call filter at `mount` (seccomp, `syscall=165`) --
the program's role is now asked of its word, not its process number --,
and with `Restart=always` systemd started the unit at every crash the
restart answers; the session now restarts without passing the failed
state (`RestartMode=direct`).

**The serial line is no clock for the screen.** One virtio-vga run
(2026-12-23) failed the test's oracle with two pictures of the session
coming through, taken before the compositor's line of a reveal from its
first frame was read. The compositor wrote that line, and its serving
line, before it drew a frame; the journal stamped it at 14.725 s from
the kernel's start and the line of the reveal's end, said 531 ms later,
at 14.766 s: the journal read the compositor's lines in a batch and
passed them on to the console half a second and more after they were
written, the handover frame already on the screen before even the
serving line came. The oracle now judges the logo by the pictures alone
where the compositor reveals from its first frame: a reveal never comes
back to the untouched logo, so a change to it that the untouched logo
follows is a change before the reveal.

**The mode set.** The first runs saw the handover frame, then black for
1.7 s, then the handover frame again. `bochs-drm` sets the mode by
turning the VBE display off and on (`bochs_hw_setmode`), and QEMU clears
the first screen of video memory whenever the display is turned on
(`hw/display/vga.c`, `VBE_DISPI_INDEX_ENABLE` without
`VBE_DISPI_NOCLEARMEM`): the frame that set the mode lay there and was
cleared, and the screen stayed black until the next frame was drawn.
The compositor now draws the frame that set the mode again at once and
flips to it: black for 0.13 to 0.30 s, one or two pictures, in the three
runs since -- what the next frame takes to draw. Only the kernel's
driver can end it; a GPU that keeps a buffer through a mode set, as
every real one does, shows none.

## What follows

- A desktop machine's kernel line carries `fbcon=map:9` (decision 0269),
  and the claim `desktop:screen/console` asks the kernel.
- The device must never be closed by its last holder while the screen is
  to keep a picture: the next compositor opens it before the last closes
  it (decision 0269, point 5), and the end of a machine shows the
  kernel's black framebuffer for its last moment until the device is held
  to power-off.
- `bochs-drm` should turn the display on with `VBE_DISPI_NOCLEARMEM`:
  a mode set has no business changing a buffer's contents. An upstream
  report is the proper end of the black at the mode set on QEMU's
  standard VGA.
- Not measured here: a laptop's i915 or amdgpu (real hardware is stage
  3's); EGL's creation apart from the rest of the compositor's start; the
  kernel's own trace of every flip, held to the compositor's record of
  each frame (the recorder in test images, M22.101, and the frame
  records, M22.6); the shader cache's first compile per account; the
  greeter and the password to the desktop, which wait for the greeter.
