# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-settings-daemon | git+https://gitlab.gnome.org/GNOME/gnome-settings-daemon | 8b867c53ec10c7a4765013b581fb3eaa70d21dc6 | 8b867c53ec10c7a4765013b581fb3eaa70d21dc6 | GPL-2.0-or-later |
| mutter | git+https://gitlab.gnome.org/GNOME/mutter | d90c6c67131da2da8c1871f9767b5f757b353ef3 | d90c6c67131da2da8c1871f9767b5f757b353ef3 | GPL-2.0-or-later |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the settings daemon of the atomos Desktop, ports the power
policy of **gnome-settings-daemon**'s power plugin (repository
<https://gitlab.gnome.org/GNOME/gnome-settings-daemon>) to Rust, with the
backlight's floor of **Mutter** and the brightness steps and the volume
slider's requests of **GNOME Shell** (repositories
<https://gitlab.gnome.org/GNOME/mutter> and
<https://gitlab.gnome.org/GNOME/gnome-shell>); decision 0215 says why and
how. GNOME is named here as the origin only.

## Licence

gnome-settings-daemon, Mutter and GNOME Shell are licensed
GPL-2.0-or-later (`COPYING` and the header of every source file). This
crate is GPL-3.0-or-later, as every crate of the atomos Desktop that ports
GNOME is (decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Copyright

- gnome-settings-daemon `plugins/power/gsd-power-manager.c`: Copyright (C)
  2007 William Jon McCann; Copyright (C) 2011-2012, 2015 Richard Hughes;
  Copyright (C) 2011 Ritesh Khadgaray; Copyright (C) 2012-2013 Red Hat
  Inc.
- gnome-settings-daemon `plugins/power/gsd-power-constants.h`: Copyright
  (C) 2013 Red Hat Inc.
- gnome-settings-daemon `plugins/power/gpm-common.c`: Copyright (C)
  2005-2011 Richard Hughes.
- Mutter `src/backends/meta-backlight-sysfs.c`: Copyright (C) 2024 Red Hat.

### Facts read, not taken

The idle delay of five minutes and the lock at that delay are
gsettings-desktop-schemas' defaults (`org.gnome.desktop.session`
`idle-delay`, `org.gnome.desktop.screensaver` `lock-delay`), read as
facts; no text of them is taken.

## What atomos changed

The daemon is one process without GLib, speaking D-Bus through
`atomos-dbus` and waiting on everything it listens to in one `poll(2)`
(decision 0215). The person's absence is the compositor's count over the
standard `ext-idle-notify-v1`, not Mutter's `IdleMonitor`; the battery is
read from atomos's power service, not from UPower; the panel is set
through logind's `SetBrightness`; and the D-Bus interface
(`de.ts13.atomos.SettingsDaemon`) and the program around them are
atomos's own.

The policy keeps GNOME's numbers, and departs from it where the person
gains: on a panel whose scale the kernel says is linear, a percent is a
step of CIE 1976 lightness, so that every step looks the same; the lock
is never off, its delay one to fifteen minutes (decision 0340); an
inhibitor's end starts the count again rather than ending it; the lid
closed, the machine not docked, locks the session at once; and the low
battery's notice is the one notification at 20 % and says the power
saver is on.

Beside the power, the daemon hosts Bluetooth for Settings and the shell
(decision 0226) and is the session's one client of the sound server for
the desktop's parts that are no app, serving its volumes on the session
bus (decision 0241), where gnome-shell's volume slider spoke to the sound
server itself.

## Not taken

None.

## Files

- own -> `src/backlight.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- `gnome-settings-daemon:plugins/power/gpm-common.c` -> `src/backlight.rs` -- a level as a share of the way from the floor to the top, rounded, and back; on a linear panel a share of lightness instead: decision 0215, steps the eye sees as equal
- `mutter:src/backends/meta-backlight-sysfs.c` -> `src/backlight.rs` -- the backlight chosen by its type, firmware before platform before raw, among equals by name, and its floor; read from sysfs without GLib: decision 0215
- `gnome-shell:js/misc/brightnessManager.js` -> `src/backlight.rs` -- twenty steps, or the panel's levels where it has fewer, a step that would leave the level moving it by one; served by the daemon to the shell: decision 0215
- own -> `src/bluetooth.rs` -- BlueZ hosted for Settings and the shell over Varlink (decision 0226)
- own -> `src/command_line.rs`
- own -> `src/idle.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- `gnome-settings-daemon:plugins/power/gsd-power-manager.c` -> `src/idle.rs` -- `idle_configure`'s phases and their delays; the lock never off, its delay bounded, and an inhibitor's end starting the count again: decisions 0215 and 0340
- `gnome-settings-daemon:plugins/power/gsd-power-constants.h` -> `src/idle.rs` -- the constants the delays are made of, as Rust constants, their values unchanged: decision 0215 keeps GNOME's numbers
- `gnome-settings-daemon:data/org.gnome.settings-daemon.plugins.power.gschema.xml.in` -> `src/idle.rs` -- the power keys' defaults as `idle::Timings::GNOME`, a value of the program, not a GSettings schema: the daemon links no GLib (decision 0215)
- own -> `src/idling.rs` -- the compositor's `ext-idle-notify-v1` in place of Mutter's `IdleMonitor` (decision 0215)
- own -> `src/interface.rs` -- the daemon's own interface on the session bus (decision 0215)
- own -> `src/journal.rs`
- own -> `src/lib.rs`
- `gnome-settings-daemon:plugins/power/gpm-common.c` -> `src/logind.rs` -- the machine taken as virtual by systemd's `Virtualization`, a container's word too; asked over `atomos-dbus` among the daemon's other calls to logind: decision 0215, no GLib
- own -> `src/main.rs`
- `gnome-settings-daemon:plugins/power/gsd-power-manager.c` -> `src/notices.rs` -- the battery's and the suspend's notifications, their words, icons, urgencies and timeouts; the low battery's the one notice at 20 %, saying the power saver is on: decision 0215, one notification, not two
- `gnome-settings-daemon:plugins/power/gsd-power-manager.c` -> `src/power.rs` -- the battery's warning levels as `engine_device_warning_changed_cb` shows them; read from atomos's power service instead of UPower: decisions 0202 and 0215
- own -> `src/program.rs` -- the connections and the one `poll(2)` loop (decision 0215)
- own -> `src/sound/connection.rs` -- the sound server's socket in the daemon's one wait (decision 0241)
- `gnome-shell:js/ui/status/volume.js` -> `src/sound/mod.rs` -- what a slider and the icon ask of the sound server (`_sliderChanged`, `UNMUTE_DEFAULT_VOLUME`, `_findHeadphones`, `_maybeShowInput`); done by the daemon, not the shell: decision 0241, one client of the sound server in the session
- own -> `src/sound/object.rs` -- the daemon's sound interface on the session bus (decision 0241)
- own -> `src/sound/session.rs` -- the `PulseAudio` protocol without a socket (decision 0241)
- `gnome-settings-daemon:plugins/power/gsd-power-manager.c` -> `src/state.rs` -- what each event does (`set_temporary_unidle_on_ac`, the lid's `do_lid_closed_action` and `suspend_on_lid_close`); the lid closed locks at once, whatever logind does next: decision 0215
- `gnome-shell:js/misc/brightnessManager.js` -> `src/state.rs` -- the dim's target, the idle brightness, never brighter than the panel is; the level read again before each use: decision 0215
