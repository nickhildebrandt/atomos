# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-settings-daemon | git+https://gitlab.gnome.org/GNOME/gnome-settings-daemon | 8b867c53ec10c7a4765013b581fb3eaa70d21dc6 | 8b867c53ec10c7a4765013b581fb3eaa70d21dc6 | GPL-2.0-or-later |
| mutter | git+https://gitlab.gnome.org/GNOME/mutter | d90c6c67131da2da8c1871f9767b5f757b353ef3 | d90c6c67131da2da8c1871f9767b5f757b353ef3 | GPL-2.0-or-later |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the settings daemon of the atomos Desktop, ports the power
policy of **gnome-settings-daemon**'s power plugin (repository
<https://gitlab.gnome.org/GNOME/gnome-settings-daemon>, branch `main` at
commit `8b867c53`, 2026-12-18) to Rust, with the backlight's floor of
**Mutter** and the brightness steps of **GNOME Shell** (repositories
<https://gitlab.gnome.org/GNOME/mutter> and
<https://gitlab.gnome.org/GNOME/gnome-shell>, branch `main` as read on
2026-12-21). GNOME is named here as the origin only.

## Licence

gnome-settings-daemon, Mutter and GNOME Shell are licensed
GPL-2.0-or-later (`COPYING` and the header of every source file). This
crate is GPL-3.0-or-later, as every crate of the atomos Desktop that ports
GNOME is (decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

- gnome-settings-daemon `plugins/power/gsd-power-manager.c` (Copyright (C)
  2007 William Jon McCann; Copyright (C) 2011-2012, 2015 Richard Hughes;
  Copyright (C) 2011 Ritesh Khadgaray; Copyright (C) 2012-2013 Red Hat
  Inc.) -> `idle`, `state`, `notices`: the phases of an absence and their
  delays -- the dim at half the idle delay and never under ten seconds,
  the blank thirty seconds after the lock, a minute's dim without a lock,
  the suspend's warning at half its delay and thirty seconds from the dim,
  the panel shown fifteen seconds when mains is plugged in, no suspend in a
  virtual machine, the lid closed with sleep inhibited locking -- and the
  battery's notifications, their words, icons, urgency and timeouts.
- gnome-settings-daemon `plugins/power/gsd-power-constants.h` (Copyright
  (C) 2013 Red Hat Inc.) -> `idle`: the constants the delays are made of.
- gnome-settings-daemon `plugins/power/gpm-common.c` (Copyright (C)
  2005-2011 Richard Hughes) -> `backlight`, `logind`: a level as a share
  of the way from the floor to the top, rounded, and back; and the
  machine taken as virtual by systemd's `Virtualization`.
- gnome-settings-daemon
  `data/org.gnome.settings-daemon.plugins.power.gschema.xml.in` ->
  `idle::Timings::GNOME`: the defaults -- idle dim on, the idle
  brightness of 30 %, the suspend after fifteen minutes on mains and on
  battery.
- Mutter `src/backends/meta-backlight-sysfs.c` (Copyright (C) 2024 Red Hat)
  -> `backlight`: the backlight chosen by its type, firmware before
  platform before raw, and its floor, a hundredth of its range and at
  least one level, nought for a raw one of fewer than 99 levels.
- GNOME Shell `js/misc/brightnessManager.js` -> `backlight`, `state`:
  twenty steps, or the panel's levels where it has fewer; the dim's
  target, the idle brightness, never brighter than the panel is.

The idle delay of five minutes and the lock at that delay are
gsettings-desktop-schemas' defaults (`org.gnome.desktop.session`
`idle-delay`, `org.gnome.desktop.screensaver` `lock-delay`), read as
facts; no text of them is taken.

The perceptual brightness of a linear panel (CIE 1976 lightness), the
compositor's count over `ext-idle-notify-v1`, the battery read from the
power service, the D-Bus interface and the program around them are
atomos's own (decision 0215).
