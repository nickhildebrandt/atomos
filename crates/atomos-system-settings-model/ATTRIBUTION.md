# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-control-center | git+https://gitlab.gnome.org/GNOME/gnome-control-center | 636312669359ad271317248032734f688c822da2 | 636312669359ad271317248032734f688c822da2 | GPL-2.0-or-later |

This crate, the model of the Settings of the atomos Desktop, is a port of
parts of **GNOME Settings** (gnome-control-center), as its `main` branch
stands at version **52.alpha**, commit **6363126** (2026-12-18), repository
<https://gitlab.gnome.org/GNOME/gnome-control-center>.
`docs/desktop/ports/settings.md` says what the port keeps and changes.
GNOME is named here as the origin only.

## Licence

GNOME Settings is licensed GPL-2.0-or-later (`COPYING`, `meson.build`, the
metainfo's `project_license`, the headers of its files). This crate is
GPL-3.0-or-later, as every port of the atomos Desktop is (decision 0103),
which upstream's licence allows; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## Authors

As upstream's about dialog names them: The GNOME Project, "© 1998". The
headers of the files ported name Red Hat, Inc. (2010), William Jon McCann
(2008), Richard Hughes (2010-2015), Intel, Inc. (2010), Kalev Lember
(2013), Gotam Gorabh (2023), Thomas Bechtold (2012), Aleksander Morgado
(2013), Endless, Inc. (2016) and Georges Basile Stavracas Neto (2019).

## What was ported, file by file

- The panels' desktop entries (`panels/*/gnome-*-panel.desktop.in`) and
  `shell/cc-panel-loader.c` -> `panel`: each panel's identifier, name,
  description, keywords, icon and category; the search of
  `shell/cc-panel-list.c` and `shell/cc-shell-model.c` -- every word of the
  query matched against a panel's name, description and keywords, folded
  and without accents.
- `panels/power/cc-power-panel.c`, `cc-battery-row.c` and
  `cc-power-profile-row.c` -> `power`: the battery's level and state, the
  power modes in upstream's order with their descriptions, and the notices
  of a degraded or held mode, made of the atomos power service's state in
  place of UPower's and power-profiles-daemon's.
- `panels/network/net-device-ethernet.c` and `panel-common.c` ->
  `network`: a wired network's row, its state and its addresses, made of
  the atomos Network Manager's models in place of NetworkManager's.
- `panels/system/datetime/cc-datetime-page.c` -> `datetime`: the date and
  time row, its two formats, the time zone row and the time format.
- `panels/keyboard/cc-input-list-box.c` -> `keyboard`: the input sources
  as XKB's list names them.
- `panels/system/cc-system-panel.c` and `about/cc-about-page.c` ->
  `system`: System's rows leading to its pages, and About's software
  information.
- `panels/sound/cc-sound-panel.c`, `cc-device-combo-row.c` and
  `cc-volume-slider.c` -> `sound`: the output and input groups, each its
  device and its volume, and upstream's words for a direction without
  devices; and for the rest of the page (roadmap M22.137)
  `cc-profile-combo-row.c` (the profiles of a device's card),
  `cc-balance-slider.c`, `cc-fade-slider.c` and `cc-subwoofer-slider.c`
  (the sliders and their ranges), `cc-level-bar.c` (the meters' key and
  smoothing), `cc-output-test-wheel.c` and `cc-speaker-test-button.c` (the
  speakers a test offers, their places and icons), and
  `cc-volume-levels-page.c` and `cc-stream-row.c` (the applications'
  volumes, upstream's filter of its own and pavucontrol's streams). The
  speakers' names are libpulse's (`pa_channel_position_to_pretty_string`),
  listed as the port's words since their catalogues are not upstream's;
  the test's pink noise is the port's own, Paul Kellet's published
  economy filter of white noise.
- `panels/system/users/cc-user-page.c` -> `users`: the person's name and
  picture.
- `panels/bluetooth/cc-bluetooth-panel.c` -> `bluetooth`: the radio's
  switch, upstream's words for no adapter and for the radio off, and the
  devices' group, made of the settings daemon's `de.ts13.atomos.Bluetooth` in
  place of gnome-bluetooth's client of BlueZ; the devices' rows and their
  states follow gnome-bluetooth's `bluetooth-settings-widget.c`, whose
  words are listed as the port's, since their catalogues are not
  upstream's.
- `panels/background/cc-background-panel.c` and `.blp`,
  `cc-background-chooser.c`, `bg-recent-source.c` and
  `gnome-background-panel.desktop.in` -> `appearance` and the panel's
  texts: the style's two choices and the `color-scheme` they write,
  the background picture's keys, the person's pictures newest first and
  their removal taken back by the toast's button; without the accent
  colours, and with the departures `docs/desktop/ports/settings.md`
  names (11.8).
- The clock's synchronisation in `datetime` stands where upstream's
  "Automatic Date & Time" switch of `cc-datetime-page.c` stood, its words
  kept; the layouts' names in `keyboard` are looked up in xkeyboard-config's
  catalogues, as libgnome-desktop's `gnome-xkb-info.c` looks them up.

The `PulseAudio` native protocol the Sound page speaks is the crate
`atomos-pulseaudio`'s (decision 0241), which ports no code and names the
sources its wire format was read from.

The messages are upstream's words, kept by context and identifier so that
upstream's translations apply; the port's own are listed with their reason
in `crates/atomos-system-settings/po/untranslated.tsv`.
