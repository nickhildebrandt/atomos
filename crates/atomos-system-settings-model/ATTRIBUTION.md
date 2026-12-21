# Attribution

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
(2013) and Endless, Inc. (2016).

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

The messages are upstream's words, kept by context and identifier so that
upstream's translations apply; the port's own are listed with their reason
in `crates/atomos-system-settings/po/untranslated.tsv`.
