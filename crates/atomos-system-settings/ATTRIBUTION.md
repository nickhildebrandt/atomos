# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-control-center | git+https://gitlab.gnome.org/GNOME/gnome-control-center | 636312669359ad271317248032734f688c822da2 | 636312669359ad271317248032734f688c822da2 | GPL-2.0-or-later |

This crate, the Settings of the atomos Desktop, is a port of **GNOME
Settings** (gnome-control-center), as its `main` branch stands at version
**52.alpha**, commit **6363126** (2026-12-18), repository
<https://gitlab.gnome.org/GNOME/gnome-control-center>, to Rust. GNOME is
named here as the origin only; the product is "Settings" of the atomos
Desktop. `docs/desktop/ports/settings.md` says what the port keeps, what it
changes and why.

## Authors, as upstream lists them

- Upstream's about dialog (`shell/cc-application.c`) takes its developer
  from the metainfo, "The GNOME Project", and states its copyright as
  "© 1998 The GNOME Project".
- Copyright holders named in the headers of the files the port follows:
  Red Hat, Inc. (2010; `panels/power/cc-power-panel.c`), William Jon McCann
  (2008), Richard Hughes (2010-2015; the power and network panels), Intel,
  Inc. (2010; the date and time page, the keyboard panel), Kalev Lember
  (2013), Gotam Gorabh (2023), Thomas Bechtold (2012), Aleksander Morgado
  (2013), Endless, Inc. (2016).
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) names upstream's authors and copyright as
upstream's own dialog states them, its licence (GPL-2.0-or-later) and the
port's.

## Licence

GNOME Settings is licensed GPL-2.0-or-later (`COPYING`, `meson.build`, the
metainfo's `project_license`, the headers of its files). This crate is
GPL-3.0-or-later, as every port of the atomos Desktop is (decision 0103),
which upstream's licence allows; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.SystemSettings.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The icons carry no licence of their own in upstream's tree and are
therefore taken under upstream's GPL-2.0-or-later, and conveyed here under
GPL-3.0-or-later with the rest.

## What was taken

- **Code**: the shell -- the application and its command line
  (`shell/cc-application.c`), the window with its sidebar, search and
  navigation (`shell/cc-window.c`, `shell/cc-panel-list.c`) -- and the
  panels this slice carries, ported to Rust in `src/`; what decides without
  GIO or GTK -- the panels, their search and each page's content -- in the
  sibling crate `atomos-system-settings-model`, which carries its own
  `ATTRIBUTION.md`.
- **Interface definitions**: `shell/cc-window.blp`, rewritten as
  `data/ui/window.ui` for the kit's sidebar; the panels' pages drawn by one
  page, `data/ui/page.ui`, from the model's views, as their rows are.
- **Assets**: from `shell/style.css`, the rule the port's pages use, in
  `data/style.css`; the app icons `org.gnome.Settings.svg` and
  `org.gnome.Settings-symbolic.svg`, renamed for the port's application
  ID, under `data/icons/`; the panels' icons from `panels/*/icons/`, under
  their own names, in `data/resources/icons/`, compiled into
  `data/resources/settings.gresource` -- the Sound panel's speakers
  (`panels/sound/icons/audio-speaker-*.svg`, `audio-subwoofer.svg`) under
  the names upstream's `sound.gresource.xml` gives them, with
  `-symbolic`, among the actions, as upstream's resource places them.
- **Data**: the settings schema's `last-panel` key (the window's size and
  maximised state are the compositor's to keep, decision 0361, not
  upstream's `window-state`), the
  desktop entry and the AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's
  `po/` keeps by (context, msgid).

## What was left out

- Every panel this slice does not carry, and upstream's own ways of
  changing what the system configuration owns -- network profiles, the
  time zone map, input sources -- which the pages here show and do not
  write (decision 0217).
- Night Light, which the desktop does not have (the rulebook, R1.6):
  upstream's Displays description and keywords lose its words.
- The development profile, the search provider, the global shortcuts
  provider and the `--verbose` option; upstream's `launch-panel` action is
  the application's `app.show-panel` (decision 0262 point 5).
- Upstream's shortcuts dialog (`shell/shortcuts-dialog.blp`), whose place
  the kit's shortcuts dialog takes, its messages kept.
- The screenshots and the release history.
