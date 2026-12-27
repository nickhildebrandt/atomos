# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the Clocks of the atomos Desktop, is a port of **GNOME Clocks
51.0** (<https://apps.gnome.org/Clocks/>, repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>, tag `51.0`) to Rust. GNOME is
named here as the origin only; the product is "Clocks" of the atomos
Desktop.

## Authors, as upstream lists them

- Developers (the about dialog, `src/window.vala`, and `AUTHORS.md`, which
  names the same people as having designed and implemented gnome-clocks):
  Alex Anthony, Paolo Borelli, Allan Day, Piotr Drąg, Emily Gonyer, Evgeny
  Bobkin, Maël Lavault, Seif Lotfy, William Jon McCann, Eslam Mostafa,
  Bastien Nocera, Volker Sobek, Jakub Steiner, Bilal Elmoussaoui, Zander
  Brown.
- Copyright, as the about dialog states it: © 2011 Collabora Ltd.;
  © 2012-2013 Collabora Ltd., Seif Lotfy, Emily Gonyer, Eslam Mostafa, Paolo
  Borelli, Volker Sobek; © 2019-2020 Bilal Elmoussaoui & Zander Brown et al.
- Copyright holders named in the headers of `src/*.vala` and `src/*.c`:
  Paolo Borelli (2013, 2014), Evgeny Bobkin (2013), Bilal Elmoussaoui
  (2020), Zander Brown (2020), Matyáš Hronek (2020), Adrien Plazas (2025),
  and Manuel Genovés (2020, `src/twilight.c`, ported to C by Zander Brown).
- The app icon: the GNOME Design Team, as its metadata names it. The
  symbolic app icon and the seven in-window icons name no author; they are
  upstream's.
- The sounds: their authors, listed under [Sounds](#sounds).
- The translations: the translators named in the header of each upstream
  `po/*.po`.

`AUTHORS.md` also credits a "daytime" photograph by "lohengrin_net"
(CC BY 2.0); 51.0's tree no longer carries it, and this crate takes nothing
of it.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md`, `meson.build`'s
`license`, the headers of `src/*`: "either version 2 of the License, or (at
your option) any later version"); its about dialog says GPL 2.0.
`src/twilight.c` alone says `GPL-3.0-or-later`. This crate takes all of it
under **GPL-3.0-or-later**, as the "or later" of upstream's licence allows,
and as decision 0103 requires of every crate that ports GNOME; the text is
in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Clocks.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- The alarm sounds and the timer's sound under `data/resources/sounds/`, and
  `data/resources/clocks.gresource` in so far as it holds them: each under
  its own licence, below.

Upstream's tree declares no licence for its icons beyond the project's
(`CREDITS` lists sounds only), and they are taken under the project's
licence, as the Calculator's are. The scalable app icon,
`data/icons/hicolor/scalable/apps/de.ts13.atomos.Clocks.svg`, keeps the
embedded metadata of the Adwaita Icon Template it was drawn from, which
names the GNOME Design Team and CC-BY-SA-4.0. Read as that licence, the
icon is shared on its terms, its attribution kept in the file and here, and
an adaptation of it may be licensed GPLv3, with which Creative Commons
declared CC BY-SA 4.0 one-way compatible (8 October 2015). The symbolic app icon's metadata names the
Gnome Symbolic Icon Theme and no licence; the seven in-window icons carry
no metadata.

## Sounds

The 22 alarm sounds and the timer's sound, as upstream's
`data/sounds/CREDITS` lists them; the alarms' own Vorbis comments say the
same. The alarm sounds are upstream's FLAC files encoded to Ogg Vorbis with
`oggenc --serial 0`, the command upstream's build runs
(`data/resources/make-sounds.sh`): a change of format alone, which CC BY 4.0
(section 2(a)(4)) and CC BY 3.0 (section 3) allow without making an adapted
work. `complete.oga` is upstream's file as it is.

| Sound | Author | Source | Licence |
|---|---|---|---|
| `beep-beep` | Tim/corsica_s | <https://freesound.org/s/67091> | CC-BY-4.0 |
| `bird` | unfa | <https://freesound.org/s/186024/> | CC0-1.0 |
| `bonfire` | Jordan Daniel Mills | <https://freesound.org/s/108803/> | CC0-1.0 |
| `boudoir` | skylar.mianlind | <https://freesound.org/s/649404/> | CC-BY-4.0 |
| `bouncing` | Berivan Kilavuz | <https://freesound.org/s/262995/> | CC0-1.0 |
| `cautious-steps` | ImATaco | <https://freesound.org/s/709041/> | CC-BY-4.0 |
| `chirping` | djfroyd | <https://freesound.org/s/366490/> | CC-BY-3.0 |
| `class-act` | knzz.io | <https://freesound.org/s/784519/> | CC-BY-4.0 |
| `crossing-bell` | WeenyBeany | <https://freesound.org/s/737301/> | CC-BY-4.0 |
| `daydreaming` | MarcosPurziani | <https://freesound.org/s/537172/> | CC0-1.0 |
| `digitone` | Jakub Steiner | upstream's own | see below |
| `enchanting` | jerry.berumen | <https://freesound.org/s/762108/> | CC-BY-4.0 |
| `glass-bell` | zozu | <https://freesound.org/s/100358/> | CC0-1.0 |
| `guitar` | Valentin Sosnitskiy | <https://freesound.org/s/568315/> | CC-BY-4.0 |
| `jolly` | Jerry Berumen | <https://freesound.org/s/762117/> | CC-BY-4.0 |
| `mystery` | PhonosUPF | <https://freesound.org/s/488154/> | CC0-1.0 |
| `ping-ping` | Mattias "Mattix" Lahoud | <https://freesound.org/s/445058/> | CC0-1.0 |
| `school-bell` | melokacool | <https://freesound.org/s/613690/> | CC0-1.0 |
| `sonar` | assembly.diskette | <https://freesound.org/s/696022/> | CC0-1.0 |
| `sparkling` | nlux | <https://freesound.org/s/622773/> | CC-BY-4.0 |
| `tingling` | beckmen | <https://freesound.org/s/705172/> | CC0-1.0 |
| `toys` | Thirsk | <https://freesound.org/s/120968/> | CC-BY-3.0 |
| `complete` (the timer) | Dr. Richard Boulanger et al | <http://www.archive.org/details/Berklee44v11> | CC-BY-3.0 |

`digitone` is the one sound `CREDITS` gives no source or licence for: its
author is one of upstream's developers, and it is taken as part of the
program, under the program's licence. The licence texts are in
`LICENSES/CC-BY-3.0.txt`, `LICENSES/CC-BY-4.0.txt` and
`LICENSES/CC0-1.0.txt`.

## What was taken

- **Code**: the application in `src/*.vala` and `src/cutils.c` -- the
  window, the world clocks, the alarms, the stopwatch, the timers, the sound
  chooser, the dialogs and the command line -- ported to Rust in `src/`.
- **Interface definitions**: `data/ui/*.ui`, kept as GtkBuilder XML in
  `data/ui/`; `header-bar.ui` folded into the window's.
- **Assets**: the stylesheet `data/css/gnome-clocks.css` as `data/style.css`,
  without the `.hidden` class (only the automatic location used it); the
  app icons `org.gnome.clocks.svg` and `org.gnome.clocks-symbolic.svg` under
  `data/icons/`; the seven in-window icons of `data/gtk/icons/` and the
  sounds of `data/sounds/` under `data/resources/`, compiled into
  `data/resources/clocks.gresource` (decision 0109).
- **Data**: the settings schema, the desktop entry and the AppStream
  metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

The engine -- the clock text, the time differences, the weekdays, the
alarm, timer and stopwatch state machines and the settings records -- is
ported in the sibling crate `atomos-clocks-model`, which carries its own
`ATTRIBUTION.md`. The table of places the world clocks are chosen from,
taken from libgweather's `Locations.xml`, its search and the sunrise and
sunset are in `atomos-places`, which the Weather reads too and which
carries its own as well.

## What was left out

- The automatic "current location" clock: `src/geocoding.vala`, GeoClue,
  geocode-glib and the `geolocation` settings key (no location service on
  the atomos Desktop).
- The GNOME Shell search provider (`src/search-provider.vala`,
  `data/org.gnome.clocks.search-provider.ini.in`) and the Shell's world
  clocks interface (`src/world-shell-world-clocks.vala`), with the
  `app.add-location` action and the D-Bus service file
  (`data/org.gnome.clocks.service.in`).
- The Settings portal for the clock format; `gnome-desktop`'s wall clock;
  ICU.
- `src/twilight.c`'s sunrise equation, replaced by the sun's elevation.
- The high-contrast rule of `data/css/gnome-clocks.css` (its
  `@media (prefers-contrast: more)`, a bold time): atomos offers no
  high-contrast style (the owner, 2026-12-26, D-20261226-1638).
- The shortcuts dialog (`data/ui/shortcuts-dialog.ui`), replaced by the
  atomos Desktop's own.
- The empty `data/sounds/silent`: silence needs no file.
- The Mallard help pages (`help/`).
- The Devel profile and its icon (`org.gnome.clocksDevel.svg`), the icon
  source drawing (`data/org.gnome.Clocks.Source.svg`), the screenshots
  (`data/appdata/`), the release history, the Flatpak manifests
  (`build-aux/`) and `gnome-clocks.doap`.
