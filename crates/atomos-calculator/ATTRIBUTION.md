# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-calculator | git+https://gitlab.gnome.org/GNOME/gnome-calculator | 51.1 | 51.1 | GPL-3.0-or-later |

This crate, the Calculator of the atomos Desktop, is a port of
**GNOME Calculator 51.1** (<https://apps.gnome.org/Calculator/>, repository
<https://gitlab.gnome.org/GNOME/gnome-calculator>) to Rust. GNOME is named
here as the origin only; the product is "Calculator" of the atomos Desktop.

## Authors, as upstream lists them

- Developers (the about dialog, `src/gnome-calculator.vala`): Robert Roth,
  Robert Ancell, Klaus Niederkrüger, Robin Sonefors, Rich Burridge.
- Documenters (the same dialog): Sun Microsystems.
- Copyright holders named in the headers of `src/*.vala`: Sun Microsystems,
  Inc. (1987-2008), Robert Ancell (2008-2012), Rich Burridge (2009), Garima
  Joshi (2013), ELITA ASTRID ANGELINA LOBO (2014), Robert Roth (2021).
- The AppStream metainfo: Michael Catanzaro and contributors (2013, 2016).
- The application icon: the GNOME Design Team, as the metadata of upstream's
  icon source drawing (`data/org.gnome.Calculator.Source.svg`) names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog states the whole as "© 1986–2026 The Calculator authors".

## Licence

GNOME Calculator is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
Upstream gives the reason in its about dialog: it links MPFR and MPC, which
are LGPL-3.0-or-later, so it cannot be conveyed under GPL-2.0. This crate is
GPL-3.0-or-later accordingly; the text is in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Calculator.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The two app icons carry no licence of their own in upstream's tree and are
therefore taken under the project's GPL-3.0-or-later. The Inkscape source
they were exported from, which this crate does not take, carries the
Adwaita Icon Template's metadata naming CC-BY-SA-4.0.

## What was taken

- **Code**: the application in `src/*.vala` -- the window, the button
  panels, the dialogs, the preferences, the popovers, the history, the
  converter, the display and the command line -- ported to Rust in `src/`.
- **Interface definitions**: `src/ui/*.blp`, converted once to GtkBuilder
  XML in `data/ui/`; the history's, `history-view.blp` and
  `history-entry.blp`, were written anew for the history pane that
  replaced the tape.
- **Assets**: the stylesheet `src/ui/style.css` as `data/style.css`, but
  for its high-contrast media queries; the
  app icons `org.gnome.Calculator.svg` and `org.gnome.Calculator-symbolic.svg`
  under `data/icons/`.
- **Data**: the settings schema, the desktop entry and the AppStream
  metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

The engine, upstream's `lib/`, is ported in the sibling crate
`atomos-calculator-model`, which carries its own `ATTRIBUTION.md`.

## What was left out

- Currency conversion: `lib/currency*`, the rate providers, the currency
  interface and its settings keys.
- The GNOME Shell search provider (`search-provider/`).
- The GCalc library (`gcalc/`) and `gci`.
- The high-contrast rules of `src/ui/style.css`, written there as media
  queries: atomos offers no high-contrast style (the owner, 2026-12-26,
  D-20261226-1638).
- `gcalccmd`, the interactive prompt; `--solve` remains.
- The Mallard help pages (`help/`).
- The screenshots, the release history and the Devel icon.
