# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-text-editor | git+https://gitlab.gnome.org/GNOME/gnome-text-editor | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the Text Editor of the atomos Desktop, is a port of **GNOME
Text Editor 51.0** (<https://apps.gnome.org/TextEditor/>, repository
<https://gitlab.gnome.org/GNOME/gnome-text-editor>) to Rust. GNOME is named
here as the origin only; the product is "Text Editor" of the atomos Desktop.

## Authors, as upstream lists them

- Developers (the about dialog, `src/editor-application-actions.c`):
  Christian Hergert, Christopher Davis, Günther Wagner, Lukáš Tyrychtr,
  Matthias Clasen, Michael Catanzaro, Nick Richards, scootergrisen,
  vanadiae.
- Designers (the same dialog): Allan Day, Jakub Steiner, Tobias Bernard.
- Documenters (the same dialog): Anders Jonsson, Christian Hergert, Günther
  Wagner.
- Copyright holders named in the headers of the `src/*.c` ported here:
  Christian Hergert (2010-2025), Paolo Borelli (2015, the printing) and
  Sébastien Wilmet (2014, 2016, the word boundaries of
  `src/editor-source-iter.c`).
- The printing style scheme: Christian Hergert (2022), as its header
  names him.
- The AppStream metainfo: the GNOME Project, as its `<developer>` names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog states the whole as upstream does: "© 2020–2025 Christian
Hergert, et al.".

## Licence

GNOME Text Editor is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later accordingly; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

`src/editor-source-iter.c`, whose word boundaries `source_view` ports, is
licensed LGPL-2.1-or-later, which lets a port carry it under the GPL
(LGPL-2.1 section 3).

Files under another licence than the crate's:

- `data/resources/styles/printing.xml`, and its compiled copy in
  `data/resources/text-editor.gresource`: LGPL-2.1-or-later, as its header
  says (`LICENSES/LGPL-2.1-or-later.txt`). The e-mail address of its copyright
  line is left out; the name and year are kept.
- `data/de.ts13.atomos.TextEditor.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The two app icons carry no licence of their own in upstream's tree and are
therefore taken under the project's GPL-3.0-or-later.

## What was taken

- **Code**: the application in `src/*.c` -- the window, the pages, the
  document, the session, the search bar, the open popover, the properties,
  the dialogs, the preferences, the printing, the status bar, the position
  label and the map -- ported to Rust in
  `src/`. What needs no toolkit is ported in the sibling crate
  `atomos-text-editor-model`, which carries its own `ATTRIBUTION.md`.
- **Interface definitions**: `src/*.ui`, as GtkBuilder XML in `data/ui/`.
- **Assets**: the stylesheet `src/style.css` with the dialogs' and the
  view's rules as `data/style.css`; the printing scheme of `src/styles/`
  in `data/resources/styles/`, compiled into the program's resource; the
  app icons `org.gnome.TextEditor.svg` and
  `org.gnome.TextEditor-symbolic.svg` under `data/icons/`.
- **Data**: the settings schema, the desktop entry and the AppStream
  metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## What was left out

- Spell checking, for now: libspelling, which has no Rust binding yet.
- The Mallard help pages (`help/`): `app.help` opens atomos's manual.
- The style selector (`src/editor-theme-selector.c`), the recolouring of
  the window (`src/editor-recoloring.c`), the Builder and Peninsula style
  schemes and the stylesheet's high contrast and scheme rules: no app of
  the atomos Desktop sets its own colours; the page follows the desktop
  in GtkSourceView's own schemes.
- The tab menu's Move Left and Move Right.
- The diagnostic data of the about dialog, which held the user's name.
- The GVfs metadata of documents, replaced by the session file.
- The frame-clock animation engine (`src/editor-animation.c`,
  `src/editor-frame-source.c`): libadwaita's animations instead.
- `src/editor-file-manager.c` and `src/editor-fullscreen-box.c`: the
  desktop kit's `file_manager` opens a file's folder in the app that opens
  folders (the file not yet marked in it), and libadwaita's
  `AdwToolbarView` reveals the bars of a full-screen window.
- The four action icons of `data/icons/hicolor/scalable/actions/`: the
  Adwaita icon theme's own are used.
- The macOS and Windows code, the Devel icon, the screenshots and the
  release history.
