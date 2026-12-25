# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| file-roller | git+https://gitlab.gnome.org/GNOME/file-roller | 44.8 | 44.8 | GPL-2.0-or-later |

This crate, the Archive Manager of the atomos Desktop, is a port of
**File Roller 44.8** (<https://apps.gnome.org/FileRoller/>, repository
<https://gitlab.gnome.org/GNOME/file-roller>) to Rust. GNOME is named here
as the origin only; the product is "Archive Manager" of the atomos Desktop.

## Authors, as upstream lists them

- Developer (the about dialog, `src/fr-application-menu.c`): Paolo
  Bacchilega; the contributors `AUTHORS` names.
- Documenters (the same dialog): Alexander Kirillov, Breda McColgan.
- Copyright holder named in the headers of `src/*.c` and `src/*.h`: the Free
  Software Foundation, Inc. (2001-2023); the about dialog states the whole
  as "© 2001–2023 Free Software Foundation, Inc.".
- The AppStream metainfo: Richard Hughes and Paolo Bacchilega (2014).
- The application icons: the GNOME Design Team, as the metadata of both
  icons names it.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

## Licence

File Roller is licensed GPL-2.0-or-later (`COPYING`, `meson.build`). This
crate takes it under the GPL's "or any later version" as GPL-3.0-or-later,
the licence of every crate of the atomos Desktop (decision 0103); the text
is in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.ArchiveManager.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `data/icons/hicolor/scalable/apps/de.ts13.atomos.ArchiveManager.svg` and
  `data/icons/hicolor/symbolic/apps/de.ts13.atomos.ArchiveManager-symbolic.svg`:
  CC-BY-SA-4.0, as the Creative Commons metadata inside each file declares;
  the files are taken unchanged but for their names. Creative Commons
  declares CC-BY-SA-4.0 one-way compatible with the GPL, version 3, alone,
  so the program they ship with is conveyed under GPL-3.0-only (CONTRIBUTING
  §11); the deps stage does not compute the licence of a file inside a
  crate yet, so this file says it.

## What was taken

- **Code**: the application in `src/*.c` -- the window, its actions, the
  dialogs (extract, add, delete, new archive, rename, overwrite, properties,
  errors), the command line and the batch operations -- ported to Rust in
  `src/`; the archive engine went to the sibling crate
  `atomos-archive-manager-model`, which carries its own `ATTRIBUTION.md`.
- **Interface definitions**: `src/ui/*.ui` and the menus of
  `src/ui/menus.ui`, rewritten for GTK 4 and libadwaita in `data/ui/`.
- **Assets**: the location bar's style from `src/ui/app.css` in
  `data/style.css`; the app icons `org.gnome.FileRoller.svg` and
  `org.gnome.FileRoller-symbolic.svg` under `data/icons/`.
- **Data**: the settings schema (the keys kept), the desktop entry and the
  AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## What was left out

The porting specification, `docs/desktop/ports/file-roller.md` section 8,
lists every part left out and why: the command-line back-ends (`fr-command-*`
for 7-Zip, RAR, unar, cpio, ar, LHA, ISO, CAB, ZOO, ARJ, ACE, ALZ, RPM, deb,
Java and the rest), the libarchive back-end, encryption, multi-volume
archives, the D-Bus service and its interface (`org.gnome.ArchiveManager1`),
the Nautilus extension, the Devel icon, the Mallard help pages
(`help/`), the screenshots and the release history.
