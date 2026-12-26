# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| loupe | git+https://gitlab.gnome.org/GNOME/loupe | 48.1 | 48.1 | GPL-3.0-or-later |

This crate, the Image Viewer of the atomos Desktop, is a port of the view
mode of **Loupe 48.1** (<https://apps.gnome.org/Loupe/>, repository
<https://gitlab.gnome.org/GNOME/loupe>) to Rust on the atomos Desktop's
kit. GNOME is named here as the origin only; the product is "Image Viewer"
of the atomos Desktop.

## Authors, as upstream lists them

- Developers (the about dialog, `src/about.rs`): Christopher Davis, Sophie
  Herold.
- Designers (the same dialog): Allan Day, Jakub Steiner, Tobias Bernard.
- The copyright the same dialog states for the whole: "Copyright ©
  2020–2024 Christopher Davis et al.".
- Copyright holders named in the headers of `src/**/*.rs`: Christopher
  Davis, Sophie Herold, Fina Wilke, FineFindus, Lubosz Sarnecki, Julian
  Hofer, Maximiliano Sandoval, Matteo Nardi, Huan Nguyen, Lukáš Tyrychtr,
  kramo, James Frost, Dexter Reed, DaPigGuy, Balló György, Andre Klapper,
  qwel, Philipp Kiemle, Automeris naranja, Alice Mikhaylenko, Elton A
  Rodrigues.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

## Licence

Loupe is licensed GPL-3.0-or-later (`COPYING.md`, `meson.build`), the
licence of every crate of the atomos Desktop (decision 0103); the text is
in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.ImageViewer.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

The app icons carry no licence metadata of their own; they are Loupe's,
under its licence, GPL-3.0-or-later.

## What was taken

- **Code**: the view mode of `src/` -- the window and its actions
  (`widgets/window.rs`, `widgets/image_window.rs`), the picture's zoom,
  scroll and gestures (`widgets/image_view.rs`, `widgets/image_page.rs`,
  `widgets/image/`), the folder's pictures in order (`file_model.rs`) --
  ported to Rust in `src/`, the arithmetic of zoom and placement and the
  folder's order in the sibling crate `atomos-image-viewer-model`, which
  names Loupe in its own `ATTRIBUTION.md`. Decoding is not Loupe's: every
  picture is decoded by the confined decode helper of `atomos-picture`
  (decision 0247), where Loupe asks glycin.
- **Interface definitions**: `src/widgets/window.ui`,
  `src/widgets/image_window.ui`, `src/widgets/image_view.ui` and
  `src/widgets/image_page.ui`, rewritten as one template in
  `data/ui/window.ui`.
- **Assets**: the overlay buttons' style from `data/resources/style.css`
  in `data/style.css`; the app icons `org.gnome.Loupe.svg` and
  `org.gnome.Loupe-symbolic.svg` under `data/icons/`, taken unchanged but
  for their names.
- **Data**: the settings schema (the window's keys kept), the desktop
  entry and the AppStream metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

## What was left out

The porting specification, `docs/desktop/ports/image-viewer.md`, names
what was dropped (section 8: glycin's loaders, its D-Bus and bubblewrap,
for the decode helper of decision 0247; the tiled rendering of SVG and
animations) and what later slices of M22.27 bring (section 9: the
properties view, the trash, Open With, printing, Set as Background, a new
window, keyboard panning, the zoom levels' list, the animations, watching
the folder, the formats beyond JPEG and PNG, the app in the desktop
image). The editor (`src/editing*`, `src/widgets/edit*`) is the image
editor research's, built on the model in later blocks; the Devel icon, the
Mallard help pages (`help/`), the screenshots and the release history are
not taken.
