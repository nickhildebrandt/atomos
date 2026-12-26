# Porting Loupe 48.1, the view mode

The specification of the port's first slice (the [playbook](../porting.md),
step 0.2; roadmap M22.27, its view mode). Upstream is Loupe 48.1 (tag
`48.1`), GNOME's Image Viewer, already Rust on GTK 4 and libadwaita, its
pictures decoded by glycin. The image editor's research
(`research/image-editor.md`, §6.1) keeps the view mode Loupe's, and puts
the editing in a mode of its own (M22.114); the picture is decoded by the
decode helper of decision
[0247](../../decisions/0247-the-decode-helper.md)
(M22.112), which adopts glycin's design and none of its glue.

## 1. Architecture map

### 1.1 Upstream structure (48.1)

| Upstream | What it is |
|---|---|
| `src/application.rs` | the `AdwApplication`: one window per `open`, the about dialog |
| `src/widgets/window.rs`, `window.ui` | the window, its accelerators by direction |
| `src/widgets/image_window.rs`, `image_window/actions.rs`, `image_window.ui` | the header bar, the main menu, the status page, the drop target, every `win.*` action |
| `src/widgets/image_view.rs`, `sliding_view.rs`, `image_view.ui` | the previous and next pictures, slid in, and the zoom's controls |
| `src/widgets/image.rs`, `image/{zoom,scrollable,rotation,input_handling,rendering,loading}.rs` | `LpImage`: the zoom, the scroll, the turn, the gestures, the tiles drawn and the decoding through glycin |
| `src/file_model.rs` | the folder's pictures, sorted by GLib's filename collation, watched |
| `src/widgets/properties_view.rs`, `src/metadata*` | the properties sidebar |
| `src/widgets/print*.rs` | printing |
| `src/editing*`, `src/widgets/edit*` | the crop editor (Loupe 48) |

### 1.2 File -> Rust module map

| Upstream | atomos |
|---|---|
| `image/zoom.rs`, `scrollable.rs`, `rotation.rs` | `atomos_image_viewer_model::view::viewport` (GTK-free) |
| `file_model.rs` | `atomos_image_viewer_model::view::folder` (GTK-free), its order the one name order `atomos-name-order` that Files sorts by |
| `image.rs`, `image/input_handling.rs`, `image/rendering.rs` | `atomos_image_viewer::picture_view` (the widget) and `viewer` (the ViewModel) |
| `image/loading.rs` | `atomos_image_viewer::decoding`, through `atomos-picture` |
| `image_window.rs`, `image_window/actions.rs`, `image_view.rs`, `window.rs` | `atomos_image_viewer::window` |
| `application.rs` | `atomos_image_viewer::application` |

## 2. Formats

JPEG and PNG, the formats the decode helper reads (decision 0247); the
desktop entry names `image/jpeg` and `image/png` alone. The helper hands
over a frame fitted to the largest monitor first and the whole picture when
the view is zoomed past it, with its colour space (sRGB, Display P3, or
BT.2020's primaries with sRGB's transfer), which the viewer gives GDK as a
colour state by its ITU-T H.273 code points. The picture's orientation is
the one metadata reader's (decision 0233), applied by the view, as the
frame keeps the stored orientation.

## 3. Windows and dialogs

The window: a header bar with the fullscreen button and the main menu
(Open; Rotate Left and Rotate Right, upstream's row of two buttons as two
items with access keys, as a custom row is only the view row, R23.2; then
the kit's group); pages for no picture (Loupe's
"View Images" status page, which takes dropped pictures, its button
"Open Files" without upstream's ellipsis, R23.6), loading, a picture, and a
picture that could not be loaded with why, as one view's states in an
`AdwViewStack` crossfaded by the kit's `motion::content` (R20.6); on a
picture, the previous and next buttons at its sides, and at its foot zoom
out, the zoom level -- which zooms a step in from the best fit, and back, as upstream's toggle -- and zoom
in. Every dialog is the kit's: about, shortcuts, the file chooser.

## 4. Settings schema

`de.ts13.atomos.ImageViewer`: the window's size, which the kit keeps
(R23.13). Upstream's `show-properties` comes with the properties view.

## 5. Command line

`atomos-image-viewer [FILE...]`; `--version`, `--help`. One instance serves
every launch (decision 0239); the files of a launch are shown in the empty
window, else in a new one, the first of them shown.

## 6. Tests

- The model: `tests/view.rs` and `tests/folder.rs` of
  `atomos-image-viewer-model`, unit and property tests of Loupe's zoom, best
  fit, turns and folder order.
- The program: `tests/window.rs` on a headless display, every picture
  decoded by the test program linked as the helper and confined as it --
  upright by EXIF orientation 6, turned, zoomed, the whole asked past the
  screen's frame, a helper that ends after one frame, the folder stepped
  through, refusals, the clipboard, the gestures, launches, drops, the
  fullscreen, and the kit's conformance, menu, narrowest size, about,
  shortcuts, German, dark and high-contrast pictures.
- The budget: `tests/memory.rs`, a 15-megapixel photo shown whole in a
  process of its own, at most 150 MiB (R22.9, stricter than M22.27's 200 MiB).
- The translations: `tests/translations.rs`.

## 7. Translations

Every catalogue is Loupe 48.1's, merged by context and identifier;
`po/untranslated.tsv` lists the port's and the kit's new messages.

## 8. Dropped, and why

| Upstream | Why |
|---|---|
| glycin's loaders, its D-Bus and bubblewrap | decision 0247: the decode helper |
| SVG's tiled rendering, animations | the helper decodes JPEG and PNG; the other formats are M22.112's further rows |
| the keys' zoom about the pointer (`zoom-in-cursor`) | the keys and the buttons share one action each, which zooms about the window's centre; the pointer's place is the wheel's, the pinch's and the double tap's |
| the folder's pictures by their content type, sniffed | by their names' extensions, JPEG and PNG, the types the desktop entry offers: a sniff reads each file, in the program's process, which no byte of a picture is read in (decision 0247) |
| GLib's collation key for the folder's order | `atomos-name-order`, Files' order, so that the viewer steps through a folder in the order Files lists it; names starting with `#` sort last there |
| the zoom level's decimals (33.33 %) | a whole percentage, as the zoom bar's button shows it; the list of zoom levels comes with a later slice |

## 9. Later slices

Each is part of M22.27 still: the properties view and its `show-properties`
key; the trash and deleting with undo; opening with another app; printing;
the background (Set as Background, through the portal); a new window;
panning by the keyboard; the list of zoom levels; the sliding animation
between pictures and the zoom's animation; the folder watched for changes;
the pictures of a launch of several files stepped through as a list of
their own; the formats beyond JPEG and PNG as the helper reads them; the
shortcuts dialog's rows for right-to-left languages; the app in the desktop
image with its on-screen QEMU workflow (M22.124).
