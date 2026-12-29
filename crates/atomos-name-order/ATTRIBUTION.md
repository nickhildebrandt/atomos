# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |
| glib | git+https://gitlab.gnome.org/GNOME/glib | 2.84.4 | 2.84.4 | LGPL-2.1-or-later |

This crate, the order a person reads file names in, ports to Rust the key
**GLib** makes of a file's name and the names **GNOME Files** (Nautilus,
repository <https://gitlab.gnome.org/GNOME/nautilus>) sorts last. It was
ported for Files's model (`atomos-files-model`) and moved here, unchanged,
so that every list of files of the atomos Desktop orders names the one way.
GNOME is named here as the origin only.

## Licence

GLib is licensed LGPL-2.1-or-later; GNOME Files's `src/nautilus-file.c`
declares GPL-3.0-or-later. Each lets a port carry it under
GPL-3.0-or-later, the licence of this crate (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Copyright

- `src/nautilus-file.c`: SPDX-FileCopyrightText: 1999, 2000, 2001 Eazel,
  Inc.

## What atomos changed

- The text between the numbers of a name is collated by its letters --
  compatibility-decomposed (NFKD), combining marks set aside for a second
  level, lowered -- in the order of their code points, the same in every
  language, where GLib collates it with the C library's collation of the
  person's language (`strxfrm`).
- Two names whose keys are equal are ordered by their bytes, so that the
  order is total.
- The order is one crate, which every list of files of the atomos Desktop
  orders names by: Files's views and the Image Viewer's pictures of a
  folder.

## Not taken

None.

## Files

- `glib:glib/gunicollate.c` -> `src/lib.rs` -- `g_utf8_collate_key_for_filename`'s key, numbers by their value and a dot first, the text between collated by code point rather than `strxfrm`: one order in every language, the same in Files and the Image Viewer
- `nautilus:src/nautilus-file.c` -> `src/lib.rs` -- the names `nautilus_file_compare_for_sort` sorts last (`SORT_LAST_CHAR1` and `SORT_LAST_CHAR2`), ties broken by the bytes: a total order
