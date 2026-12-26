# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |
| glib | git+https://gitlab.gnome.org/GNOME/glib | 2.84.4 | 2.84.4 | LGPL-2.1-or-later |

This crate, the order a person reads file names in, ports to Rust the key
**GLib** makes of a file's name and the names **GNOME Files 52.alpha**
(Nautilus, repository <https://gitlab.gnome.org/GNOME/nautilus>, main at
commit `a471b1be`) sorts last. It was ported for Files's model
(`atomos-files-model`) and moved here, unchanged, so that every list of
files of the atomos Desktop orders names the one way. GNOME is named here
as the origin only.

## Licence

GLib is licensed LGPL-2.1-or-later; GNOME Files's `src/nautilus-file.c`
declares GPL-3.0-or-later. Each lets a port carry it under
GPL-3.0-or-later, the licence of this crate (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

- GLib's `g_utf8_collate_key_for_filename` (`glib/gunicollate.c`) ->
  `NameKey`.
- `src/nautilus-file.c` (SPDX-FileCopyrightText: 1999, 2000, 2001 Eazel,
  Inc.), the names `nautilus_file_compare_for_sort` sorts last
  (`SORT_LAST_CHAR1` and `SORT_LAST_CHAR2`) -> `compare_names`.
