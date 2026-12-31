# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| nautilus | git+https://gitlab.gnome.org/GNOME/nautilus | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | a471b1be560d7c21fe981bc70e6ad9202ca073f0 | GPL-3.0-or-later |

This crate, the thumbnailer of Files of the atomos Desktop, takes the place
of the thumbnailing of **GNOME Files 52.alpha** (Nautilus, repository
<https://gitlab.gnome.org/GNOME/nautilus>, main at commit `a471b1be`).
GNOME is named here as the origin only; the product is "Files" of the
atomos Desktop.

Upstream has no thumbnailer of its own: `src/nautilus-thumbnails.c`
(SPDX-FileCopyrightText: 2000, 2001 Eazel, Inc.; 2002, 2003 Red Hat, Inc.)
asks gnome-desktop's thumbnail factory, which runs the thumbnailers
`/usr/share/thumbnailers/` names under bubblewrap, and
`src/nautilus-image.c` reads their output through glycin. This crate is a
helper of atomos's own (decision 0139): it decodes PNG and JPEG with the
memory-safe Rust decoders glycin uses, `png` and `zune-jpeg` (decision
0235), confined by `atomos-confinement`'s layers, and answers
in the protocol of `atomos_files_thumbnailer_interface`. What it takes from
upstream is the behaviour the model ports -- the content types served, the
size limit and the sizes of the freedesktop.org Thumbnail Managing
Standard -- rather than any code; its own code, its list of system calls
(`data/system-calls`, the trace of its reference work) and its tests are
atomos's.

## Licence

This crate is GPL-3.0-or-later, as GNOME Files (`LICENSE`, `meson.build`)
and every crate of the atomos Desktop are (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`. It links the crates `png` (MIT OR
Apache-2.0) and `zune-jpeg` and `zune-core` (MIT OR Apache-2.0 OR Zlib)
statically, used as published, not adopted.
