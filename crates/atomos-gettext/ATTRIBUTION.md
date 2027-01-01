# Attribution

This crate, atomos's own message catalogues (decision 0105), is atomos's
own: every file was written for atomos (`[package.metadata.atomos.origin]`
says `own`; it came in with commit 76368cbded0 of 2026-12-18), and no code
of any other project is in it. What it reproduces of others is formats and
behaviour, each restated, none of their code taken: the PO and MO formats
as the GNU gettext manual documents them ("The Format of PO Files", "The
Format of GNU MO Files"), the MO file's hash -- `hashpjw` -- and its probe,
which every reader of the format computes, and `msgfmt`'s choice of a hash
table's size, reckoned from what `msgfmt` writes; the plural forms by C's
grammar of expressions; the C library's order of looking a locale's
catalogue up. Its tests hold the writer to `msgfmt`'s files byte for byte,
and the reader to the catalogues Debian 13 installs, read where they lie;
the catalogue they write and read back is atomos's own, in atomos's own
words; a few short format strings the desktop's apps translate ("%.1f
km/h") are quoted as examples of what a translation keeps, and the test of
Debian's installed catalogues asserts one message of GTK's German one as it
reads it there ("Pick a File", "Eine Datei wählen").

## Licence

**This crate is offered under the MIT licence or the Apache License,
Version 2.0, at the recipient's option** (`MIT OR Apache-2.0`; the texts
are `LICENSES/MIT.txt` and `LICENSES/Apache-2.0.txt`): `atomos-catalogue`,
by which `atomos-output`, whose look the atomos Shell, conveyed under
GPL-2.0-only, takes, says its findings, links it (the coordinator's rulings
of 2026-12-31; `atomos-output` itself is not offered while it links
`atomos-quantity-notation`, whose units' symbols and translations are in
part GLib's, LGPL-2.1-or-later: the coordinator, 2027-01-01), and the GPL, version 2, takes in MIT, not Apache-2.0 (the
owner's decision D-20261230-0011-4; CONTRIBUTING §11, "A shared part
offered under MIT as well"). Before the offer, every file's origin was
read, file by file (D-20261230-0011-3), as above: GTK's German catalogue,
which its MO test held (LGPL-2.1-or-later), gave way to the catalogue the
test writes; the size of the hash table, which followed GNU gettext's code
statement for statement, was written anew from `msgfmt`'s behaviour; and
the labels of GNOME Clocks its ellipsis test quoted gave way to atomos's
own (the coordinator, 2026-12-31).

    Copyright (c) The atomos authors
