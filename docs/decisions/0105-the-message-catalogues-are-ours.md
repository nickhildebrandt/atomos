# 0105 -- The message catalogues are read and written by atomos: `atomos-gettext`, held byte for byte to `msgfmt`

**Date:** 2026-12-18 · **Status:** amended 2026-12-31 by 0459 (each
catalogue's plural forms CLDR's categories); accepted (the coordinator's,
within the owner's decision of 2026-12-18 that the atomos Desktop is
always fully translated, GNOME's translations taken over) · **Amended
by:** [0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md)
(2026-12-31: PO stays the one format; each catalogue's plural forms are
CLDR's categories, held at build) · **Paragraphs:** §3, §4, §5, §7 ·
[the desktop's rulebook](../desktop/rules.md#9-translations)

## Context

An app of the atomos Desktop is translated the way every GNOME program is:
the C library's `dgettext(3)` -- and GtkBuilder, for every translatable
string of an interface definition -- looks a message up in an MO file
under `/usr/share/locale/<language>/LC_MESSAGES/<domain>.mo`. GNOME's
translations are PO files, and an MO file is made from one by GNU's
`msgfmt`. No build of atomos's may run a program (§3), and a test that runs
one is an oracle, run by the mechanism stage alone and outside the coverage
measurement (§5d rule 33): an app's test that showed its window in German
through `msgfmt` would prove nothing the coverage gate sees. And "fully
translated" has to be checked: a catalogue held to its template, message by
message.

## Decision

**`atomos-gettext`**, a crate of atomos's own (Apache-2.0, depending on
nothing of this project): `read(&[u8]) -> Catalogue` reads a PO file as
GNU gettext's lexer does -- contexts, plural forms, every escape, `#,
fuzzy`, obsolete entries left out, UTF-8 alone, every refusal naming its
line; `Catalogue::untranslated(&template)` names what a catalogue leaves
untranslated against its `.pot`; `Catalogue::mo()` writes the MO file as
`msgfmt` writes it -- the same messages (the header, fuzzy or not, and
every other message neither fuzzy nor empty in its first form), sorted by
key, with GNU's hash table, its size by GNU's own trial division (which
takes one for a prime and three for none).

- **Held to `msgfmt` byte for byte** by an oracle test, and to the C
  library's two ways of finding a key -- the hash table and the sorted
  table -- by tests that read the file back as `dcigettext.c` does.
- **Fuzzed**: `read_po_catalogue`, every catalogue read written and held
  against itself.
- **Who uses it**: the desktop's test harness, which compiles an app's
  translations into a test's directory so that a test runs the app in
  another language through the C library and GtkBuilder; and, once the
  desktop module installs an app, the build, which writes the MO files into
  the image.

> **Amended 2026-12-31** by
> [0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md)
> (the coordinator's, on the owner's D-20261231-1832, which handed
> question F4 of decision 0393 to the coordinator): PO stays the one
> format; each catalogue's plural forms are CLDR's categories (0459 point
> 2), held at build by `atomos-gettext`; the MO writer stays `msgfmt`'s.

## Alternatives

- **`polib` 0.3** (crates.io, MIT, 2.1 million downloads): reads from a
  path or a line reader of its own, writes an MO file only to a path,
  without the hash table the C library looks a key up by, and has an option
  that decodes UTF-8 unchecked (`from_utf8_unchecked`); it would bring
  `linereader` and `concat-string`. A library that half fits is worse than
  ours (§4).
- **`msgfmt` in the tests**: an oracle, outside the coverage gate (§5d rule
  33); and the build could not use it at all (§3).
- **Embedding the translations in the binary and translating every string
  in Rust**: GtkBuilder translates an interface definition through the C
  library, so the interface definitions taken over from GNOME would have to
  be translated by hand in code -- a second way of translating, against the
  one way (§5a).

## Consequences

- One reader of a PO file in atomos, fuzzed, and an MO writer whose output
  the C library already trusts, since it is `msgfmt`'s.
- What `msgfmt` checks beyond the format -- `c-format` strings against their
  originals (`--check`) -- is not done here; the desktop's translation tests
  hold each catalogue complete, and the oracle stays available for the
  rest.
- Dropping it would mean `msgfmt` on the build path, which §3 forbids.

## Amendment of 2026-12-31 (roadmap M24.98; the coordinator's rulings of 2026-12-31 under D-20261230-0011-4)

"`atomos-gettext`, a crate of atomos's own (Apache-2.0" is amended:
`atomos-gettext` is offered under `MIT OR Apache-2.0`, a shared part the
atomos Shell, conveyed under GPL-2.0-only, links through
`atomos-catalogue` (CONTRIBUTING §11, "A shared part offered under MIT as
well"). Every file was read for its origin before the offer; GTK's German
catalogue, which its MO test held, gave way to a catalogue atomos writes,
and the size of the MO file's hash table is reckoned from `msgfmt`'s
behaviour, no longer following GNU gettext's code. Nothing else of this
decision changes.
