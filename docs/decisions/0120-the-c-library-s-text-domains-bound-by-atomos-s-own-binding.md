# 0120 -- The C library's text domains bound by atomos's own binding

**Date:** 2026-12-20 · **Status:** amended; accepted (the owner,
2026-12-20: our own mini binding of glibc's two calls, the unsafe FFI in one
named exception with a safe wrapper and tests; the unsafe layout confirmed
the same morning) · **Amends:**
[0104](0104-gtk-4-and-libadwaita-through-gtk-rs.md)'s translations ·
**Amended by:**
[0331](0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md)
(the locale's conventions);
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: exception TD retires with the last GTK program ·
**Paragraphs:** §3, §4, §5, §15

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): an application on atomos's own
> user interface library looks its messages up in Rust, in `atomos-gettext`,
> and asks the C library nothing, so no program needs its text domains
> bound once the last GTK program is ported. `atomos-textdomain` and
> CONTRIBUTING §3's exception TD are then removed (block
> uiremovetextdomain), and the record the block uirulebook2
> writes supersedes this record.
> Which message format the lookup reads is the owner's open question F4;
> either answer ends this binding. Until then this record holds for every
> GTK program.

> **Noted 2026-12-31:** the owner handed F4 to the coordinator
> (D-20261231-1832), and
> [decision 0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md)
> answers it -- PO kept, looked up in Rust -- which ends this binding as
> either answer would; until the last GTK program is ported, this record
> holds for every GTK program.

## Context

An app of the atomos Desktop looks its messages up through GLib
(`g_dgettext` and its kin), which asks the C library in the app's domain;
GtkBuilder translates an interface definition the same way. Before the
first lookup the C library must be told two things: where the domain's MO
files are (`bindtextdomain(3)`) -- `/usr/share/locale` in an image, a
directory of its own in a test -- and that it hand the messages over in
UTF-8 whatever the locale's character set (`bind_textdomain_codeset(3)`),
as GTK needs. `gettext-rs` 0.9 made those two calls, and brought three
crates for them (eleven in the lock), with an unsound advisory in 2026.

## Decision

**`atomos-textdomain`, the third crate CONTRIBUTING §3 lets say `unsafe`,
and inside it only `src/raw.rs`.**

1. **Two functions, one call each**, declared as `<libintl.h>` declares
   them; glibc holds them, so nothing more is linked and nothing is
   compiled. Each says whether the C library took the call. The crate
   root says `#![deny(unsafe_code)]`; `raw.rs` lifts it once with
   `#![allow(unsafe_code)]`, and the `unsafe` stage counts that one
   attribute on that one path.
2. **The preconditions are named once** (TD-1 to TD-3): every string is a
   `CStr`, borrowed for the call; what the C library returns is compared
   with null and nothing else, but in the module's tests, which copy it at
   once; the two calls are MT-Safe, glibc locking its bindings, and nothing
   here touches the locale, which is not. Every `SAFETY:` comment names
   which it relies on, and each has a test.
3. **The safe interface is one function**, `bind(domain, directory)`: a
   domain that is empty or holds a zero byte, and a directory whose path
   holds one, are refused before the call -- the C library refuses an
   empty domain without saying why -- and a refusal of the C library, for
   want of memory, is said with the error number it left.
4. **Tested at three levels:** the refusals and the failure's form (the
   crate's tests); the C library holding the directory and the character
   set it was told, asked back with a null second argument, also from eight
   threads at once (`raw.rs`'s tests); and a translation read through the
   binding, in German, by `atomos-desktop-kit`'s tests under the desktop's
   harness.

`atomos-desktop-kit`'s `translation::bind` keeps its signature and its
error, whose cause is now this crate's.

## Alternatives weighed

- **The binding inside `atomos-gettext`.** That crate is a file format
  every app model links, pure and fuzzed; with the binding in it, every
  model would link a crate that may say `unsafe`. A crate of its own keeps
  the exception as small as the code that needs it.
- **No binding at all.** An image's catalogues are at the C library's
  default directory, so production would not need `bindtextdomain`; but a
  test's catalogues are not, and the character set is needed everywhere.

## What dropping it would cost

Taking `gettext-rs` back: three crates for two calls, and a binding whose
unsafe code is another's.

## Amended 2026-12-24: the locale's conventions, read by `nl_langinfo_l`

The owner's grants of 2026-12-22 (D-20261222-2056-13, item 14.2 (a):
`nl_langinfo` for the three items) and of 2026-12-24 (D-20261224-0545-3:
beside it `newlocale(3)`, `nl_langinfo_l(3)`, `freelocale(3)` and the item
`_NL_TIME_WEEK_1STDAY`, and nothing else) widen the binding by one
reading: the locale's radix, digit group separator and
first weekday, which upstream reads with `nl_langinfo` and the desktop had
scraped from GLib's size text and GTK's catalogue. `raw.rs` makes it in
one function -- `newlocale(3)` with every category and the environment's
name, `nl_langinfo_l(3)` for `RADIXCHAR`, `THOUSEP`,
`_NL_TIME_WEEK_1STDAY` and `_NL_TIME_FIRST_WEEKDAY`, `freelocale(3)` --
under the preconditions TD-4 to TD-6, so that nothing reads or sets the
process's locale, and the safe interface is `conventions()`. Why the `_l`
form and the fourth item, and how it is tested against glibc's own locale
data: [decision
0331](0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md).
