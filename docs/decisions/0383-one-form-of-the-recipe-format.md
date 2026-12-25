# 0383 -- One form of the recipe format: the toolchain's words, every ability the C libraries' form added

**Date:** 2026-12-25 · **Status:** accepted 2026-12-25; the coordinator's
ruling of 2026-12-25 on restacking recipekinds onto the toolchain's forms
(brief recipekinds2) · **Paragraphs:** roadmap M24.5, M24.73 ·
[docs/build/recipes.md](../build/recipes.md) ·
[0300](0300-the-exit-from-debian.md)

## Context

Two blocks extended the recipe format at the same time, each from the
same base. The toolchain's bootstrap (M24.5, block gnupart) let a switch
say what it holds by an output variable configure writes (`output: X`)
and a value a record keeps beside a symbol (`records:`), and laid the
GCC, binutils and glibc recipes in those words. The C libraries' block
(M24.73, block recipekinds) said the same things in other words
(`variable: X`, `recorded:`) and added abilities the toolchain's form
lacks: a definition with what it records, a definition made where a
switch turns a feature off (`inverse_define:`), the answer configure logs
for a check (`checked:`), the line's layout given to the held record, a
configure by Thomas Dickey's autoconf, libffi's `builddir`, a tag's
`bootstrap`, install targets, the makefile kind's directories and its
check by targets.

Two spellings of one thing would make every reader, the fuzz target and
the documentation carry both. The coordinator ruled: the toolchain's
form stands, since recipes are written in it; recipekinds keeps every
ability the toolchain's form lacks, in its words; where recipekinds'
form is the better one by substance -- it says something the toolchain's
cannot, or refuses something the toolchain's lets pass -- it is taken
for both, the toolchain's recipes changed with it, and the reason named
here.

## Decision

The words are the toolchain's: `output:`, `records:` and `autoconf:`.
recipekinds' `variable:` as a symbol, `recorded:` and an autotools
build's `directories: {takes}` are gone; its recipes say `output:`,
`records:` and, for GMP's configure of autoconf 2.69, `autoconf:
{version: "2.69"}` with the lines of `configure` that say so.

`records` is held inside the symbol it belongs to
(`Symbol::Output(Word, Option<Recorded>)`, `Define(Word,
Option<Recorded>)`, `InverseDefine(Word, Option<Recorded>)`,
`Checked(Label, Recorded)`), so a record without a symbol to keep it
cannot be written. A valued switch still names where its value is kept
(the toolchain's rule): an output variable, a define with the value it
records, or a check's result. An output variable without `records`
keeps the switch's value, or `yes`/`no` (the toolchain's form).

Four forms are taken for both, each by substance -- the first three
recipekinds', the fourth recipekinds' `enable` with a value, held to one
spelling by two refusals of this block's own:

1. **A recorded value is printable ASCII and spaces, at most 256
   characters, and may be empty** (`Recorded`). The toolchain's form
   held a record to a word, so it could not say jemalloc's features,
   each defined as a space (`#define JEMALLOC_USE_SYSCALL  `, `records: " "`),
   nor an empty definition; the bound and the character set still refuse
   a value that could break the record's line.
2. **`records` on a definition that is not made is refused.** A
   `define:` whose switch turns the feature off, or an `inverse_define:`
   whose switch turns it on, is never written by configure, so a value
   recorded for it could never be read; the toolchain's form let it
   pass and the record would then miss a line it promised.
3. **The held record keeps only the entries a switch is held to.** An
   output variable or a check's answer that no switch names is left out
   of the kept file -- a switch of the recipe's, or of the toolchain pass
   that builds it (glibc's `sysheaders`, `BUILD_CC`), as the plan's hold
   step asks them -- so the file does not change with the build host
   (a cache answer, a found tool's path); the toolchain's form kept
   every one it read.
4. **A feature's or package's option with a value is `enable` or `with`
   with `value:`, never `set`.** The base spelled `--with-x=v` as
   `with: x`, `value: v`, but `--enable-x=v` only as `set: enable-x`, so
   the toolchain's recipes wrote one kind of option two ways and a
   `set: with-x` passed beside `with: x`. recipekinds' `enable: x`,
   `value: v` says what `set` cannot: that the switch turns something on,
   which the record's reading and the refusal of an unmade record rely
   on. The two refusals that make it the one spelling are this block's
   own -- neither recipekinds nor the toolchain's block had them -- and
   follow from the ruling's "never two spellings of one thing": an
   autotools `set` whose name begins `enable-`, `disable-`, `with-` or
   `without-` is refused, and GCC's, glibc's and binutils'
   seven such switches (and the toolchain's first GCC's) are written
   `enable: languages`, `enable: kernel` and so on; `set` stays for an
   option that is neither (GMP's `--build`); and an `enable` or `with`
   given `yes` or `no` is refused: configure takes it as the switch alone
   or as its opposite, so binutils' `--enable-default-execstack=no` is
   written `disable: default-execstack`.

A makefile's switches are `variable:` (`NAME=VALUE` on make's command
line), as an autotools build's cache variables are: one word for a
shell's or make's variable wherever a recipe sets one, held to the
grammar `Grammar::Variable`, rather than `set:` -- which is CMake's and
meson's word for an option with a value. The toolchain's
`is_variable_name` is that grammar, so it is not kept beside it.

## Alternatives

- **recipekinds' words for both** (`variable:`, `recorded:`): the
  toolchain's three recipes and its documentation rewritten, and nothing
  said that `output:` and `records:` cannot -- refused by the ruling.
- **Both spellings, read into one type**: two ways to write each recipe,
  two corpora for the fuzz target, two rows in the documentation -- the
  "one way" rule refuses it.
- **The toolchain's checks kept beside recipekinds'** (records a word;
  records on an unmade definition allowed; every output kept): each
  refuses less or keeps host-dependent lines, so none is kept.

## Consequences

One reader, one fuzz corpus and one documentation page say the format;
every recipe of the line, an image's and the toolchain's, is read by one
test. A recipe that records an empty or spaced value can be written. A
recipe that records a value for a definition never made, or writes a
feature's option as `set`, is refused at its line. A reversal is one
change each of `Recorded`'s check, the switch's reading, an autotools
`set`'s spelling and the kept record's filter, with their tests and
the recipes that use them.
