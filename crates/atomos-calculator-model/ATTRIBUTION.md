# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-calculator | git+https://gitlab.gnome.org/GNOME/gnome-calculator | 51.1 | 51.1 | GPL-3.0-or-later |

This crate, the engine of the Calculator of the atomos Desktop, is a port of
the library of **GNOME Calculator 51.1** (`lib/`; repository
<https://gitlab.gnome.org/GNOME/gnome-calculator>) to Rust. GNOME is named
here as the origin only.

## Licence

GNOME Calculator is licensed GPL-3.0-or-later (`COPYING`, `meson.build`):
it links MPFR and MPC, which are LGPL-3.0-or-later. This crate links them
through `atomos-multiprecision` and is GPL-3.0-or-later accordingly; the
text is in `LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

One line per upstream file: the file, the copyright lines of its header as
upstream writes them, and the modules it became.

- `lib/number.vala` (Copyright (C) 1987-2008 Sun Microsystems, Inc. All
  Rights Reserved.; Copyright (C) 2008-2012 Robert Ancell) -> `number`,
  `number::bits`, `number::factor`, `number::literal`, `number::stats`,
  `number::trig`.
- `lib/financial.vala` (Copyright (C) 1987-2008 Sun Microsystems, Inc. All
  Rights Reserved.; Copyright (C) 2008-2012 Robert Ancell) -> `financial`.
- `lib/math-equation.vala` (Copyright (C) 1987-2008 Sun Microsystems, Inc.
  All Rights Reserved.; Copyright (C) 2008-2012 Robert Ancell) -> `editor`
  and its modules, `session`, `equation`.
- `lib/equation-lexer.vala` (Copyright (C) 2012 Arth Patel; Copyright (C)
  2012 Robert Ancell) -> `lexer`.
- `lib/equation-parser.vala` (Copyright (C) 2012 Arth Patel; Copyright (C)
  2012 Robert Ancell) -> `parser`, `evaluation`, `constants`.
- `lib/equation.vala` (Copyright (C) 2004-2008 Sami Pietila; Copyright (C)
  2008-2012 Robert Ancell.) -> `equation`, `error`.
- `lib/evaluation-budget.vala` (Copyright 2026 Christian Hergert) ->
  `budget`.
- `lib/math-function.vala` (Copyright (C) 2013 Garima Joshi) ->
  `functions::user`, `functions::builtin`.
- `lib/function-manager.vala` (Copyright (C) 2013 Garima Joshi) ->
  `functions`, `functions::builtin`, `workspace::worksheet` (the functions' file).
- `lib/math-variables.vala` (Copyright (C) 2008-2012 Robert Ancell) ->
  `variables`, `workspace::worksheet` (the variables' file).
- `lib/serializer.vala` (Copyright (C) 2010 Robin Sonefors; Copyright (C)
  2008-2012 Robert Ancell.) -> `serialiser`.
- `lib/unit.vala` (Copyright (C) 2008-2012 Robert Ancell.) -> `units`,
  `units::table`.
- `src/math-history.vala` (Copyright (C) 2014 ELITA ASTRID ANGELINA LOBO)
  -> `history`: what its `HistoryView` decided about adding and restoring
  a row, without its rows, which the program's history view shows.
- The translatable messages of these files, by (context, msgid) -> `text`.

The tests carry upstream's tests over as tables of rows, each row naming
its upstream line:

- `tests/test-number.vala` (Copyright (C) 2008-2012 Robert Ancell.) ->
  `tests/number.rs`.
- `tests/test-equation.vala` (Copyright (C) 2008-2012 Robert Ancell.) ->
  `tests/equation.rs`, `tests/fixtures/equation/`.
- `tests/test-serializer.vala` (Copyright (C) 2012 Arth Patel) ->
  `tests/serialiser.rs`, `tests/fixtures/serialiser/`.
- `tests/gcalc-parsing.vala` and `tests/gcalc-solving-basic.vala`
  (Copyright (C) Daniel Espinosa Ortiz 2018) -> the expressions of
  `tests/fixtures/gcalc/`, evaluated by this engine.

## What was left out

- Currency conversion: `lib/currency.vala`, `lib/currency-provider.vala`
  and `lib/providers/`; the engine converts no currencies.
- `lib/mpfr-glue.vala`: the bindings `atomos-multiprecision` provides.
- The GCalc library (`gcalc/`), whose tests only lend expressions above.
- `MathEquation.delete_next` (`lib/math-equation.vala`:1579-1590): no key
  or button of the Calculator deletes the character after the cursor.
