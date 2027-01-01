# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-calculator | git+https://gitlab.gnome.org/GNOME/gnome-calculator | 51.1 | 51.1 | GPL-3.0-or-later |

This crate, the engine of the Calculator of the atomos Desktop, is a port of
the library of **GNOME Calculator** (`lib/`; repository
<https://gitlab.gnome.org/GNOME/gnome-calculator>) to Rust: its language,
numbers, units, functions and editing, and what upstream's history view
decided about its rows (`src/math-history.vala`), file by file as `## Files`
lists them. GNOME is named here as the origin only.

The tests carry upstream's tests over as tables of rows, each row naming
its upstream line: `tests/test-number.vala` as `tests/number.rs`,
`tests/test-equation.vala` as `tests/equation.rs` and
`tests/fixtures/equation/`, `tests/test-serializer.vala` as
`tests/serialiser.rs` and `tests/fixtures/serialiser/`; and the
expressions of `tests/gcalc-parsing.vala` and
`tests/gcalc-solving-basic.vala` as `tests/fixtures/gcalc/`, evaluated by
this engine.

## Licence

GNOME Calculator is licensed GPL-3.0-or-later (`COPYING`, `meson.build`):
it links MPFR and MPC, which are LGPL-3.0-or-later. This crate links them
through `atomos-multiprecision` and is GPL-3.0-or-later accordingly; the
text is in `LICENSES/GPL-3.0-or-later.txt`.

### Copyright lines of the files ported

Each upstream file with the copyright lines of its header as upstream
writes them, in parentheses:

- `lib/number.vala` (Copyright (C) 1987-2008 Sun Microsystems, Inc. All
  Rights Reserved.; Copyright (C) 2008-2012 Robert Ancell)
- `lib/financial.vala` (Copyright (C) 1987-2008 Sun Microsystems, Inc. All
  Rights Reserved.; Copyright (C) 2008-2012 Robert Ancell)
- `lib/math-equation.vala` (Copyright (C) 1987-2008 Sun Microsystems, Inc.
  All Rights Reserved.; Copyright (C) 2008-2012 Robert Ancell)
- `lib/equation-lexer.vala` (Copyright (C) 2012 Arth Patel; Copyright (C)
  2012 Robert Ancell)
- `lib/equation-parser.vala` (Copyright (C) 2012 Arth Patel; Copyright (C)
  2012 Robert Ancell)
- `lib/equation.vala` (Copyright (C) 2004-2008 Sami Pietila; Copyright (C)
  2008-2012 Robert Ancell.)
- `lib/evaluation-budget.vala` (Copyright 2026 Christian Hergert)
- `lib/math-function.vala` (Copyright (C) 2013 Garima Joshi)
- `lib/function-manager.vala` (Copyright (C) 2013 Garima Joshi)
- `lib/math-variables.vala` (Copyright (C) 2008-2012 Robert Ancell)
- `lib/serializer.vala` (Copyright (C) 2010 Robin Sonefors; Copyright (C)
  2008-2012 Robert Ancell.)
- `lib/unit.vala` (Copyright (C) 2008-2012 Robert Ancell.)
- `src/math-history.vala` (Copyright (C) 2014 ELITA ASTRID ANGELINA LOBO)
- `tests/test-number.vala` (Copyright (C) 2008-2012 Robert Ancell.)
- `tests/test-equation.vala` (Copyright (C) 2008-2012 Robert Ancell.)
- `tests/test-serializer.vala` (Copyright (C) 2012 Arth Patel)
- `tests/gcalc-parsing.vala` and `tests/gcalc-solving-basic.vala`
  (Copyright (C) Daniel Espinosa Ortiz 2018)

## What atomos changed

- Nothing is static and nothing draws: the precision, the budget, the
  variables and the functions are values handed in, where upstream kept
  them in statics and its equation was a `GtkSource.Buffer`.
- Every evaluation is bounded by a budget -- a deadline, a cancel flag, a
  count of steps and limits on sizes, nesting and call depth -- where
  upstream bounded only its search provider's.
- An evaluation changes nothing: an assignment or a definition comes back
  as its effect, which the program applies, so that it runs on a thread of
  its own against a snapshot.
- A function's expression and arguments are parsed once, not re-lexed at
  every call; a definition keeps its text as written.
- Exact rationals are kept through integer powers, combinations,
  permutations and modular exponentiation are exact on GMP's integers, the
  logarithm to a base is exact where it is rational, factorisation divides
  out small primes and splits by Pollard's rho, and every unit is an exact
  affine map onto its category's base unit.
- The editor's undo takes one step per command, and no edit leaves an
  expression longer than an evaluation reads.
- The engine translates nothing: every message is upstream's untranslated
  `msgid`.
- New in the port: the answers helper of the shell's search
  (`answers`), the computer algebra's questions to Giac and their
  cross-check (`algebra`), and the workspace and its worksheet
  (`workspace`).

## Not taken

- `gnome-calculator:lib/mpfr-glue.vala` -- the bindings to MPFR:
  `atomos-multiprecision` provides them (decision 0131)

## Files

- own -> `src/algebra/answer.rs` -- Giac's answer read back, a bounded parser
- own -> `src/algebra/command.rs` -- the allow-list's commands printed for Giac (decision 0204)
- own -> `src/algebra/expression.rs` -- the algebra's own tree of an expression
- own -> `src/algebra/lowering.rs` -- a person's expression lowered into the algebra's tree
- own -> `src/algebra/mod.rs` -- the algebra's steps
- own -> `src/algebra/printing.rs` -- an algebra expression written in Giac's language or the Calculator's
- own -> `src/algebra/verification.rs` -- the numeric cross-check of Giac's answers in MPFR
- own -> `src/answers/answer.rs` -- the answers helper's answer, one datagram
- own -> `src/answers/answerer.rs` -- the Calculator's side of the answers helper (decision 0139)
- own -> `src/answers/mod.rs` -- the answers the shell's search asks (decision 0262)
- own -> `src/answers/question.rs` -- a question to the answers helper, one datagram
- `gnome-calculator:lib/evaluation-budget.vala` -> `src/budget.rs` -- `EvaluationBudget`, taken by every evaluation: upstream bounded only its search provider, and the port bounds the stack and the memory too (the porting record, 13 #3 and #4)
- own -> `src/command_line.rs`
- `gnome-calculator:lib/equation-parser.vala` -> `src/constants.rs` -- `CONSTANTS` and `CONSTANT_CATEGORIES`: computed at the evaluation's precision, a table of values, no static
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/bits.rs` -- `word_size`, `apply_word_size` and `toggle_bit`: what upstream asserted leaves the display as it is, rather than stopping the program
- own -> `src/editor/bound.rs` -- the bound on what the display holds, which upstream had none of
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/buffer.rs` -- the part of `GtkTextBuffer` `MathEquation` relied on, its marks and their gravity: without GTK
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/edit.rs` -- the overrides of `insert_text` and `delete_range`, `set`, `set_number`, `copy` and `paste`: the one way operations change the text
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/format.rs` -- `reformat_separators`, `reformat_ans` and the error token's corrections: an error's span taken back through the reading that made the equation
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/history.rs` -- `MathEquationState`, undo and redo: stacks with a savepoint, so that a command refused leaves them as they were
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/insert.rs` -- `insert` and its kin, `backspace`, `delete_next`, `clear`: as upstream's, without GTK
- `gnome-calculator:lib/math-equation.vala` -> `src/editor/mod.rs` -- `MathEquation` without GTK: one step per command, where upstream inferred steps from the buffer's signals (the porting record, 1.3)
- `gnome-calculator:lib/equation.vala` -> `src/equation.rs` -- `Equation`, an evaluation in an environment: it changes none of it, its effects returned (the porting record, 13 #2)
- `gnome-calculator:lib/math-equation.vala` -> `src/equation.rs` -- the evaluation half of `MEquation`: `_` and `rand` provided by the environment and the caller
- `gnome-calculator:lib/equation.vala` -> `src/error.rs` -- the kinds of `ErrorCode`: one value carries the kind, the message and the span, where upstream kept them in three places
- `gnome-calculator:lib/math-equation.vala` -> `src/error.rs` -- the status line's text of a failure: made with the failure, not from a static every thread shared
- `gnome-calculator:lib/equation-parser.vala` -> `src/evaluation.rs` -- the nodes' `solve`: the first failure ends the evaluation, as upstream reports it
- `gnome-calculator:lib/function-manager.vala` -> `src/evaluation.rs` -- `evaluate_function`: a function's arguments the trees the parser made (the porting record, 13 #7)
- `gnome-calculator:lib/math-function.vala` -> `src/evaluation.rs` -- `MathFunction.evaluate`: the tree made when it was defined, a call bounded by the budget's call depth (13 #4)
- `gnome-calculator:lib/financial.vala` -> `src/financial.rs` -- the ten formulas, step for step: an undefined operation is an error, not 0 (the porting record, 13 #24)
- own -> `src/form.rs`
- `gnome-calculator:lib/function-manager.vala` -> `src/functions/builtin.rs` -- `FUNCTION_CATEGORIES` and the hidden aliases: a static table of names, descriptions and arguments
- `gnome-calculator:lib/math-function.vala` -> `src/functions/builtin.rs` -- `evaluate_built_in_function`: the built-in functions on the engine's numbers
- `gnome-calculator:lib/function-manager.vala` -> `src/functions/mod.rs` -- `FunctionManager` without its file: a workspace keeps the functions
- `gnome-calculator:lib/math-function.vala` -> `src/functions/user.rs` -- `MathFunction`: its expression parsed once, in the scope of its definition (the porting record, 13 #4 and #7)
- `gnome-calculator:lib/function-manager.vala` -> `src/functions/user.rs` -- the reading of a definition: the text kept as written (13 #5)
- `gnome-calculator:src/math-history.vala` -> `src/history.rs` -- what `HistoryView` decided about its rows, without them: the history capped, and searchable (the porting record, 13 #30)
- `gnome-calculator:lib/equation-lexer.vala` -> `src/lexer.rs` -- `PreLexer` and `Lexer`: names classified by the names handed in, a unit beside no conversion keyword a variable (the porting record, 13 #9)
- own -> `src/lib.rs` -- the crate's modules in the order an expression meets them
- `gnome-calculator:lib/number.vala` -> `src/number/bits.rs` -- the bitwise operators, shifts, two's complement and byte swap: on GMP's integers, kept to the word's digits
- `gnome-calculator:lib/number.vala` -> `src/number/factor.rs` -- `factorize`: small primes, GMP's probable-prime test and Pollard's rho, every round charged to the budget (the porting record, 13 #15)
- own -> `src/number/fraction.rs`
- `gnome-calculator:lib/number.vala` -> `src/number/literal.rs` -- `mp_set_from_string`, `parse_literal_prefix` and `set_from_sexagesimal`: every number read exact, by GMP at once
- `gnome-calculator:lib/number.vala` -> `src/number/logarithm.rs` -- `logarithm`: exact where the logarithm is rational, else rounded once, where upstream divided two natural logarithms
- `gnome-calculator:lib/number.vala` -> `src/number/mod.rs` -- `Number` on `atomos-multiprecision`: the precision travels with the number, and an undefined operation is an error, not a static note
- `gnome-calculator:lib/number.vala` -> `src/number/stats.rs` -- the functions of several numbers and the integer functions: combinations, permutations and modular exponentiation exact (the porting record, 13 #13 and #14)
- `gnome-calculator:lib/number.vala` -> `src/number/trig.rs` -- the circular and hyperbolic functions: exact zeros at multiples of the half circle, an angle too large for the precision refused
- `gnome-calculator:lib/equation-parser.vala` -> `src/parser.rs` -- `Parser`'s grammar and tree building, kept literally: arguments parsed once, `log 2 (8)` and definitions as written (the porting record, 13 #5 to #7)
- `gnome-calculator:lib/serializer.vala` -> `src/serialiser.rs` -- `Serializer`: integer digits converted exactly at once, a residue of rounding written as zero (the porting record, 13 #12)
- `gnome-calculator:lib/math-equation.vala` -> `src/session.rs` -- `solve`, `factorize` and the half of `clear` that stops a solve: a job of an owned snapshot the program runs, cancelled by a flag (13 #2 and #3)
- `gnome-calculator:lib/number.vala` -> `src/text.rs` -- the messages of the numbers: untranslated, byte for byte, so that upstream's translations apply
- `gnome-calculator:lib/equation-lexer.vala` -> `src/text.rs` -- the lexer's messages: untranslated, byte for byte
- `gnome-calculator:lib/equation-parser.vala` -> `src/text.rs` -- the parser's messages: untranslated, byte for byte
- `gnome-calculator:lib/function-manager.vala` -> `src/text.rs` -- the functions' messages: untranslated, byte for byte
- `gnome-calculator:lib/evaluation-budget.vala` -> `src/text.rs` -- the budget's messages: untranslated, byte for byte
- `gnome-calculator:lib/serializer.vala` -> `src/text.rs` -- the serialiser's messages: untranslated, byte for byte
- `gnome-calculator:lib/math-equation.vala` -> `src/text.rs` -- the status messages: untranslated, byte for byte; the port's own messages beside them
- `gnome-calculator:lib/unit.vala` -> `src/units/mod.rs` -- `UnitManager`, `UnitCategory` and `Unit` without the currencies: exact affine maps, the English symbols always accepted (the porting record, 13 #23)
- `gnome-calculator:lib/unit.vala` -> `src/units/table.rs` -- `UnitManager.get_default`'s table, upstream's order and names: each rounded factor an exact definition (the porting record, 13 #21)
- `gnome-calculator:src/math-converter.vala` -> `src/units/value.rs` -- a converter's entry read as a value: the engine's reader, which says why a text failed
- `gnome-calculator:lib/math-variables.vala` -> `src/variables.rs` -- `MathVariables` without its file: an assignment applied by the program, kept with the workspace
- own -> `src/workspace/mod.rs` -- a workspace, what one tab holds (roadmap M12.54)
- own -> `src/workspace/scope.rs` -- a workspace's names, the definitions that wait and the circles refused
- own -> `src/workspace/view.rs` -- the views a person picks (roadmap M12.53)
- `gnome-calculator:lib/function-manager.vala` -> `src/workspace/worksheet.rs` -- the functions' file: a worksheet's `function` entries, the Calculator's own readable format (the owner's decision Q6)
- `gnome-calculator:lib/math-variables.vala` -> `src/workspace/worksheet.rs` -- the variables' file: a worksheet's `variable` entries, exact where the value is (the porting record, 13 #25)
