# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| minijinja | crates.io | 2.24.0 | 2.24.0 | Apache-2.0 |

This crate, the Jinja2 template engine atomos renders with, is adopted code:
**MiniJinja** 2.24.0 (repository <https://github.com/mitsuhiko/minijinja>,
crates.io's `minijinja-2.24.0.crate`, SHA-256
`86886cf6dbf4e614b19c9a1eec9775f021869d7eadde0fc73921a81b90c9b4c9`),
carried as a patched copy from 2026-10-06 and adopted on 2026-10-11: taken
in whole, then cut down, restructured and mended, as decision 0030 records
(it amends decision 0014, which had taken MiniJinja as a dependency).
MiniJinja is named here as the origin only; the code is atomos's own, held
to atomos's whole standard, and compatible with nothing upstream. The engine
is held to Jinja2 itself, not to MiniJinja: the recorded cases of
`tests/jinja2.rs` and the oracle that asks Jinja2 again (decision 0030).
Upstream is watched all the same, as CONTRIBUTING §5d rule 47 watches all
adopted code (decision 0030 as amended on 2026-12-22): the Jinja2 oracle compares answers, not robustness, so a
MiniJinja release that changes a file named below is to be read, and what
matters taken over. The crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed in `ci/adopted/minijinja.sha256`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal. What was read of MiniJinja after the
version followed is under Read.

## Read

- **3.0.1 to 3.1.0, and main up to `f42734b` (2026-12-12)**: read entry by
  entry on 2026-12-23 by archreview-r22 (strand J2), the watch's starting
  point. Of its 30 fixes, 5 do not apply (loop controls, blocks and includes,
  the expression compiler and debug information are not in the language
  kept) and 21 were here already, most of them earlier and broader; 4 are
  missing, and are 06-jinjasound's: constant folding bounded (3.1.0), the
  `set`, `filter` and `autoescape` blocks given a scope of their own
  (#1041, unreleased), unary minus binding tighter than a lookup, a call or
  a subscript (3.0.0), and `+` and `*` keeping safe text safe (3.1.0).
  Follows stays 2.24.0 until they land: it says what is taken over. Each
  entry that is a Jinja2 behaviour becomes recorded cases in
  `tests/fixtures/jinja2`, judged by the python3-jinja2 oracle -- those of
  the four, and the comparison and sorting of booleans as 0 and 1 and the
  first of equal items kept by `max` and `groupby` (3.1.0), which only the
  matrix corpus holds today; 06-jinjasound writes them (roadmap M0.377).

## Licence

MiniJinja is licensed Apache-2.0, as atomos is; the licence's text is the
repository's `LICENSE` (and `LICENSES/Apache-2.0.txt`), the same text as
MiniJinja's `LICENSE` in that release. MiniJinja ships no `NOTICE` file and
its source files carry no copyright notice, so section 4(c) of the licence
asks nothing to be retained beyond the attribution here. Its author, as its
manifest names the author: Armin Ronacher. Section 4(b) asks every changed
file to say that it was changed: every source file taken from MiniJinja says
so in its header, the crate root naming decision 0030, and each other file
naming the part of MiniJinja it follows and what is changed and atomos's
own, as the list below does.

## What is atomos's own, and what was not taken

**atomos's own, from nothing of MiniJinja's:** `case` (titlecase as Python
has it), `entities` and `html` (HTML's character references as Python's
`html.unescape` reads them), `json` (`tojson` as Python's `json.dumps`
writes it), `numeric` (every conversion between an integer and a float),
`printf` (`|format` as Python's `%` formats, after CPython's
`PyUnicode_Format`, in place of MiniJinja's `format_utils`), `repr` (text as
Python's `repr()` writes it), `textwrap` (`wordwrap` as Python's `textwrap`
wraps) and `unicode` (Python 3.13's Unicode tables), and the tests under
`tests/`. Their headers name no origin.

**Upstream's later fixes, read and taken over:** archreview-r22 read every
change of MiniJinja 3.0.0 to 3.1.0 and of its main branch to `f42734b6e445`
(2026-12-12) against this crate (finding R22-1, whose table of each change
and its state here is the record the watch of roadmap M3.88 starts from).
Of those that apply,
four were not here, and are now, each held by Jinja2's answer rather than
MiniJinja's: the scope of a `set`, `filter` and `autoescape` block's body
(#1041, unreleased), the precedence of a unary sign (3.0.0), folding held
to a kibibyte a value (3.1.0), and safe text kept safe by `+` and `~`
(3.1.0). An unbounded `elif` chain and `if`-expression chain, which
upstream's main still has, are bounded here.

**Upstream's tests:** every input of MiniJinja's `tests/inputs` at that
commit is listed in `tests/fixtures/minijinja/inputs.tsv`: ported as a case
of `tests/fixtures/jinja2/upstream.jsonl`, judged by Jinja2, or named a
reason it is not.

**Not taken,** as nothing of atomos reaches them (decision 0030): blocks and
`super()`, macros and `caller`, the loader and with it `include`, `import`
and `extends`, a second syntax, the debug drawing of a template, the
expression compiler, `str.format`, byte values, the undefined behaviours
other than strict, `serde` both ways, the closure, macro and module objects
of the machine, the macros `context!`, `args!` and `render!`, and the
vendored `self_cell`.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `minijinja:src/debug.rs` -- the debug drawing of a template; nothing of atomos reaches it (decision 0030)
- `minijinja:src/expression.rs` -- the expression compiler; nothing of atomos reaches it (decision 0030)
- `minijinja:src/format_utils.rs` -- `|format`'s formatting, printf's and `str.format`'s; printf's is atomos's own (`src/printf.rs`), `str.format` is not served
- `minijinja:src/loader.rs` -- the loader and with it `include`, `import` and `extends`; nothing of atomos reaches them (decision 0030)
- `minijinja:src/macros.rs` -- `ok!` and `some!`, the try operator without its conversion, a language of their own inside the logic (CONTRIBUTING §5d rule 46); `?` is written in their place, but where it carried a large value through `Try` on the hottest paths -- the lexer's token, 1.6 to 2.4 % of the instructions; the machine's value looked up, 0.2 to 0.3 % -- the result is matched whole (measurement 0517, roadmap M0.166)
- `minijinja:src/syntax.rs` -- a second syntax; nothing of atomos reaches it (decision 0030)
- `minijinja:src/vendor/` -- the vendored `self_cell`; nothing of atomos reaches it

## Files

- `minijinja:src/compiler/ast.rs` -> `src/compiler/ast.rs` -- no nodes for blocks, macros or other templates; constants folded as the parser builds each node, once, to a kibibyte of text a value and a mebibyte a template; an `if` statement's `elif`s a list, not `if`s nested in `else`s
- `minijinja:src/compiler/codegen.rs` -> `src/compiler/codegen.rs` -- no blocks, macros or other templates to lower; the body of a `set`, `filter` or `autoescape` block a scope of its own, as Jinja2 has it
- `minijinja:src/compiler/instructions.rs` -> `src/compiler/instructions.rs` -- no instructions for blocks, macros or other templates
- `minijinja:src/compiler/lexer.rs` -> `src/compiler/lexer.rs` -- Jinja2's delimiters alone, no configurable syntax; a string literal's escapes read as Python reads them; a bracket's balance moved by the table of single characters' operators, not by a macro
- `minijinja:src/compiler/mod.rs` -> `src/compiler/mod.rs` -- without the analysis of a template's names
- `minijinja:src/compiler/parser.rs` -> `src/compiler/parser.rs` -- a chain of operators, filters, lookups or `if` expressions bounded at 1,000 links, beside MiniJinja's 150 levels of nesting, before anything walks the tree; a sign bound as Jinja2's `parse_unary` binds it; its macros written as methods -- a level's chain of operators, a token expected, skipped or looked at, one level nested -- the token expected or skipped named by a pattern, not compared, and the token stream's answer matched whole where the token is kept or looked at
- `minijinja:src/compiler/tokens.rs` -> `src/compiler/tokens.rs` -- its items visible to the crate alone; lines and columns counted in 32 bits
- `minijinja:src/defaults.rs` -> `src/defaults.rs` -- Jinja2's built-ins by their names, those Q-127 added among them
- `minijinja:src/environment.rs` -> `src/environment.rs` -- no loader, no debug mode and no second syntax
- `minijinja:src/error.rs` -> `src/error.rs` -- only the kinds the engine raises; no template's text carried in an error, decision 0018
- `minijinja:src/filters.rs` -> `src/filters.rs` -- Jinja2's filters but `pprint`, `urlize` and `random`, decision 0030; Python's answers where MiniJinja's differed; those Q-127 added among them
- `minijinja:src/functions.rs` -> `src/functions.rs` -- `range`, `dict` and `namespace`, and Jinja2's `cycler` and `joiner` added; `debug()` gone
- `minijinja:src/lib.rs` -> `src/lib.rs` -- the crate's description and its public items; no cargo features, no loader, no `serde`
- `minijinja:src/output.rs` -> `src/output.rs` -- every write bounded at 16 MiB and paid for in fuel
- `minijinja:src/template.rs` -> `src/template.rs` -- a template stands alone, with no blocks, macros or loader
- `minijinja:src/tests.rs` -> `src/predicates.rs` -- Jinja2's tests, named apart from the crate's own tests
- `minijinja:src/utils.rs` -> `src/bounds.rs` -- the size hint taken; the bounds on text and lists and the errors past them atomos's own
- `minijinja:src/utils.rs` -> `src/escaping.rs` -- markupsafe's five entities, as Jinja2 writes them, not MiniJinja's six; text joined as markupsafe's `Markup` joins it
- `minijinja:src/utils.rs` -> `src/splitting.rs` -- lines and words split where Python's `str` splits them
- `minijinja:src/utils.rs` -> `src/undefined.rs` -- Jinja2's `StrictUndefined` the one behaviour
- `minijinja:src/value/argtypes.rs` -> `src/value/argtypes.rs` -- the names of keyword arguments copied out paid for in fuel
- `minijinja:src/value/merge_object.rs` -> `src/value/merge_object.rs` -- each part looked through paid for in fuel
- `minijinja:src/value/mod.rs` -> `src/value/mod.rs` -- no byte values; a value nested at most 100 levels deep, checked once per object when made; equality that refuses an undefined item where Python compares one
- `minijinja:src/value/namespace_object.rs` -> `src/value/namespace_object.rs` -- a namespace that cannot hold itself, equal only to itself
- `minijinja:src/value/object.rs` -> `src/value/object.rs` -- the erased object a trait object, with no `unsafe`
- `minijinja:src/value/ops.rs` -> `src/value/ops.rs` -- Python's answers: integers checked at 128 bits throughout, where MiniJinja wrapped in places, `//` and `%` toward negative infinity, a division by nought refused; a slice and a repetition a list, where MiniJinja's were lazy streams
- `minijinja:src/value/type_erase.rs` -> `src/value/object.rs` -- a trait object, where MiniJinja built a table of functions by hand
- `minijinja:src/vm/context.rs` -> `src/vm/context.rs` -- no closure a macro would capture
- `minijinja:src/vm/fuel.rs` -> `src/vm/fuel.rs` -- the counter the thread's while a render runs, so that work inside a value pays as an instruction does
- `minijinja:src/vm/loop_object.rs` -> `src/vm/loop_object.rs` -- its length always known, and the items beside the current one kept only when asked for
- `minijinja:src/vm/mod.rs` -> `src/vm/mod.rs` -- the fuel always counted, never optional; no blocks, macros or other templates; an instruction one step that moves the counter and returns its error, placed by the loop, not a macro's early return; each family of operators one arm
- `minijinja:src/vm/state.rs` -> `src/vm/state.rs` -- no blocks, macros, temporaries or loaded templates
- own -> `src/case.rs`
- own -> `src/entities.rs`
- own -> `src/html.rs`
- own -> `src/json.rs`
- own -> `src/numeric.rs`
- own -> `src/printf.rs`
- own -> `src/repr.rs`
- own -> `src/textwrap.rs`
- own -> `src/unicode.rs`
