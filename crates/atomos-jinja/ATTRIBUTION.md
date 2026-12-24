# Attribution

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
Upstream is watched all the same, as CONTRIBUTING's rule 4 watches all
adopted code whose files follow another's crate (decision 0030 as amended on
2026-12-22): the Jinja2 oracle compares answers, not robustness, so a
MiniJinja release that changes a file named below is to be read, and what
matters taken over. The row of `ci/adopted.tsv` that makes such a release a
dated work item of `ci/adopted.py watch`, with `ci/adopted/minijinja.sha256`,
is roadmap M3.88's, still to be written.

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

## What was taken, file by file

One line per module of this crate and the upstream files it follows.

- the crate root -- `src/lib.rs` (the crate's description and its public
  items; no cargo features, no loader, no `serde`).
- `compiler` -- `src/compiler/mod.rs` (without the analysis of a template's
  names).
- `compiler::ast` -- `src/compiler/ast.rs` (no nodes for blocks, macros or
  other templates; constants folded as the parser builds each node, once,
  to a kibibyte of text a value and a mebibyte a template; an `if`
  statement's `elif`s a list, not `if`s nested in `else`s).
- `compiler::codegen` -- `src/compiler/codegen.rs` (no blocks, macros or
  other templates to lower; the body of a `set`, `filter` or `autoescape`
  block a scope of its own, as Jinja2 has it).
- `compiler::instructions` -- `src/compiler/instructions.rs` (no
  instructions for blocks, macros or other templates).
- `compiler::lexer` -- `src/compiler/lexer.rs` (Jinja2's delimiters alone,
  no configurable syntax; a string literal's escapes read as Python reads
  them).
- `compiler::parser` -- `src/compiler/parser.rs` (a chain of operators,
  filters, lookups or `if` expressions bounded at 1,000 links, beside
  MiniJinja's 150 levels of nesting, before anything walks the tree; a
  sign bound as Jinja2's `parse_unary` binds it).
- `compiler::tokens` -- `src/compiler/tokens.rs` (its items visible to the
  crate alone; lines and columns counted in 32 bits).
- `defaults` -- `src/defaults.rs` (Jinja2's built-ins by their names, those
  Q-127 added among them).
- `environment` -- `src/environment.rs` (no loader, no debug mode and no
  second syntax).
- `error` -- `src/error.rs` (only the kinds the engine raises; no template's
  text carried in an error, decision 0018).
- `escaping` -- `src/utils.rs` (markupsafe's five entities, as Jinja2
  writes them, not MiniJinja's six; text joined as markupsafe's `Markup`
  joins it).
- `bounds` -- `src/utils.rs` (the size hint taken; the bounds on text and
  lists and the errors past them atomos's own).
- `splitting` -- `src/utils.rs` (lines and words split where Python's `str`
  splits them).
- `undefined` -- `src/utils.rs` (Jinja2's `StrictUndefined` the one
  behaviour).
- `filters` -- `src/filters.rs` (Jinja2's filters but `pprint`, `urlize` and
  `random`, decision 0030; Python's answers where MiniJinja's differed;
  those Q-127 added among them).
- `predicates` -- `src/tests.rs` (Jinja2's tests, named apart from the
  crate's own tests).
- `functions` -- `src/functions.rs` (`range`, `dict` and `namespace`, and
  Jinja2's `cycler` and `joiner` added; `debug()` gone).
- `macros` -- `src/macros.rs` (`ok!` and `some!` alone).
- `output` -- `src/output.rs` (every write bounded at 16 MiB and paid for
  in fuel).
- `template` -- `src/template.rs` (a template stands alone, with no blocks,
  macros or loader).
- `value` -- `src/value/mod.rs` (no byte values; a value nested at most 100
  levels deep, checked once per object when made; equality that refuses an
  undefined item where Python compares one).
- `value::argtypes` -- `src/value/argtypes.rs` (the names of keyword
  arguments copied out paid for in fuel).
- `value::merge_object` -- `src/value/merge_object.rs` (each part looked
  through paid for in fuel).
- `value::namespace_object` -- `src/value/namespace_object.rs` (a namespace
  that cannot hold itself, equal only to itself).
- `value::object` -- `src/value/object.rs`, `src/value/type_erase.rs` (the
  erased object a trait object, with no `unsafe`, where MiniJinja built a
  table of functions by hand).
- `value::ops` -- `src/value/ops.rs` (Python's answers: integers checked at
  128 bits throughout, where MiniJinja wrapped in places, `//` and `%`
  toward negative infinity, a division by nought refused; a slice and a
  repetition a list, where MiniJinja's were lazy streams).
- `vm` -- `src/vm/mod.rs` (the fuel always counted, never optional; no
  blocks, macros or other templates).
- `vm::context` -- `src/vm/context.rs` (no closure a macro would capture).
- `vm::fuel` -- `src/vm/fuel.rs` (the counter the thread's while a render
  runs, so that work inside a value pays as an instruction does).
- `vm::loop_object` -- `src/vm/loop_object.rs` (its length always known, and
  the items beside the current one kept only when asked for).
- `vm::state` -- `src/vm/state.rs` (no blocks, macros, temporaries or loaded
  templates).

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
