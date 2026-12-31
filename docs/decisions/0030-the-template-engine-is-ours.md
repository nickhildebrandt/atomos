# 0030 — The template engine is atomos's own

**Date:** 2026-10-11 · **Status:** accepted; how a list or a table prints
settled by Q-126, the built-ins it has by Q-127 (2026-10-16) ·
**Questions:** Q-104, Q-126, Q-127 · **Supersedes in part:**
[0014](0014-minijinja-for-templates.md) (the engine)

## Context

Decision 0014 took MiniJinja 2.24 to render templates. Fuzzing the configuration
found three faults in it that template text reaches — a repeated sequence's
length multiplied unchecked, an empty one repeated walked as that many turns of
nothing, a long one printed walked to its end after the output had refused it
— and the owner chose not to report them but to carry the fix (Q-104): the
published release copied into the repository, one patch beside it, until a
release mended them.
3.0.0, checked the day before, mended two its own way and not the third, and
brought a new allocation of its own.

> **Amended 2026-12-24** (recordsconform; the owner's correction of
> 2026-10-07, owner register N00039): the paragraph above misstates
> Q-104. The owner did not choose to leave the faults unreported: his
> decision was to carry the fix **and** report it upstream, the report
> being part of it, as a fuzz target that keeps finding the same known
> crash stops being read; on 2026-10-07 he asked for the settled entry to
> say so. The record had it the other way, and the register took it over
> from there (D-20261007-0000, back-registered). No report sent upstream
> is on record in the repository. The decision of 2026-10-11 below is unchanged by
> it: the engine is atomos's own, and nothing is carried any more.

On 2026-10-11 the owner decided the copy becomes **a crate of atomos's own**:
gone through completely and optimised as far as it goes, held to this
repository's standards, tested to a very large coverage, faster and sturdier,
every fault a template can reach removed — carefully, well and sensibly. The
patch becomes part of it, and Q-104 is closed: no waiting for a release, and
no copy to carry forward.

## Decision

**`atomos-jinja`**, in `crates/`: MiniJinja 2.24.0's source, by Armin Ronacher
under the Apache License 2.0, taken whole and then changed. The licence asks
three things of a changed copy, and each is met: the repository's `LICENSE` is
the same licence; every file keeps the author's name and says it was changed
and where the change is recorded, which is here; MiniJinja has no `NOTICE` to
carry. `atomos-template` renders with it, and it depends on nothing — not even
`serde`, which MiniJinja needed.

*Amended 2026-12-22* (roadmap M3.88): the crate's `ATTRIBUTION.md`
says where the code comes from, under which licence, and which upstream file
each module follows; each file's header names the part of MiniJinja it
follows, that it was changed and what is atomos's own, and points to that
file, which points here; the crate root names this decision itself. The form
is `atomos-event-loop`'s, the one M3.88 brings every adopted crate to.

**What it is, stated so that it can be checked against the code:**

| | |
| --- | --- |
| **A name nobody set is a refusal** | Jinja2's `StrictUndefined`, and the only way the engine has. The lenient undefined remains where Jinja2 is lenient whatever it is configured to be: the missing `else` of an if expression, and an argument not given |
| **Nothing is escaped** | Unless `{% autoescape %}` says so, by the truth of what it is given. *Amended 2026-12-21* (the website's review, M14.47): an environment may say every template it compiles is HTML (`Environment::set_html_escaped`, Jinja2's `autoescape=True`), and then every value is escaped wherever it is printed, `{% autoescape false %}` alone turning it off; the website renders with it, configuration files never |
| **The final line break is kept** | And nothing else is trimmed: no `trim_blocks`, no `lstrip_blocks`; `-` takes whitespace, as written |
| **The work is bounded, always** | Fuel: one unit per instruction; one per 64 bytes of text written, made, or read at once — compared, searched, counted, handed to a filter; one per item of a list made, and per item, key or part anything inside an instruction goes through — a comparison, a filter, a table's keys copied out, a chain's parts looked through ([measurement 0032](../measurements/0032-paying-for-work-inside-values.md)). 50 million unless the caller says otherwise. The counter is the thread's while a render runs, so that work deep inside a value pays as an instruction does; work that runs out there stops short, and the render ends as out of fuel, never with what it answered. *Amended 2026-12-26* (jinjafuel, adoptedoptimise strand jinja, findings 1, 4 and 10; [measurement 0419](../measurements/0419-the-fuel-wall.md)): fuel prices work, not bytes. A walk over text pays by what it does with each byte, at one rate table (`src/vm/fuel.rs`, each rate's measurement beside it): 64 bytes a fuel copied, compared or counted, 16 searched for a needle, 4 read a character at a time -- Unicode's tables, quoting, escaping, a width -- and 2 transformed: read as markup, laid into lines, mapped to another case or escaped a byte into several (`striptags`, `wordwrap`, `upper`, `urlencode`); a float written out pays 8, a call of a filter, a test or a function 1 besides its instruction, and each comparison that orders two values -- a sort's, a set's, a table's look-up -- 1; work a filter does with each item pays as the template doing it would: an item `select` tests its instruction and its call, an addition of `sum` and each part of an attribute's path a filter looks up an instruction each, the path read a character at a time, a field of `format` a call. The default fuel then ends any render within about a second on a build VM, where a plain loop of instructions takes a third of one; before, a loop of `|string` over floats ran 96 seconds and `striptags` over character references 74 |
| **What it makes is bounded** | Text at 16 MiB — made, written, captured; a list, and a call's arguments, at 100,000 items; a value at 100 levels of nesting, walked once per object when made; a namespace cannot hold itself; frames at 500 deep; in the parser, nesting at 150 and a chain of operators, filters or lookups at 1,000 links. *Amended 2026-12-23* (jinjasound, archreview-r22 R22-1 and r30 R30-6): a chain of `if` expressions counts against the 1,000 links as every chain does, and a chain of `elif` nests nothing, its branches a list; what the bounds allow compiles, renders and is dropped on 1 MiB of stack. *Amended 2026-12-30* (jinjadepth, ESC-19; [measurement 0546](../measurements/0546-the-template-engine-s-depth.md)): the tree is bounded where it is made, not by what the parser counts. Every node, a statement's or an expression's, knows its depth, one more than the deepest it holds, and one deeper than 1,000 levels is refused as a syntax error on the line of the leaf its deepest path ends in, however many lines the nesting spans (REQ-TEMPLATE-7): the code generator and the tree's drop, which recurse over it, never go deeper. The 1,000 links were counted by the parser on the chains it knew of, and missed three -- the filters of a `{% filter %}` block and of a `{% set %}` block's head, and the attributes a `{% set %}` sets -- whose nesting no bound held, and comparisons, and `is not` two levels a link counted as one; constants folded to one are one level, however long their chain. The parser's own recursion stays at 150, every way it recurses counted, a nested `else` of an `if` expression read in a loop. MiniJinja 3.1.0 bounds its parser's recursion at 150 alone. Constant folding, before a render, makes no value of an operator's that is a list or a table or holds more than 1 KiB of text, and at most 1 MiB of text for one template, each value once; the rest is the render's, bounded and paid for. Case mapping (`upper`, `lower`, `title`, `capitalize`) makes its result whole before the bound on text holds it: up to three times its input, 48 MiB for a moment where 16 MiB of text triples, before the render refuses it |
| **A template stands alone** | No loader, so no `include`, `import` or `extends`; no macros, no blocks. 0014's third behaviour, now the engine's shape rather than its configuration |
| **Python's answers** | Where the engine could answer otherwise than Jinja2 on Python, it answers as Python: string escapes, the order of call arguments, `//` and `%` toward negative infinity, `round` to even on the exact value, `\|format` as `%`, a float as its `repr`, a list or a table as `repr` writes it — text in it quoted and escaped as Python does, by Python's own table of the characters it calls printable (Unicode 15.1, Python 3.13's) — space and line breaks as `str` has them, in `trim`, `title`, `split`, `indent` and between a tag's words, and text read into a number with a digit of any script, `capitalize` and `title` as `str` has them, a namespace, a loop or a function equal only to itself — with integers of 128 bits, where Python's have no end *Amended 2026-12-31* (handgenerators, roadmap M0.173; [decision 0205](0205-the-central-search-s-names-index.md)'s one version of Unicode): the tables of what Python calls printable, a word's, a decimal digit and space are Python's own definitions over the tree's one Unicode Character Database, 18.0.0, made by the lint stage's generator (`atomos_conformance::character_database`) and no longer Python 3.13's Unicode 15.1 tables written by a program run by hand; a character Unicode assigned after the Python Jinja2 runs on answers as the tree's version says (`unicode-version`), and the oracle tests hold every other character to Python. The difference a template shows: such a character -- U+088F ARABIC LETTER NOON WITH RING ABOVE among them -- in a list or a table written as `repr` writes it prints itself where Jinja2 on Python 3.13 writes `\u088f`; and `wordcount`, `wordwrap` and a number read take it as the tree's version classes it, a letter or a digit (the Garay digits, of Unicode 16.0) |

**What was taken out** is what atomos never reached: blocks and `super()`,
macros and `caller`, the loader, a second syntax, the debug drawing — which
carried the whole template's text into every syntax error, against
[0018](0018-what-a-template-error-says.md) — `str.format`, byte values, the
undefined behaviours other than strict, six kinds of error nothing raised, and
two things that were MiniJinja's rather than Jinja2's: `pprint` in Rust's
debugging form and a `debug()` function. Its source went from about 24,600
lines to about 14,800.

**What was found and mended** — besides the three Q-104 faults — by reading
every line, by checking every answer against Jinja2, by fuzzing and by an audit
of every operation that can overflow: panics a template could cause (a range
running backwards from the largest integer, a step of the smallest, two values
holding errors compared, an integer rounded at a remainder past half of `i128`,
a syntax error past column 65,535), wrong answers given silently (`u128::MAX *
u128::MAX` was 1, `-2**127` came out positive, `'nan'|float|int` was 0, `5 //
-3` was −1, `1` and `1.0` were equal and hashed apart), work and memory without
bound (`[1] * 10**18` never ended, doubling text filled the memory in some
thirty steps, `[1]|batch(49000000, 0)` reserved 1.2 GB within the fuel), work
one instruction did inside its values without paying for it (a `*` of long text
pushed fourteen million arguments, two lists sharing their items compared as
often as they shared them — a hundred levels allow more steps than ever end —
text compared, counted or searched in a loop for hours within the fuel, a sort
lowering both keys at every comparison), a namespace equal to another that
printed alike and NaNs grouped as one, a deadlock (a namespace printed while it
held itself), stack overflows (a long chain of unary operators, values nested
without end, a loop's target in thousands of brackets), and a depth check that
took one object for another where memory was reused — a value 102 deep passed
as 3. Each is a test now.

*Amended 2026-12-23* (jinjasound, archreview-r22 R22-1, archreview-r30
R30-6): an adversarial reading against Jinja2 found the language otherwise
in places no recorded case reached, and each is mended to Jinja2's answer
with cases Jinja2 judges. The body of a `set`, `filter` and `autoescape`
block, and a loop's `else`, is a scope of its own, as in Jinja2: a name set inside no longer
changed the name outside (`{% set port = 80 %}{% filter indent %}{% set
port = 8080 %}...` left `port` at 8080), and the block's filter is applied
within it, reading what the body set. A sign binds as Jinja2's
`parse_unary`: `-x.y` is `-(x.y)`, no longer refused; a test's argument
without brackets takes none, as Jinja2's (`x is divisibleby -3` is a test
without its argument). Safe text stays safe under `+`, `*`, a slice and an
index, and under `~` where the template is escaped, the plain operand
escaped, as markupsafe's `Markup`. A slice of a sequence is a list,
compared and ordered as one, no longer a stream `<` refused, as a list
repeated by `*` is, and lists joined by `+` are ordered as one; a sequence
that does not say its length is gathered first, no longer taken as empty.
A list or a table written as a literal is held to the bound on a list's
items, folded or not, as every list the engine makes is. A line or column
is counted in 32 bits, no longer stopping at 65,535. And five a
differential test and MiniJinja's own inputs found: `join` of an undefined
item is refused, no longer written as nothing; `title` lowers a word as
one text, so that a capital sigma ending it becomes the final sigma;
`sort` by several attributes lowers each unless `case_sensitive`, no
longer none; `==`, `!=` and `in` refuse an undefined item inside a list or
a table where Python compares it (`[x] == [0]`), no longer answering
false; and `round` of a truth is an integer, as Python's.

## What holds it to Jinja2

**`tests/jinja2.rs`: 15,892 recorded cases**, each a template and what this
engine answers, in twelve files — the language, its corners, undefined values,
a matrix of every operator and filter against every kind of value, tables,
edges and bounds, line breaks, `%` formatting, float printing, and the
built-ins Q-127 added against a spread of values and arguments. Jinja2 3.1.6
answers 14,836 of them alike. The other 1,056 each name the difference below,
with Jinja2's answer beside it; a difference that is not named fails, and so
does a name nobody explains. An ignored test asks Jinja2 again for every case
and fails where it now answers otherwise — the `oracle` stage runs it.
*Amended 2026-12-23* (jinjasound): two corpora more -- `markup`, safe text
and escaping in both of the engine's modes, a case rendering with every
template HTML where it says `html`; and `upstream`, each input of
MiniJinja's own tests in this language ported once, which
`tests/fixtures/minijinja/inputs.tsv` lists beside the reason for each
input not ported. And a differential test beside the recorded cases
(decision 0259): templates drawn from a grammar of the language, rendered
by the engine and by Jinja2, any difference a finding -- a short run with a
fixed seed in the `oracle` stage, and the same test with more cases and other
seeds as the long run of the router's VM. Its Jinja2
compiles without its folding (`optimized=False`), whose mistakes
`jinja2-mistake` names and a drawn template would meet at random.

| Difference | What it is | Cases |
| --- | --- | --- |
| `list-not-generator` | a filter gives a list where Jinja2 gives a generator | 385 |
| `refused-not-iterated` | refused at once where Jinja2 refuses once it is iterated | 286 |
| `tuple-is-list` | a tuple is a list, and prints as one | 99 |
| `table-order` | a table is in the order of its keys, not the order it was written in | 66 |
| `range-is-list` | `range()` is the list of its numbers | 72 |
| `extra-here` | a filter or test this engine has and Jinja2 does not; *amended 2026-12-23*: or an argument or a form of a statement it takes and Jinja2 refuses (MiniJinja's `round_method.txt` and `namespace.txt`) | 56 |
| `builtin-not-here` | a Jinja2 filter or function this engine leaves out: `pprint`, `urlize`, `random`, `lipsum` | 33 |
| `integers-128-bits` | an integer ends at 128 bits | 30 |
| `python-objects` | Python's methods and objects are not here, and print otherwise | 16 |
| `bounded` | refused past a bound: 100,000 items, 16 MiB of text, a width of 65,535 | 14 |
| `refused-strictly` | refused where Jinja2 lets an undefined value or a mistake through | 16 |
| `one-template` | a template stands alone: no macros, blocks, includes or imports | 6 |
| `unordered-key` | a namespace, a loop or a function is no table's key: a table orders its keys, and these have no order | 4 |
| `unicode-version` | a character Unicode assigned after the Python Jinja2 runs on is printed, matched, read and cased as the tree's one newer version says (*amended 2026-12-31*, handgenerators: before, a letter's case alone) | 2 |
| `no-complex-numbers` | a power that would be a complex number is refused | 2 |
| `no-unicode-tables` | a character named by Unicode's name, `\N{...}`, is refused | 1 |
| `no-surrogates` | an escape of half a UTF-16 pair is refused: text holds characters, where Python's holds the halves (*added 2026-12-23*, MiniJinja's `string_escapes_unicode.txt`) | 1 |
| `jinja2-mistake` | Jinja2 answers wrongly: `(-1) ** e` is `-(1 ** e)` in the code it writes, and (*amended 2026-12-23*) its `~` joins safe text as plain text where it folds constants or where an `autoescape` block's switch is a name, though its render joins safe text as markup | 6 |

`table-order` stays on purpose (Q-126): a table keeps its keys in order, and
what a configuration hands the engine is in that order already, so only a table
written inside a template prints otherwise than Jinja2 prints it — the same in
every build — and keeping the order it was written in would need a second kind
of table, in the engine and before it.

`builtin-not-here` is what of Jinja2's library the engine leaves out on
purpose (Q-127): `random` and `lipsum` answer by chance, and a configuration
rendered twice is the same file (§13); `pprint` and `urlize` are Python's
pretty printer and a finder of links for web pages, with long rules and no use
here. Everything else of Jinja2's is there — every filter and test, and the
functions `range`, `dict`, `namespace`, `cycler` and `joiner` — the ones that
need Python's own rules done as Python does them: `wordwrap` cuts words as
`textwrap` does, `striptags` reads character references as `html.unescape`
does, `tojson` writes as `json.dumps` does, keys sorted and every character
past ASCII escaped.

Nine more ignored tests run every character there is through the engine and
through Jinja2 and fail at the first that answers otherwise: printed inside a
list, counted by `wordcount`, wrapped by `wordwrap` beside a hyphen, stripped
of the tags around it, trimmed, read into a number, written in JSON and quoted
for a URL — and every character reference, by number and by each of HTML's
names. They hold the engine's tables of what Python's Unicode says —
printable, `\w`, `\d` and each digit's value, space — and of HTML's
references to the Python Jinja2 runs on. A newer Python with newer Unicode
fails them for the characters added since, and the tables are generated again
as `src/unicode/mod.rs` says. *Amended 2026-12-31* (handgenerators, roadmap
M0.173): the tables are the tree's one version's, 18.0.0, made by the lint
stage's generator from the Unicode Character Database the tree holds, so the
four tests of printing, `wordcount`, `wordwrap` and reading a number compare
each character on its own and let it part from Jinja2 only where the Python
Jinja2 runs on leaves it unassigned (`unicode-version`), and the three of
stripping tags, trimming and character references write their answers in
JSON, whose escapes are ASCII's, so that what each Python calls printable
plays no part in them; a newer Python leaves fewer such characters, and a
tree's newer database is taken in by `cargo xtask build unicode`.

Case is the one place the engine keeps Rust's Unicode, which is newer: Python
3.13 has 15.1, and 55 letters Unicode 16 gave a case — an old Latin letter's new
capital among them — change case here and not in Jinja2 (`unicode-version`).
Python's own case tables would take the final sigma's rules and the tables
they read with them, for letters no configuration holds. The ninth test runs
every character through `upper`, `lower`, `title` and `capitalize` and allows
a difference only where Python leaves the character as it is: any other fails
it, and once Python catches up, so does the last of these. *Amended
2026-12-31* (handgenerators, roadmap M0.173): a titlecase that is not the
uppercase is the tree's one version's, 18.0.0, from the table the lint
stage's generator makes of `SpecialCasing.txt` and `UnicodeData.txt`; upper
and lower case, and the titlecase of every other character, are still Rust's,
of the Unicode its standard library is built with, so a character whose case
a version between Rust's and the tree's changed is cased as Rust's says until
the case mappings are tabled too.

**`tests/api.rs`**, 54 tests of what a caller uses: the environment, the
formatter, the fuel — that work inside a value is paid for, and that a render
which runs out there says so and nothing else, at every fuel — the bounds,
errors and where they point, values of every kind and objects of every shape.
**`tests/properties.rs`**, six properties over generated values and templates:
equal values hash alike, the order is total and agrees with equality, a float
prints as the shortest text that reads back, integers print as Rust writes
them, and no template makes the engine panic. Forty-four unit tests where a
part is best tested alone. Line coverage is 97.4 %; what is left is
`unreachable!` on the code generator's own invariants and trait methods nothing
in atomos calls.
*Amended 2026-12-27* (block coverjinja, roadmap M0.392): no `unreachable!` is
left, and every line is covered. What could not fail is a type now: the code
generator patches only jumps it added (a pending jump, taken when patched),
an assignment's target is a type of its own rather than any expression, the
folding takes only the nodes it folds, the lexer holds the tag it is inside
rather than a stack, an instruction's line is looked up without a case for
none, and a number hashes as its own type. What rests on one part keeping
another's rule -- the machine's stack, its frames, captures, `autoescape`
blocks, a body read inside a tag -- answers an error, never a panic: the
engine's own kind `Defect` ("defect of the engine", with the rule broken),
each tested alone. No template can cause one, so the fuzz target and the
property test that no template makes the engine panic take a `Defect` for a
finding, as they take a panic.

**The fuzz target `render_template`** gives any text to the engine as a
template, against a context holding a value of every kind, and requires it to
render or refuse — never panic, never hang past the fuel — and to render the
same twice. It found the deadlock, both stack overflows, the rounding
overflow and the depth check's mistaken objects — the last as a template that
rendered differently twice in one process — and the splat that took seconds
within the fuel, which led to the rest of the work inside values; each is a
test, and each but the depth check's a seed in its corpus.

## Alternatives

- **Keep carrying the patched copy**, as §4 provides. The patch mended three
  faults; going through the engine found many times that many, and carrying
  them would have meant a patch as large as the engine.
- **Move to MiniJinja 3.x.** Checked: it leaves the third fault and adds an
  allocation of its own; what was found since would have been checked against
  it one by one, and carried where it was still there.
- **Write an engine from nothing.** What MiniJinja gets right — most of it —
  would have been learned again; taken over, it is ours to keep right.
- **Another engine.** 0014's reasons stand against `tera` and `handlebars`.

## Consequences

MiniJinja's fixes no longer arrive by themselves, and nobody needs them to:
the engine is held to Jinja2 directly, by the recorded cases and the oracle
that asks Jinja2 again, rather than through MiniJinja's authors.
*Amended 2026-12-22* (the coordinator, under
[decision 0149](0149-the-event-loop-adopted-from-calloop.md)'s CONTRIBUTING
rule 4, the later and general rule): MiniJinja is watched all the same, as
all adopted code whose files follow another's crate is. Watching asks only
that a release which changes a followed file be read, and what matters taken
over; it is no compatibility with MiniJinja. The Jinja2 oracle compares
answers, not robustness: a MiniJinja fix for a panic or an unbounded loop in
code the engine still shares would pass it unseen. The row of
`ci/adopted.tsv` and `ci/adopted/minijinja.sha256` are roadmap M3.88's;
`crates/atomos-jinja/ATTRIBUTION.md` names the files they will keep.
*Amended 2026-12-24* (block originmanifest, roadmap M0.377; [decision
0125](0125-atomos-syscall.md)'s amendment of that day): `ci/adopted.tsv` is
deleted and no row of M3.88's comes; the crate's manifest declares
MiniJinja in `[package.metadata.atomos.origin]`, `ci/adopted/minijinja.sha256`
keeps the files followed, stage 1's rule C-ORIGIN-1 holds the two to
`ATTRIBUTION.md`, and the register is derived from the manifests.

The copy and its patch are gone, and with them the rule for carrying a
dependency's fix and the directory it lived in (the owner, 2026-10-16). The
workspace has twenty crates (§5), the new one depending on nothing and
`atomos-template` on it.

Templates are no slower ([measurement 0031](../measurements/0031-the-template-engine.md)):
`|format` a quarter to a third faster than MiniJinja, a filter applying a
filter faster, loops as fast within what the build's code layout moves them,
compiling 1–10 % slower.

Reversing this means taking a MiniJinja release again and losing every
mend above that it does not have — the recorded cases would say which.
