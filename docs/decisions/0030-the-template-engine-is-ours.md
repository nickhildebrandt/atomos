# 0030 — The template engine is atomos's own

**Date:** 2026-10-11 · **Status:** accepted · **Questions:** Q-104 · **Amends:**
[0014](0014-minijinja-for-templates.md)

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

**What it is, stated so that it can be checked against the code:**

| | |
| --- | --- |
| **A name nobody set is a refusal** | Jinja2's `StrictUndefined`, and the only way the engine has. The lenient undefined remains where Jinja2 is lenient whatever it is configured to be: the missing `else` of an if expression, and an argument not given |
| **Nothing is escaped** | Unless `{% autoescape %}` says so, by the truth of what it is given |
| **The final line break is kept** | And nothing else is trimmed: no `trim_blocks`, no `lstrip_blocks`; `-` takes whitespace, as written |
| **The work is bounded, always** | Fuel: one unit per instruction; one per 64 bytes of text written, made, or read at once — compared, searched, counted, handed to a filter; one per item of a list made, and per item, key or part anything inside an instruction goes through — a comparison, a filter, a table's keys copied out, a chain's parts looked through ([measurement 0032](../measurements/0032-paying-for-work-inside-values.md)). 50 million unless the caller says otherwise. The counter is the thread's while a render runs, so that work deep inside a value pays as an instruction does; work that runs out there stops short, and the render ends as out of fuel, never with what it answered |
| **What it makes is bounded** | Text at 16 MiB — made, written, captured; a list, and a call's arguments, at 100,000 items; a value at 100 levels of nesting, walked once per object when made; a namespace cannot hold itself; frames at 500 deep; in the parser, nesting at 150 and a chain of operators, filters or lookups at 1,000 links |
| **A template stands alone** | No loader, so no `include`, `import` or `extends`; no macros, no blocks. 0014's third behaviour, now the engine's shape rather than its configuration |
| **Python's answers** | Where the engine could answer otherwise than Jinja2 on Python, it answers as Python: string escapes, the order of call arguments, `//` and `%` toward negative infinity, `round` to even on the exact value, `\|format` as `%`, a float as its `repr`, `capitalize` and `title` as `str` has them, a namespace, a loop or a function equal only to itself — with integers of 128 bits, where Python's have no end |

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

## What holds it to Jinja2

**`tests/jinja2.rs`: 11,344 recorded cases**, each a template and what this
engine answers, in eleven files — the language, its corners, undefined values,
a matrix of every operator and filter against every kind of value, tables,
edges and bounds, line breaks, `%` formatting and float printing. Jinja2 3.1.6
answers 9,950 of them alike. The other 1,394 each name the difference below,
with Jinja2's answer beside it; a difference that is not named fails, and so
does a name nobody explains. An ignored test asks Jinja2 again for every case
and fails where it now answers otherwise — the `oracle` stage runs it.

| Difference | What it is | Cases |
| --- | --- | --- |
| `table-order` | a table is in the order of its keys, not the order it was written in | 396 |
| `list-not-generator` | a filter gives a list where Jinja2 gives a generator | 383 |
| `refused-not-iterated` | refused at once where Jinja2 refuses once it is iterated | 285 |
| `builtin-not-here` | a Jinja2 filter or test this engine does not have | 77 |
| `tuple-is-list` | a tuple is a list, and prints as one | 69 |
| `extra-here` | a filter or test this engine has and Jinja2 does not | 47 |
| `collection-quotes` | text inside a list or table prints in double quotes | 38 |
| `range-is-list` | `range()` is the list of its numbers | 34 |
| `integers-128-bits` | an integer ends at 128 bits | 19 |
| `python-objects` | Python's methods and objects are not here, and print otherwise | 13 |
| `bounded` | refused past a bound: 100,000 items, 16 MiB of text, a width of 65,535 | 11 |
| `refused-strictly` | refused where Jinja2 lets an undefined value or a mistake through | 8 |
| `one-template` | a template stands alone: no macros, blocks, includes or imports | 6 |
| `unordered-key` | a namespace, a loop or a function is no table's key: a table orders its keys, and these have no order | 4 |
| `no-complex-numbers` | a power that would be a complex number is refused | 2 |
| `no-unicode-tables` | what needs Unicode's names or its printable set is refused | 1 |
| `jinja2-mistake` | Jinja2 answers wrongly: `(-1) ** e` is `-(1 ** e)` in the code it writes | 1 |

Three of them are open questions rather than settled differences:
`collection-quotes` and `table-order` are how a list or table prints, which
`| raw` relies on (Q-126), and `builtin-not-here` is what of Jinja2's library
the engine should have (Q-127).

**`tests/api.rs`**, 54 tests of what a caller uses: the environment, the
formatter, the fuel — that work inside a value is paid for, and that a render
which runs out there says so and nothing else, at every fuel — the bounds,
errors and where they point, values of every kind and objects of every shape.
**`tests/properties.rs`**, six properties over generated values and templates:
equal values hash alike, the order is total and agrees with equality, a float
prints as the shortest text that reads back, integers print as Rust writes
them, and no template makes the engine panic. Thirty-three unit tests where a
part is best tested alone. Line coverage is 97.4 %; what is left is
`unreachable!` on the code generator's own invariants and trait methods nothing
in atomos calls.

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
