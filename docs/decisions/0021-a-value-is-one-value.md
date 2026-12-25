# 0021 — A value is one value

**Date:** 2026-10-06 · **Status:** superseded in part; accepted (Q-101) —
amends [0017](0017-the-whole-template-language.md) in how a value is
printed, and nothing else of it; the count of values bounded by Q-129, and
`| raw` taken out by Q-126 (both 2026-10-16); the parser a printed value is
placed by superseded by atomos's own, [0126](0126-atomos-yaml.md)
(2026-12-20) · **Paragraphs:** §6, §12, §14b · **Amends:**
[0017](0017-the-whole-template-language.md) (how a value is printed) ·
**Superseded in part by:** [0126](0126-atomos-yaml.md)

**Amended 2026-12-23** (Q-270; [decision 0282](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
section 4, T2; built by roadmap M3.1): the configuration is no longer
rendered, and the mechanism below went with the rendering -- the marks,
the placing of a printed value by the parser, the reading of the text
again event for event, and the two bounds on printed values. "A value is
one value" now holds by construction: the file is read as YAML first, and
a variable's value is inserted into the parsed tree as one node of its
type, never as text, so nothing a value holds can make a key, a line or a
second entry. The body below is the record of what was.

## Context

The configuration is rendered and the text that comes out is parsed. A value
went into that text as it was, so a value with YAML in it was YAML: a `file:`
variable holding `2.4.1` and then `ssh:` with a block under it, printed into
`description:`, gave the configuration an `ssh` block nobody wrote, and it
validated like one. `nginx, openssh-server` printed into `packages: [{{ name }}]`
was two packages. Whoever writes the file or the command's output — a release
script, a CI artifact — need not be whoever wrote the configuration.

## Decision

**Every value is printed as one YAML value**, with no way around it. How
depends on where it lands, read from the rendered text — so a value a loop
prints is placed by the line the loop wrote:

| Where it lands | What it becomes |
| --- | --- |
| Where a value goes: after `key: `, after `- `, as a key, in `[…]` or `{…}` | One whole scalar: text double-quoted and escaped; a number or `true`/`false` bare; `null` for none; a list or a table as a flow collection of those |
| Inside `"…"` | The text, escaped for the double quotes |
| Inside `'…'` | The text, a quote doubled; a line break refused, since single quotes fold it away, and so is a space at either end where the quotes span lines |
| In a block scalar | The text, every further line at the block's indentation; a line break refused in `>`, which folds it into a space |
| In a comment | The text on the comment's one line |
| Anywhere else | Refused, at the value's line and column in the template, with what to write instead |

- **Characters YAML cannot hold, and invisible ones**, are escaped inside double
  quotes and refused where nothing can escape them: control characters, the byte
  order mark, line and paragraph separators, and the characters that change how
  the text around them is shown.
- **Where it lands is the parser's answer.** The rendered text, marks and all,
  is read by the parser the configuration is read with, and a mark is where
  that parser says it is: in a plain scalar, which it must be the whole of —
  otherwise it is against text, `gw-{{ site }}` or `a - {{ v }}`, and refused —
  in a quoted scalar, in a block scalar, in a comment, or where no value can be,
  an anchor, a tag or an alias, which is refused. So is a value first on a block
  scalar's first line that is empty or starts with whitespace, from which YAML
  would read the block's indentation.
- **Then it is held to what was meant.** The text with the values in it is read
  again, and has to be the same YAML event for event: every scalar a value went
  into holding exactly what it held with the value for the mark, a value placed
  where a value goes reading as exactly that value, every comment the same, and
  the parser stopping exactly where it stopped before, if it stopped. Anything
  else is refused at the value. One difference is let through, and is YAML's
  own: a value at the very end of a block scalar ends with the block's chomping,
  as the block's own last line does — `|` keeps one final line break, `|-`
  none, `|+` all — whatever the value ended with.
- **`{% set %}` and `{% filter %}` blocks print as Jinja prints**, because what
  they make is text the template goes on to compare, filter and test; that text
  is then one value where it lands.

## How

The renderer's formatter writes each value as Jinja would. A write that reaches
the output while the formatter is printing — rather than a block's capture —
becomes a mark, a pair of private-use characters around a number, and once the
text is complete each mark is replaced by its value in the form its place needs.
An empty value is no write at all, so it is looked for with a stand-in, and a
render where the stand-in lands in a capture is thrown away and done again with
that value known. The renders thrown away and the one kept share one bound on
the work: a loop of empty values printed into captures is as many renders as
turns, and without the shared bound ten thousand of them took seven seconds and
a hundred thousand minutes. Now thousands of them end at the bound within a
second, refused with what to write instead — print the value only when it is
not empty. A value that cannot be placed is found in the template by
rendering once more and stopping at it, which the engine then places by line
and column — the rendered text is never quoted (0018: a template's text is
no configuration's YAML, whose refusals show their line with every value
masked since D-20261225-0413-6).

A configuration that holds the marking characters itself is refused at the
character; nothing that is not a value can become a mark.

**What it prints is bounded twice** (Q-129). The values a configuration prints
add up to at most 16 MiB of text, as what it renders to does; and it prints at
most **100,000 values**, an item of a list one and the list another. The count
is a bound of its own because a value costs by being one, not by its size: each
is an account in the parser that holds the result to what was meant, so one
list of two million small values, shared, took 3.2 GB to render where its 14.7
MB of text took nothing like it. The values are counted as they are printed, so
a list that holds another many times over is refused when the count passes,
not after it is made, and the refusal names the count:
`it prints more than 100000 values, which no configuration comes near`. Placing
them takes as many steps as there are values: the marks, which are in the order
of the text, are found by halving, and each scalar and comment is asked only
about the marks that start in it — where asking every mark about every scalar
took seven seconds for a hundred thousand values in a list, and seventy for
as many in one block scalar ([measurement
0033](../measurements/0033-placing-many-values.md)).

**`granit-parser`** is the parser: the one `serde-saphyr` reads the
configuration with, at the version it uses — `cargo-deny` refuses a second —
and so a direct dependency on what was already built. The first version of this
placed values with a reader of its own, and a review found it and the parser
disagreeing about where a value was: a value placed as text where YAML read
structure. With the parser itself there is nothing to disagree with.
*Alternative:* a reader of our own, which is what failed, or `saphyr-parser`,
which is not the parser `serde-saphyr` uses. *To drop it:* it goes when
`serde-saphyr` changes its parser, and this follows to the new one.

## Alternatives

**Refuse a printed value with a line break in it.** Stops the first example,
not the second: the renderer does not know whether it is inside a list.

**Leave it**, and say that what a variable reads is trusted like the
configuration. Refused by the owner: whoever writes the file need not be whoever
wrote the configuration.

**Decide the place from the template rather than the rendered text.** A loop
writes lines the template does not have, and a value's place is the line it
ends up on.

**Read the place with a reader of our own.** The first version did, and its
idea of where a plain scalar ends, where a flow collection is, and how far a
block reaches was not the parser's in enough corners that a review found values
read as structure in them.

## What checks it

Property tests in `atomos-template`, with the parser the configuration is read
with as the oracle: for any text — YAML's own characters, control characters,
anything at all — printed after a key, as an entry, as a key, in a flow
collection, inside either quotes, in a block scalar and in a comment, the YAML
reads back as that text in that place and nothing else, or the value is refused.
A second property puts templates together at random from YAML's own pieces —
quotes, indicators, brackets, anchors, tags, block headers, document markers —
and requires that the value read back as itself and the configuration as
nothing else, against what the template reads as with a plain word for the
value. Run as a differential over eight times three hundred thousand such
templates and thirty-seven values against them, it found no value that changed
the configuration's structure; the only differences left were chomping, above.
The `render_config` fuzz target runs the renderer on every input.

## Consequences

`description: {{ release }}` now renders `description: "2.4.1"`, and
`name: gw-{{ site }}` is an error that says to write `name: "gw-{{ site }}"`.

Structure comes in as structure: a list or a table is printed as one, and YAML
a command prints is read as YAML with `parse: yaml` (Q-073) before it is a
value. `| raw` printed a value as the engine wrote it, meant as YAML, until
Q-126 took it out (2026-10-16): no example and no test needed it for anything
else, and it was the one way left for text to become structure.
