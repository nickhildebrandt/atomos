# 0021 — A value is one value

**Date:** 2026-10-06
**Status:** accepted (Q-101) — amends [0017](0017-the-whole-template-language.md)
in how a value is printed, and nothing else of it
**Paragraphs:** §6, §12, §14b

## Context

The configuration is rendered and the text that comes out is parsed. A value
went into that text as it was, so a value with YAML in it was YAML: a `file:`
variable holding `2.4.1` and then `ssh:` with a block under it, printed into
`description:`, gave the configuration an `ssh` block nobody wrote, and it
validated like one. `nginx, openssh-server` printed into `packages: [{{ name }}]`
was two packages. Whoever writes the file or the command's output — a release
script, a CI artifact — need not be whoever wrote the configuration.

## Decision

**Every value is printed as one YAML value, unless the template says `| raw`.**
How depends on where it lands, read from the rendered text — so a value a loop
prints is placed by the line the loop wrote:

| Where it lands | What it becomes |
| --- | --- |
| Where a value goes: after `key: `, after `- `, as a key, in `[…]` or `{…}` | One whole scalar: text double-quoted and escaped; a number or `true`/`false` bare; `null` for none; a list or a table as a flow collection of those |
| Inside `"…"` | The text, escaped for the double quotes |
| Inside `'…'` | The text, a quote doubled; a line break refused, since single quotes fold it away |
| In a block scalar | The text, every further line at the indentation of the line it starts on |
| In a comment | The text on the comment's one line |
| Anywhere else | Refused, at the value's line and column in the template, with what to write instead |

- **Characters YAML cannot hold, and invisible ones**, are escaped inside double
  quotes and refused where nothing can escape them: control characters, the byte
  order mark, line and paragraph separators, and the characters that change how
  the text around them is shown.
- **A refusal wherever the reader cannot be sure.** After `a - ` or `text, `
  outside brackets, a quoted value would be the tail of a longer plain scalar,
  which a `#` inside it could cut short. Those places are refused rather than
  guessed at. So is a value first on a block scalar's first line that is empty
  or starts with whitespace, from which YAML would read the block's indentation.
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
that value known. A value that cannot be placed is found in the template by
rendering once more and stopping at it, which the engine then places by line
and column — the rendered text is never quoted (0018).

A configuration that holds the marking characters itself is refused at the
character; nothing that is not a value can become a mark.

## Alternatives

**Refuse a printed value with a line break in it.** Stops the first example,
not the second: the renderer does not know whether it is inside a list.

**Leave it**, and say that what a variable reads is trusted like the
configuration. Refused by the owner: whoever writes the file need not be whoever
wrote the configuration.

**Decide the place from the template rather than the rendered text.** A loop
writes lines the template does not have, and a value's place is the line it
ends up on.

## What checks it

Property tests in `atomos-template`, with the parser the configuration is read
with as the oracle: for any text — YAML's own characters, control characters,
anything at all — printed after a key, as an entry, as a key, in a flow
collection, inside either quotes, in a block scalar and in a comment, the YAML
reads back as that text in that place and nothing else, or the value is refused.
The `render_config` fuzz target runs it on every input.

## Consequences

`description: {{ release }}` now renders `description: "2.4.1"`, and
`name: gw-{{ site }}` is an error that says to write `name: "gw-{{ site }}"`.
A value meant as YAML says `| raw` where it is printed.
