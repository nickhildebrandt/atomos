# 0017 — The whole template language in the configuration

**Date:** 2026-09-28 · **Status:** superseded in part; accepted — supersedes
the part of [0016](0016-the-resolution-phase.md) that restricted a tag to a
name; its bullet on errors is superseded by
[0018](0018-what-a-template-error-says.md), and how a value is printed is
[0021](0021-a-value-is-one-value.md); the engine is atomos's own since
[0030](0030-the-template-engine-is-ours.md), and what is said here of
MiniJinja's behaviour holds for it · **Supersedes in part:**
[0016](0016-the-resolution-phase.md) (that a tag is a name alone) ·
**Superseded in part by:** [0018](0018-what-a-template-error-says.md) ·
**Amended by:** [0021](0021-a-value-is-one-value.md)

**Reversed for the YAML 2026-12-23** (Q-270, 2026-12-05/06; made precise
by [decision 0282](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
section 4; built by roadmap M3.1): a project's and a machine's file is no
template any more. It is read as YAML first, and a `${name}` is
substituted on the parsed tree, never on text; there is no Jinja in the
YAML and no rendering of the configuration. What remains of this decision
-- the whole language, values of any shape, arithmetic on detected numbers
-- holds for file templates (the firewall's and NetworkManager's templates
of atomos's modules today, people's own by
[decision 0275](0275-resources-every-change-a-typed-declaration.md) later).
The body below is the record of what was decided for the configuration.

## Context

Decision 0016 made the configuration renderable with variables and then fenced
the renderer in: a tag held a name and nothing else, and `{% %}`, filters and
arithmetic were refused on the grounds that a configuration is not a program. The
owner overturned that fence (Q-069) and asked for the opposite — the full power,
cleanly implemented: simple values, lists to iterate, nested structures that can
themselves be part of a list, arithmetic on numbers that are recognised
automatically with an error on strings, and processing a command's output —
parsing, splitting.

The argument that settles it is the one 0016 already made for the phase itself:
**everything happens once, at the start.** A loop in a configuration is not a
step list with an order somebody can get wrong at build time; it runs before the
build exists, and what the build sees is the text it produced.

## Decision

- **A variable's `value` is any YAML value** — a truth, a whole number, a
  decimal, text, a list, a table — tried in that order, which is the order YAML
  resolves a scalar in.
- **The configuration is rendered with MiniJinja's full expressiveness**: the
  built-in filters and tests, loops, conditions, arithmetic. The block of
  variables itself still holds only values — a reference or a statement inside
  it is refused — so there is still one pass and no evaluation order.
- **Output is text unless it prints as a number.** A command's output and a
  file's contents lose their final line break and nothing else; text written the
  way a whole or decimal number prints becomes one. That is the canonical-form
  rule, and it is what keeps `{{ value }}` identical to what the command said:
  `0123`, `+4`, `1.50` and `2.4.1` stay text.
- **Arithmetic on text fails** — MiniJinja's own behaviour, kept: a build that
  stops at the line beats a string concatenated by accident.
- **Errors carry MiniJinja's debug information**: the template is named after the
  file rather than `<string>`, the line is quoted, and the names in scope are
  listed. And `atomos render` prints the rendered text, because a loop writes
  lines the source does not have and an error about one of them has to be
  findable.

## Alternatives

**Keep 0016's fence.** Refused by the owner, and rightly: the fence bought a
guarantee the resolution phase already gives.

**Python-style string methods** (`kernel.split('-')`). MiniJinja provides them
only through `minijinja-contrib`, which would be a new dependency for a second
spelling of what the built-in filters already do (`kernel | split('-')`). Not
taken; the filter form is documented.

## What checks it

Tests that a loop over a list of tables becomes the YAML it describes and parses,
that a detected number multiplies and text does not, that `0123` stays text, that
several lines of output can be taken apart with `lines`, and that a failure names
the file and the line — and since [0018](0018-what-a-template-error-says.md), the
column and the name, and nothing of the file's text.

## Consequences

A configuration can now describe twenty users from one list, or size a service
from the machine a build runs on. Structured output — a command that prints
JSON — is read with `parse: yaml` on the variable (Q-073): the parser the
configuration itself is read with, in the resolution phase, so a broken answer
is an error at the variable rather than somewhere inside a template, and the
template crate still does nothing but render.
