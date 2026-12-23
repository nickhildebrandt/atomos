# 0016 — The resolution phase, and the shape of a variable

**Date:** 2026-09-27 · **Status:** superseded in part; accepted; the
restriction of a tag to a name is superseded by
[0017](0017-the-whole-template-language.md) · **Superseded in part by:**
[0017](0017-the-whole-template-language.md)

**Amended 2026-12-23** (Q-270; [decision 0282](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
section 4, T1 and T4; built by roadmap M3.1): `variables` is a list of
entries, each its `name` first and then one source, not a map keyed by
name; and nothing is rendered -- the file is read as YAML first, every
variable resolved once, and each `${name}` substituted on the file as
read. Steps 1, 3 and 4 of the phase below and the map in its example are
the former shape; that a variable is resolved once, before anything is
checked, and where each part lives still hold.

## Context

§14b says a build has a resolution phase before it has any steps, and §15.7
grants filling a variable by running a command on the build machine. Neither
says what the block looks like, where the phase lives, or what a tag may
contain. This document decides those three and nothing else.

What the values are for, from the owner's own examples: the revision a source
tree is at, the name of a branch, a version kept in one file. All of them are
facts about the machine the build runs on, none of them exist inside the
image, and all of them are wanted in more than one place in a configuration.

## Decision

**A block of the central schema, usable everywhere.**

```yaml
variables:
  release:
    value: 2.4.1
  revision:
    command: [/usr/bin/git, rev-parse, --short, HEAD]
    working_directory: ../source
  licence:
    file: LICENCE.txt
```

Each variable is a map with exactly **one** of `value`, `file` or `command`, and
`working_directory` only beside `command`. A map with one of three keys rather
than a field that is sometimes a string and sometimes a map: the schema's rule
is one spelling per thing, and two shapes would be two syntaxes to learn and
two paths to test.

**The phase, in order:**

1. The `variables:` block is read out of the **unrendered** text.
2. Every variable is resolved once — a literal, a file, a command.
3. The whole file is rendered with the values.
4. *That* text is parsed, checked, planned, cached and built.

**Where each part lives**, which is the §5 half of this decision:

| | Crate | Why |
| --- | --- | --- |
| What may be written | `atomos-config` | It is schema and validation, and this crate reaches no process and no file |
| Resolving | `atomos-engine` | It is the one place that starts a process, and §15.7's conditions are its contract |
| Rendering | `atomos-template` | A template and a context, deterministic, no side effects — decision 0014 |

The engine gains an edge to `atomos-template`, which is what §14b's enforcement
sentence already describes: the resolution phase is the only place the template
library is called with values that came from outside.

**A tag holds a name and nothing else.** `{{ release }}` is a variable;
`{{ a | upper }}`, `{% for %}` and `{# #}` are refused by name. A configuration
says what the system *is*, and a loop or a filter in it would make it a program
with an evaluation order somebody can get wrong — which is the one thing the
schema exists to prevent.

## Alternatives

**Resolving after parsing**, with variables allowed only in named string fields.
It keeps YAML parsing first and error locations exact, and it cannot do what was
asked: a variable is wanted anywhere, including in a list and in a key, and
"anywhere" is a property of the text rather than of the model.

**A full template engine over the configuration.** Free, since MiniJinja is
already here — and it would turn the configuration into a small program. Refused
above.

**Variables that may refer to variables.** One extra line of code and a language
with an evaluation order. Refused: everything is resolved in one pass, and a
value built from two others can be built where it is used.

**A `shell:` form.** Rejected by §15.7 before this document: a configuration
that could reach a shell would hold open the door §3 closes everywhere else.

## What checks it

The block is read out of the middle of a file, so the first thing tested is that
its line numbers are the *file's*: a command that is not an absolute path is
reported at the line it was written on, not at line two of a slice. Beyond that:

- Each of the three sources produces a value; a command's arguments arrive as
  written, because an argument list is not a string that gets split.
- A command runs in the configuration's directory unless told otherwise, in a
  fixed environment that inherits nothing — proved by asking for `HOME` and
  getting a failure — with standard input closed, so a program that would prompt
  reads end-of-file instead of hanging in somebody's pipeline.
- A failure names the variable, the command and that nothing was built; a
  missing program says why it was not looked up on `PATH`.
- A value with a line break in it is refused, because a value fills a field in a
  line and two lines would move every line after it.
- **A changed variable changes the key of every step it feeds.** That is the
  §13 half, and it needs no special handling: the variables are part of what the
  configuration *is*, so a changed value changes the rendered text, the inputs
  derived from it and the keys of the steps made from those.

## Consequences

The values are in the build log, by name, value and source, because a command's
output is an input recorded like a package version (§13) and somebody will ask
where `v2.1.3` came from.

Two things become possible that were not: a configuration can carry a version
number that is kept somewhere else, and our own configuration writers can start
moving onto templates with operator-supplied values, which is the other half of
[decision 0014](0014-minijinja-for-templates.md).

One thing is deliberately still missing: nothing yet lets an operator **ship a
template of their own** and have it rendered into the image. The variables are
now there for it to use, and the module that does it is the next piece.
