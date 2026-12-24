# 0018 — What a template error says

**Date:** 2026-10-05 · **Status:** accepted, confirmed by the owner (Q-108) —
supersedes the errors bullet of [0017](0017-the-whole-template-language.md)
· **Supersedes in part:** [0017](0017-the-whole-template-language.md) (its
bullet on errors)

**Scope since 2026-12-23** (Q-270; [decision 0282](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
section 4; roadmap M3.1): a configuration is no template any more, so what
this decides holds for file templates alone. A configuration's refusal of a
`${name}` is substitution's, at the `${`'s line and column with the names
near it (0282, T5).

## Context

0017 said a template error carries MiniJinja's debug information: the line
quoted and the names in scope listed, values included. The engine draws that
only in a debug build — its default is `cfg!(debug_assertions)` — so the tests
saw it and the binary that ships said `undefined value (in gw.yaml:6)` and
nothing else: no column, and not which name. Meanwhile [the command
line's](../../manual/src/concepts/how-atomos-speaks.md#an-error) rule for the parser is that no line of the file is quoted,
because one may be a secret written where a `vault:` reference belongs. The two
documents disagreed, and each build profile followed a different one.

## Decision

The same message in every build, with debug drawing off:

- the template's name, the line and the column first, as every other error;
- the engine's own words for what went wrong;
- for a name nobody set, that name — only when what the engine marks is a
  name, `who` or `who.name` — and the names that are set, never their values;
- no line of the file, and no expression, which can hold a literal.

```
error: gw.yaml:6:22: `whom` is not set; the names that are: who
```

## Alternatives

**Debug drawing on in every build**, as 0017 described. The line and the
values in scope on a terminal and in a CI log: the secret the parser takes care
not to print, and a command's output beside it.

**The engine's message as it is.** No column, and "undefined value" without
the name, which is the one thing a misspelling needs.

## Consequences

A misspelled variable is found from the message alone. What the engine marks
is trusted only as far as it is inside the text — fuzzing found a mark that
runs backwards — and such an error gives the line without a column.
