# 0018 — What a template error says

**Date:** 2026-10-05 · **Status:** accepted, confirmed by the owner (Q-108) —
supersedes the errors bullet of [0017](0017-the-whole-template-language.md)
· **Supersedes in part:** [0017](0017-the-whole-template-language.md) (its
bullet on errors)

**Amended by:** D-20261225-0413-6 (the owner, 2026-12-25: a configuration's
refusal shows its faulty line, every value masked (the mask's form: the
coordinator's detail, the note of 2026-12-29 below) -- see "Amendment
(2026-12-25)" below).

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

## Amendment (2026-12-25): a configuration's refusal shows its line

The owner decided (D-20261225-0413-6, 04:13; his answer r61-3 (a)):
"Configuration errors help as Rust's compiler does: the faulty line, the
place, a suggestion for the mend; never a secret in the output" -- the line
shown, every value replaced by asterisks, the keys, the indentation and the
punctuation visible. So a refusal of a configuration's YAML no longer leaves
its line to the person with the file open: the one renderer of refusals
(`atomos_config::diagnostic`, roadmap M3.293) shows the line, masked by the
grammar that reads it (`atomos_yaml::excerpt`), what is refused marked
beneath it, and a suggestion for the mend (CONTRIBUTING §6, "The line,
every value masked"). What this record kept out of an error stays out: no
value of a field that may hold a secret, not even its length; no value in
scope; and nothing after `vault:` of a refused reference. Under a field that
may hold a secret, what is written there is its value whatever its shape: a
table's keys are masked as its values are, and on each of its lines all from
the first of the secret to the line's end (refined 2026-12-27 on the
security review, as REQ-CONFIG-708 says). A file template is
no configuration's YAML -- its text is any file's, and the grammar cannot
tell its values from the rest -- so a template's error still quotes no line
and no expression, as decided above.

2026-12-29: the mask of one asterisk for each character of a value is the
coordinator's detail within D-20261225-0413-6, not the owner's form. His
answer asked for the faulty line with its place and a suggestion for the
mend, after Rust's compiler, and never a secret on the output; it named no
form of masking. Where this record says 'his answer r61-3 (a)', read it so.
The form itself is unchanged.

