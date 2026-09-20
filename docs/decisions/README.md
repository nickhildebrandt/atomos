# Decisions

One document per decision. A decision document exists so that the next person —
or the next agent — can tell whether a constraint still applies, instead of
guessing from the code.

Write one when:

- a new direct dependency enters any `Cargo.toml` (CONTRIBUTING.md §4);
- a measurement settles a question (the squashfs comparison, the `.efi` size
  limit, the YAML library acceptance test);
- the master prompt was silent and you decided yourself. Then also log it in
  [QUESTIONS.md](../QUESTIONS.md) so it can be confirmed or overturned.

## Shape

Filename: `NNNN-short-slug.md`, numbered sequentially.

```markdown
# NNNN — Title

**Date:** YYYY-MM-DD
**Status:** proposed | accepted | superseded by NNNN

## Context
What forced a choice. What was measured, if anything.

## Decision
What was chosen, stated so that it can be checked against the code.

## Alternatives
What else was on the table, and what each would have cost.

## Consequences
What this makes easy, what it makes hard, and what it would cost to reverse.
```

A decision document is not a diary. If the reasoning fits in two sentences,
write two sentences.
