# schema-mismatch

**A file does not fit the configuration's schema.** · Category:
configuration sense · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

A machine's file or the project's file could not be read as the schema
describes it: it is no YAML at all, a block holds a key that block does
not take, or a value has another shape than its key takes -- a list where
one value goes, a word where a number goes. Said as an error at the line
and column the reader stopped at, where it could say one, naming what it
found and, for a key it does not know, the keys the block takes, nearest
first:

```text
error[schema-mismatch]: gw.atomos.yaml:4:1: unknown field `hostnam`, expected one of hostname, domain, ...
```

It is one of the kinds of refusal every configuration error is ([decision
0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
E1): the reader's, before any value is judged on its own terms
([`value-refused`](value-refused.md)) or against another
([`contradiction`](contradiction.md)).

## Why it is refused

A key the schema does not know is almost always a key misspelt, and a file
read past it would build a machine without what the line meant to say --
silently. Nothing in a configuration is guessed at: what does not fit the
schema is not read at all ([the schema](../schema/README.md)).

## What to do

Write the key as the block names it -- the error lists the keys it takes
-- or the value in the shape its key takes, as [the schema's
fields](../schema/fields.md) describe. A key no block takes any more is
refused like any other; its row in the fields says what replaced it.
