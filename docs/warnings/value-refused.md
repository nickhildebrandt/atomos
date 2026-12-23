# value-refused

**A value is refused on its own terms.** · Category: configuration sense ·
Kind: [refused](README.md#four-kinds) -- an error, never acknowledged.

## What it says

A value fits the schema's shape and is still not one its key takes: a
cache smaller than one image's packages, a desktop session for nobody, a
name given twice in one list, a name a resolver's certificate cannot
prove. Said as an error at the value's line and column, with the field,
what is wrong, what was expected, what was found and what to write:

```text
error[value-refused]: gw.atomos.yaml:9:9: cache.size: smaller than one image's packages and blocks
  expected: 1GiB at least: 20GiB, 80GiB
  found:    "512MiB"
  no smaller than a gibibyte, or every build would take from the cache what the next one asks for; leave it out, and what no image uses goes and nothing else
```

It is one of the kinds of refusal every configuration error is ([decision
0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
E1): a value judged by itself alone, where
[`contradiction`](contradiction.md) is two declarations that are each
valid and cannot both hold.

## Why it is refused

A value its key cannot take builds nothing that works, or builds something
other than the file says. A value that works and is weaker than it could
be is no error -- it is a held finding, acknowledged with a reason -- so
what is refused here is what cannot be built as written.

## What to do

Write a value of the kind the error's `expected` names; its last line says
what to write, and why where it is not plain.
