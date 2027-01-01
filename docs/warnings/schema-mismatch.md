# schema-mismatch

**A file does not fit the configuration's schema.** · Category:
configuration sense · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

A machine's file or the project's file could not be read as the schema
describes it: it is no YAML at all, a block holds a key that block does
not take, or a value has another shape than its key takes -- a list where
one value goes, a word where a number goes. Said as an error at the line
and column the reader stopped at, where it could say one, with the line
shown, every value masked, and what is refused marked beneath it, naming
what it found and, for a key it does not know, the keys the block takes
and the nearest as `help:` -- every such refusal of the files read at once
(D-20261225-0413-6):

```text
error[schema-mismatch]: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, hardcopy_devices, ssh, diagnostics, dyndns, services, vault, pools, file_cache, target, updates, acknowledge
 --> gw.atomos.yaml:3:1
  |
3 | keybord: ********
  | ^^^^^^^
  = help: did you mean `keyboard`?
error[schema-mismatch]: users.service: expected true or false here, and found text
  --> gw.atomos.yaml:36:14
   |
36 |     service: *****
   |              ^^^^^
   = help: write `true` or `false`, without quotes
error: refused: 2 refusals above, each of them to mend
```

A value under a key the block does not take is a fixed number of
asterisks, whatever it is: it may be a secret written under a mistyped
name.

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
