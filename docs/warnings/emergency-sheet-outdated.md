# emergency-sheet-outdated

**The emergency sheet says what the project no longer is.**
· Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: it is said until a sheet is printed anew.

## What it says

The last print of the emergency sheet of the project's current recovery
key -- recorded under
[`recovery.printed`](../schema/README.md#the-projects-recovery-key), with
the day and the administrator who printed it -- says another name, another
domain or another root than the project now has, named beside what the
project says; or the print is not taken, as it is not signed by an
administrator of the list who holds `full`. Said by every command that
reads a machine of the project, `validate`, `build` and `test`, at the
print's `on` (roadmap M18.28). It stops no command by itself.

A root the sheet does not name -- one printed before the first build that
needs the project's root made it -- is nothing it says wrong, and a root
the command cannot read here is not compared. So the sheet `atomos init`
prints names no root, as the root is made after it, and says so: a sheet
of the same words printed again by an act of its own, and this warning for
a sheet that names no root where one is read, wait for roadmap M18.66.
Until then a sheet that names the root comes with new words, by `atomos
key rotate recovery --blank-sheet-output <file>`. A project whose current key
has no print recorded is said nothing of: its words may be on any paper.

## Why it warns

The emergency sheet is the paper a person reaches for when every
administrator is gone, with nothing else to go by: the sheet names the
project, its domain and the fingerprint of its root, so that whoever holds
it finds the project and knows its root by sight. A sheet that names
another domain or another root misleads them on the day it is needed, and
a print nobody of the list signed, or one by an administrator removed since,
may be a paper that person still holds.

It is an event of the project's operation, the paper's, not a state its
configuration describes, so `acknowledge` never answers it.

## What to do

An administrator who holds `full` prints a new sheet. The sheet holds the
recovery key's words, which atomos keeps nowhere, so a new sheet comes with
new words: replace the key, writing its sheet first, and write the new
words in by hand as they are shown:

```
$ atomos key rotate recovery --blank-sheet-output emergency-sheet.pdf
```

The print is recorded, signed, with what the new sheet says; the old paper
admits nobody once the key is replaced, and is destroyed. A sheet printed
again for the same words waits for a command of its own (roadmap M18.28).
