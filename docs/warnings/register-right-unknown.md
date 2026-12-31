# register-right-unknown

**The admission register grants a right this version does not know.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when the command line is updated to
a version that knows the right, when a scope takes the right from the key,
or when the key is removed. The command line says it; a machine's own
reader of the register says it once 47-registeranswer builds that reader.

## What it says

A grant, a renewal or a scope in the project's admission register names a
right this version of atomos does not know, or scopes a right it knows to a
kind of place it does not know: a later version wrote it, as it may grant a
right of a later catalogue or scope one to a later kind of place. Said by
every command that reads the register -- `atomos publish`, `atomos device`,
`atomos admin`, `atomos key`, `atomos ledger` -- once a run for each such
right, naming the right as it is written, the key it was granted to and the
register's entry that granted it, as long as a key on the administrator
list holds it:

```text
warning[register-right-unknown]: this version does not know the right `administer images laptops` granted to SHA256:Cv1Ojg2... at entry 3; it gives nothing here
```

It stops no command by itself.

## Why it warns

The register is read whole or not at all, so that every machine judges an
act alike. Were a right it does not know a reason to refuse the register,
the first grant of a new right would shut every machine whose version
predates it out of every lock, wipe and admission the register holds -- a
machine that falls back to the version before after an update, or one that
updates later than the others. So the right is read as held nowhere: it
gives nothing here, the grant's other rights hold, and every other act of
the register is read (decision 0379 item 3 as the coordinator ruled on
finding unknownright-1, 2026-12-29). A key granted only rights this version
does not know is an administrator who holds nothing here.

It is said because a right that gives nothing looks like one that does:
whoever was granted it can do with it, on this version, nothing at all.

## What to do

Update the command line to the version that wrote the grant: it knows the
right and holds it as granted. This version never writes a right it does
not know. The renewal of a key that holds one is refused, naming the
version, before anything is written. An act granting one that a later
version left pending -- its run stopped before it logged the act -- is
never logged here either: the project file that says the act names the
right, and does not read on this version (below); or it does not say the
act, which is then discarded, with an alert, as every pending act the
project file does not say. The version that knows the right logs it.

The project file is no register: a command reads it as strictly as every
configuration, and refuses a right its version does not know written
there. A command line older than the right says this warning only where
the register holds the right and the project file does not name it.
