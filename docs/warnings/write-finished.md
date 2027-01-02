# write-finished

**A write of several files that a crash cut short was finished.** ·
Category: the run · Kind: [information](README.md#four-kinds) -- said as a
note, never acknowledged: it says what the command did, and warns of
nothing.

## What it says

A command that writes several files at once -- `atomos admin add` and
`remove` write the project's file and its vault, `atomos key rotate
administrator` the administrator's key files too -- was cut short by a
crash or a kill between two of them, and this command finished that write
before it read anything.
It names each file it gave the text the write was to give it:

```text
note[write-finished]: a write that a crash cut short was finished as its journal recorded it, before anything was read: /srv/office/atomos.project.yaml given the text it was to have
```

## Why it is said

A write of several files records them first in a journal beside the first,
`.atomos-edit.<id>.journal`, with the digest of what each held and of what
it is to hold, tagged under a key of the user's own
([decision 0101](../decisions/0101-the-configuration-editor.md)).
From the moment the journal is in place the write is the whole of it: the
next atomos command that reads a configuration of that directory, or writes
there, gives each file that still holds what it held its new text, and
takes the journal away. Only a journal tagged under the key of the user who
runs the command is finished; any other is left, and said as
[`write-foreign`](write-foreign.md). Done silently, a person would not know that the
command they ran before did not end as it said; so it is said, once.

## What to do

Nothing: the write is the one the command cut short was making, and the
files now say what it meant them to say. Where a file of it was changed by
hand after the crash, nothing is finished and the command refuses, naming
the file and the journal: put back every file the journal names as the
repository has it, then remove the journal.
