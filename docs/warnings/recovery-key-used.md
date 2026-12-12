# recovery-key-used

**The recovery key was used, and no administrator has acknowledged it.** ·
Category: security · Acknowledgeable: Not by `acknowledge`: each use is
acknowledged in its own record, under `recovery.used`, signed by another
administrator with `atomos admin recovery-key --acknowledge`.

## What it says

The project's recovery key admitted an administrator -- named, with their
key's fingerprint and the day -- and the use, recorded and signed by the key
under [`recovery.used`](../schema/README.md#the-projects-recovery-key), has no
`acknowledged` yet. Said by every command that reads a machine of the
project, `validate`, `build` and `test`, at the use's `on`, once for each use
nobody acknowledged ([the recovery key](../planning/administrators.md#the-recovery-key),
Q-384).

## Why it warns

The recovery key stands in for every administrator: whoever holds the paper
admits whom they like, and opens the vault. A use is right where every
administrator was gone, and it is the one thing a stolen paper would be used
for. So no use passes unseen: it is said to everybody who builds the project
until an administrator has looked at it and written down why it was right.
An acknowledgement by the warning's identifier in `acknowledge` would silence
the next use as well, unread -- which is why each use is acknowledged in its
own record.

## What to do

An administrator who knows the use was right, and was admitted
independently of it -- not the one it admitted, nor by way of them, nor of
another use nobody acknowledged -- acknowledges it:

```
atomos admin recovery-key --acknowledge <name> --because "<why the recovery key was used>"
```

which writes `acknowledged` under that use with their name, the reason and
their signature over both, and commits it, signed. One written by hand is
refused, as the project is read. Where every administrator came by the
recovery key -- those from before are gone -- nobody can, and the warning
says so: it stays until an administrator admitted independently of it
signs. Where nobody knows the use -- the paper was
taken -- the administrator admitted by it is removed (`atomos admin
remove`), the key is replaced (`atomos admin recovery-key --rotate`), and
the vault's entries are changed as `remove` lists them: the recovery key
could open every one.
