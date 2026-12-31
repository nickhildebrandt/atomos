# recovery-key-use-confirmed

**The recovery key was used, and an owner confirmed it.** · Category:
security · Kind: [information](README.md#four-kinds) -- said as a note,
never acknowledged: it asks nothing more.

## What it says

The project's recovery key admitted an administrator -- named, with their
key's fingerprint and the day -- and an administrator who holds `full`
confirmed the use under its `confirmed`: who, and why. Said at the use's
`on` by the next command on each computer that reads the project --
`validate`, `build`, `test`, `diff` (among the findings of its `--json`
answer too), `dns`, `protection` or `coverage` -- once there, however long
after the use or its confirmation; the commands after it there say it no
more:

```text
note[recovery-key-use-confirmed]: the recovery key was used on 2027-01-10: it admitted bert, whose key is SHA256:..., and bert confirmed it: ada lost her key. Said once on each computer, at its next command, for every other administrator to read
```

Each computer keeps the uses it has said in `atomos/closings-said`, in the
person's state directory (`$XDG_STATE_HOME`, or `$HOME/.local/state`), and
says each use once. Where that list cannot be kept, the command says why,
and says the use again at its next run.

Until the use is confirmed,
[`recovery-key-used`](recovery-key-used.md) is said in its place, on every
run, however old the use.

## Why it is said

Any owner confirms a use, the one it admitted too: no independence is asked
([decision
0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md) item
4). So the confirmation ends the warning, never the telling: every other
administrator is told of the use, closed or not, with who closed it and
why, at their next run, so that nobody closes the alarm about their own
admission unseen. No time decides it: the use's day is written by whoever
holds the recovery key, so a use dated weeks back is told as one of today.
The use and its confirmation stay in the project's file after it, for
anyone to read.

## What to do

Read who confirmed the use and why. Where it was right, nothing. Where
nobody knows it -- the paper was taken, and whoever took it confirmed their
own admission -- remove the administrator it admitted (`atomos admin
remove`), replace the key (`atomos key rotate recovery`), and change the
vault's entries as `remove` lists them, as
[`recovery-key-used`](recovery-key-used.md) says.
