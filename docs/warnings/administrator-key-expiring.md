# administrator-key-expiring

**An administrator's key expires within a month.** · Category: security ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged. It goes when the key is renewed, and no configuration decides
the day.

## What it says

An administrator the project admits -- named, with the day -- holds a key
that expires within thirty days ([Q-389](../QUESTIONS.md)). Said by every
command that reads a machine of the project, `validate`, `build` and `test`,
at the end of what it says, at the entry's `expires`. Read without a
passphrase, from the project's file alone. The person at the keyboard is told
of their own key by [`own-administrator-key-expiring`](own-administrator-key-expiring.md)
instead.

## Why it warns

A key past its day signs nothing new: a commit, an admission or a publish
signed with it is refused ([the administrators](../planning/administrators.md#renewing-a-key)).
An administrator who misses the day can renew it for a month more, and
after that only another administrator, or the recovery key, admits a new
key for them -- so the month before is the time to renew, and their
colleagues are told as well as they.

## What to do

The administrator named runs `atomos key rotate administrator` in the
project, and the change is committed. One who has left is removed instead,
`atomos admin remove <name>`.
