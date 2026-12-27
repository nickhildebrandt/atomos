# own-administrator-key-expiring

**Your own administrator key expires within a month, or has expired.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when you renew the key.

## What it says

The key of the person at the keyboard -- the one beside `ATOMOS_ADMIN_KEY`,
or `~/.ssh/id_atomos`, as its `.pub` says it -- is an administrator's of the
project, and expires within thirty days, or has expired and renews itself
for a month more ([Q-389](../QUESTIONS.md)). It is the stronger form of
[`administrator-key-expiring`](administrator-key-expiring.md) and
[`administrator-key-expired`](administrator-key-expired.md): written in
capitals, to the one who can act on it, with the day and the command.

## Why it warns

Nobody but the holder renews a key: once its month after the day is over,
another administrator has to admit a new one for you, or the recovery key
does, and until then every command that reads the project refuses it.

## What to do

Run `atomos key rotate administrator` in the project, then in every other
project you administer, and commit each.
