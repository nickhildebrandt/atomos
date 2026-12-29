# cron-or-init-script

**A program action laid a cron table or an init script, which never runs.**
· Category: configuration sense · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), naming the path as its
subject.

## What it says

A program the build ran for an action laid a file for a scheduler atomos
does not run: one of cron's tables or periodic directories
(`/etc/crontab`, `/etc/cron.d`, `/etc/cron.daily` and the like,
`/var/spool/cron`), or a System V init script or its run-level link
(`/etc/init.d`, `/etc/rc?.d`, `/etc/rc.local`). It is not kept:

```text
warning[cron-or-init-script]: /etc/cron.daily/example-updater is laid for cron, which atomos does not run: what it says is never done. A timer unit is the typed form
```

## Why it is held

What the file says is never done -- atomos runs no cron and no System V
init -- so whoever relies on it is told before the image ships rather than
after (decision 0326 point 14, the study `foreignsoftware`'s D-11a; its lab
found a nightly self-updater in a cron directory, and init scripts beside
units).

## What to do

Where the work is wanted, declare it as a timer unit or a service of a
module; where it is not -- a self-updater, an init script beside the unit
that starts the same service -- acknowledge it for its path with the
reason.
