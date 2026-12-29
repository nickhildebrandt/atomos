# home-on-a-mount

**A person's home is on a mount, which nothing encrypts.** · Category:
security · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

A filesystem of `mounts` is mounted at a person's home, at a directory
above one -- `/home` holds every home -- or at a directory in one. It is
refused at the mount's line as a [contradiction](contradiction.md), with
the line of each person whose home it would hold, and its help names this
entry. The test laptop's file as it was until 2026-12-29, its person's home
a subvolume of its work disk:

```text
error[contradiction]: the subvolume home-nick of the filesystem labelled atomos-work at /home/nick would hold nick's home, and nothing encrypts a mount
  --> ./kq7zvx.atomos.yaml:66:11
   |
66 |   - path: **********
   |           ^^^^^^^^^^ mounts.path: the subvolume home-nick of the filesystem labelled atomos-work is mounted here
  ::: ./kq7zvx.atomos.yaml:19:11
   |
19 |   - name: ****
   |           ---- users.name: /home/nick, the mount's path, is this person's home
   = help: a person's files, the sessions their browser keeps and the passwords they save lie on a ZFS pool, never on a plain mount, whose disk gives them to whoever takes it: declare the home as a dataset of a pool written `encrypted: true` -- `path: /home/nick` among its `datasets` -- and mount the filesystem outside every home. Encryption is the standard (Q-585), written on the pool until it is the default (roadmap M19.34); a home on an encrypted pool stays root's until roadmap M6.39 gives it to its person after the pool's key (unbuilt-encrypted-home) (home-on-a-mount)
```

A mount beside every home -- `/srv/work`, or `/home/adam` beside
`/home/ada` -- holds no person's home and is taken; so is a mount at
`/home` on a machine whose `users` declares no person, as a service
account has no home.

## Why it is refused

A person's home holds what they keep: their files, the sessions their
browser keeps signed in, and the store of the Secret Service with the key
that opens it (REQ-SECRETS-18), so every password they save. A mount is a
filesystem that is there already, on a disk a hypervisor attaches or a
stick somebody plugs in, and nothing of atomos's encrypts it: whoever takes
the disk reads all of it. Persistent data lies on ZFS pools, encrypted as
the standard and switched off only by an acknowledgement (Q-585), and a
person's home is persistent data like any other (D-20261229-1348). There is
no acknowledgement for it, and no warning in its place.

## What to do

Declare the home as a dataset of a pool written `encrypted: true` --
`path: /home/ada` among the pool's `datasets`, or `path: /home` for every
person's home at once -- and mount the filesystem outside every home, at
`/srv/work` say. Encryption is the standard (Q-585); until it is the
default (roadmap M19.34) the pool writes it. Such a home stays root's until
roadmap M6.39 gives it to its person after the pool's key, which
[`unbuilt-encrypted-home`](unbuilt-encrypted-home.md) says and which is
acknowledged until then; a home on a pool that is not encrypted is given
to its person at every start ([storage](../modules/storage.md)). A disk
that holds a home today is copied onto the pool's dataset before the mount
is taken out: atomos moves nothing itself.
