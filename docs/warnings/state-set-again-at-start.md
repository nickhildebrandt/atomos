# state-set-again-at-start

**A person's own file or service sets a persistent place's state at every
start.** · Category: reliability · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), naming the file or the
unit as its subject.

## What it says

A file the configuration copies into a directory the system's or a
person's `systemd-tmpfiles` reads (`files:`), or a service it declares
(`services:`), sets the state of a
place that outlives a start -- a dataset, a filesystem of `mounts`, the
ESP -- again at every start: a line of `tmpfiles.d(5)` that reaches it, or
a command whose program is `chown`, `chmod`, `chgrp`, `setfacl`, `rm`,
`install`, `mkdir`, `systemd-tmpfiles` or a subcommand of `zfs` or `zpool`
that changes a dataset or a pool. It is said once for each file or unit,
naming it, the line and the place. Only the image's tree shows it, so the
build raises it, before anything is packed.

## Where it is raised

Wherever such a file or service reaches a persistent place of the machine.
A place in the image's layer in memory -- `/run`, `/tmp`, `/etc`, `/var`
where no dataset or mount is -- is made anew at every start, and a line
there is how it comes to be: it is not raised for one.

## Why it is held

A state on a place that outlives a start is set once, by what makes the
place, and a departure from it is said, never put right (the owner,
D-20261226-1659, D-20261226-1701, D-20261223-0423-2). A line applied at
every start puts back an owner or a mode somebody changed, and makes a
place again that was deleted or lost with its dataset -- empty, and without
a word, so the loss is masked. The image's audit refuses it of every
`tmpfiles.d` line atomos or a package lays, and of every unit a package
ships, whatever starts it; a person's own is theirs to decide, so it is held until
they say why.

## What to do

Give the place its state once -- where it is made, by the service's own
first start, or by `atomos` acting on the dataset -- and take the line or
the command out, or acknowledge the warning with the reason it is fine,
naming the file or the unit as its subject:

```yaml
acknowledge:
  - warning: state-set-again-at-start
    subject: /etc/tmpfiles.d/releases.conf
    digest: <the digest its refusal says>
    because: the directory is the release cache, made again on purpose when it is lost
```
