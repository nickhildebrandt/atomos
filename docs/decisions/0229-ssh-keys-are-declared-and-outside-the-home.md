# 0229 -- SSH keys are declared, and live outside the home

**Date:** 2026-12-21 · **Status:** accepted 2026-12-21 by the coordinator,
on the review of the laptop's desktop image (block desktopimage1); built ·
**Amends:** [decision 0096](0096-the-administrators-rights.md) (the
principal's `Match` block points nowhere of its own),
[decision 0022](0022-the-order-is-worked-out.md) (its example of a keys
step that writes `~/.ssh`) · **Paragraphs:** §12, §12b

## Context

`sshd` read an account's keys from `~/.ssh/authorized_keys`, which the
build wrote from `ssh.users`. The laptop's desktop image
([its plan](../planning/the-laptop-desktop.md)) mounts the person's home
from the work disk, so that it outlives a start; a filesystem mounted over
a home hides what the image put there, and brings its own. The same holds
for every home that outlives a start: a mount, a pool's dataset, the home
datasets unlocked at login (roadmap M22.16).

And a key file in a home is one the person, or any program running as
them, can add a line to: access that accumulates on the machine, in no
configuration and no review, and outlives the key's removal from
`ssh.users`.

## Decision

**Every account's keys are root's file for it, `/etc/atomos/ssh/<account>`,
and `sshd` reads no other** (`AuthorizedKeysFile /etc/atomos/ssh/%u`, the
`ssh` module's decided settings), on every machine:

- the file is root's, `0640`, in the account's own group: `sshd` reads it
  as the account (OpenSSH drops to the account to read it, and StrictModes
  takes a file and directories no one else may write), no other account
  reads which keys are this one's, and the account cannot change it;
- it is written from what the configuration declares -- `ssh.users[].keys`,
  the keys the build made for an account, the administrators holding
  `diagnostics` (decision 0096) -- by one function,
  `atomos_modules::account::authorise`, and asked by the claims at the path
  one function names, `atomos_config::expectations::authorised_keys`;
- a `files:` copy to a file of keys in a home -- `~/.ssh/authorized_keys`,
  or one beside it named so -- is refused at the check step, naming
  `ssh.users`: it would look like access and grant none;
- the home is left to its person: nothing of the keys is in it, and a
  copy into `~/.ssh` of anything else makes `~/.ssh` theirs, `0700`.

## Alternatives

- **Keys under `/etc/atomos/ssh` only where a home is mounted** (the
  review's option b): two places `sshd` reads keys from, by a property of
  the machine, and two code paths for one function -- against "one way";
  and the case of keys that accumulate in a home would stay open everywhere
  else.
- **Both, `AuthorizedKeysFile /etc/atomos/ssh/%u .ssh/authorized_keys`**:
  every key in a home would still log in, which is the accumulation this
  closes, and a mounted home would still bring its own.
- **Keys written into the home at every start** (a unit, as tmpfiles gives
  a mounted home its owner): the person could still add to them between
  starts, and the build's image would no longer hold what logs in.

## Consequences

- A person can no longer add a key at runtime; a key is granted by
  declaring it, and published as every change is. Certificates from the
  atomos CA (roadmap M18.11) are declared the same way.
- A machine's keys are in its image and its record, where the claims
  `ssh:key/<account>/<n>` ask them, and a mounted or unlocked home changes
  nothing of them.
- The backup's endpoint keeps its own `sshd` and its own file
  (`/etc/atomos/backup/authorized_keys`), as decision 0096's principal
  keeps its own `Match` block: neither reads a home.
