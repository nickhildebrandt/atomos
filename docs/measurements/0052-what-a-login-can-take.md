# 0052 — What a login can take from a machine's memory, and what bounds it

**Date:** 2026-10-19
**Question:** Everything an image writes without a pool is in memory. Can
somebody who merely logs in take the machine down by writing, and what bounds
a login so that the machine runs on (Q-229)?
**Answer:** **Yes, before this: an unprivileged login took a machine of 1 GiB
down with 660 MiB written** to `/tmp` and `/dev/shm`, each inside the half of
the memory Debian bounds it to. The kernel, out of memory, killed
NetworkManager, the clock, logind and the console — and the files that caused
it stayed. **Bounded, the same login is told the disk is full at a tenth of
the memory, and killed, alone, at a fifth**; the next login has its
directories empty again and the machine's services never noticed.

---

## Input

A virtual machine of 1 GiB (`MemTotal` 961 MiB) with two processors, built
from a plain configuration: one network by DHCP, SSH on it for one account,
`ada`, and a declared service that sleeps. QEMU's user network, restricted —
nothing leaves the host — with SSH forwarded to it. Each run boots a snapshot
of the same disk.

## What a machine has at rest

| | MiB | |
| --- | --- | --- |
| `MemTotal` | 961 | |
| `MemAvailable` | 587 | |
| `Shmem` | 188 | the root file system's image in the initramfs, which stays in memory |
| `system.slice` | 99 | every service, page cache included |
| zRAM | 480 | half the memory, empty |

And where a login can write, as the machine came:

| Where | Bound | Whose |
| --- | --- | --- |
| `/` (the overlay's upper layer) | 769 MiB, 80 % | everyone's, `$HOME` among it |
| `/tmp` | 480 MiB, 50 % (Debian's `tmp.mount`) | everyone's; a service's private one is a directory on it |
| `/var/tmp` | the overlay's | everyone's |
| `/dev/shm` | 480 MiB, 50 % | everyone's |
| `/run` | 192 MiB, 20 % | root's and the services' own directories |

The bounds add up to twice the memory. And a login was no cgroup of its own:
`libpam-systemd` was not in the image, so `user.slice` was empty and an SSH
session lived inside `ssh.service`.

## Unbounded

As `ada`, from `/dev/urandom` — what does not compress, so zRAM cannot help:

| Written | `MemAvailable` | zRAM free | |
| --- | --- | --- | --- |
| nothing | 587 MiB | 480 MiB | |
| 400 MiB to `/tmp` | 190 MiB | 480 MiB | |
| and 200 MiB to `/dev/shm` | 19 MiB | 0.07 MiB | zRAM full of pages it could not make smaller, each costing what it held |
| and 60 MiB more to `/tmp` | — | — | out of memory |

The kernel's out-of-memory killer then killed, in this order of size,
NetworkManager, three `sshd-session`s, systemd-logind, chronyd twice and the
serial console's `agetty`, and the machine answered no more SSH. Not one of the
files was freed by it: a file in memory belongs to no process, and killing
processes cannot take it away. On a gateway that is the network and the clock
gone, for something an account without a single right did.

## Bounded

`libpam-systemd` makes each login a session in a cgroup of its own under
`user.slice`; a drop-in holds `user.slice` to a quarter of the memory, none of
it in swap, and another each login's scope to a fifth; `pam_namespace` gives
each login a `/tmp`, a `/var/tmp` and a `/dev/shm` of its own, a tmpfs of a
tenth of the memory each, mounted in the login's own namespace — and so gone
with it.

As the session sees it:

```
0::/user.slice/user-36398.slice/session-3.scope
/tmp     tmpfs 96.1M rw,nosuid,nodev,noexec,relatime,size=98440k,inode64
/var/tmp tmpfs 96.1M rw,nosuid,nodev,noexec,relatime,size=98440k,inode64
user.slice memory.max 252002304, memory.swap.max 0
```

| Written | What happened |
| --- | --- |
| 200 MiB to `/tmp` | `No space left on device` at 96 MiB, for this login alone |
| 400 MiB to `/tmp`, then 200 MiB to `/dev/shm` | `/tmp` full at 96 MiB; at a quarter of the memory together the kernel killed, inside `user-36398.slice` and nowhere else, the login's shell, its `head`, its two `sshd-session`s and its user manager |
| a new login, five seconds later | logged in; 444 MiB available; NetworkManager, chrony, logind and SSH active |

In that run `/dev/shm` was still the machine's, and only `user.slice` was
bounded. The 150 MiB the killed login had written to `/dev/shm` stayed,
counted against `user.slice`, until logind would have removed it at the
account's last logout: a file in a tmpfs of the login's own goes when the
login's namespace does, killed or not, so `/dev/shm` became the login's own
too. And the kernel killed the account's user manager with the login, in a
later run another account's: it picks what to kill among the processes under
the bound that was met, by their size, and a file in memory is no process's —
so each login got a bound of its own, a fifth, below the quarter they share.
The acceptance test
`a_login_that_fills_memory_takes_itself_down_and_nothing_else` drives a login
past each bound on the same machine: its `/tmp` full at a tenth, all three
filled together killed at a fifth and only inside its own scope, the next
login's three empty, and every claim of the machine holding again.

## What it decides

- A login is a session logind knows, in `user.slice`, which holds a quarter
  of the memory — on this machine 240 MiB, leaving the services at least the
  587 MiB they had at rest and more than twice what they use — and each login
  a fifth, 192 MiB. None of it in swap: zRAM is memory too, no smaller for
  what does not compress, and the kernel counts none of it as the slice's.
- A tenth of the memory for each of a login's `/tmp`, `/var/tmp` and
  `/dev/shm`: three of them fill more than a fifth, so a login that fills them
  all meets its own bound — and is killed, rather than the machine or another
  login.
- Not root: the one account that cleans up after the rest sees the machine's
  own directories.
- A service is no different: its private `/tmp` was a directory in the
  machine's, and its `/dev/shm` the machine's own. Every unit's baseline now
  gives it a tmpfs of its own for `/tmp` and `/var/tmp` together and another
  for `/dev/shm`, a tenth of the memory each — `PrivateTmp=disconnected`,
  whose tmpfs systemd bounds so itself, and `TemporaryFileSystem=/dev/shm` —
  as a service declared here, NetworkManager and chrony see on a booted
  machine.
- **The writable layer** was bounded at 80 % of the memory, more than this
  machine had available at rest. Filled by root from a scope of its own — as
  a daemon would, outside every login's bound — with 900 MiB that do not
  compress: at 80 % the kernel, out of memory, killed NetworkManager, logind,
  chronyd and the sessions, and the machine answered no more; at 50 % the
  write was refused at 480 MiB, `No space left on device`, 100 MiB stayed
  available, nothing was killed and every service stayed active. Half of the
  memory is the bound: below what the machine needs to run.
- What stays is a login's home on the overlay: counted against its login and
  then `user.slice`, and kept until the next boot. A login that fills its home holds the other
  logins to what is left of the quarter; the services are untouched.

**Amended 2026-12-22** ([measurement
0193](0193-the-memory-of-a-desktop-session.md)): on a machine with a desktop
session, whose person's session runs in `user.slice` as logins do, the
quarter starved the session; there every login together holds three fifths
and three twentieths more in swap, the services guaranteed 8 % of the
quarter left. Each login keeps its fifth, each account -- its logins and its
service manager -- a quarter, above the login's fifth for the reason found
here, but the desktop session's person's; and a machine without a desktop
session the quarter. **Amended 2026-12-24** (0193's amendment of that day):
the same for a kiosk -- what decides is whether the machine has a seat
session, a desktop session or a kiosk.
