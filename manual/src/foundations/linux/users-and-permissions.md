---
type: explanation
---

# Users, permissions and capabilities

On a machine shared by people and by services, each of them has to be kept
to what is theirs: a person's files from other people, a web server from the
database's files, a compromised program from everything else. Linux does
this by giving every process an identity and every file an owner, and by
checking the two against each other on every access. This page explains
users and groups, file permissions, what root is, how capabilities split
root into pieces, and the principle that decides how much of any of it a
program should have.

This page builds on
[The kernel, processes and files](kernel-processes-and-files.md).

## Users and groups

To the kernel a user is a number, the **user ID** or UID, and a group is a
number too, the **group ID** or GID. Names are a convenience of user space:
`/etc/passwd` maps each name to its UID, its main group, its home directory
and its login shell, and `/etc/group` lists the groups and their members.
The secret a person logs in with, where there is one, is not in
`/etc/passwd`, which everyone may read, but as a slow hash in `/etc/shadow`,
which only root may read.

```text
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
```

Debian divides the numbers. UID 0 is root. UIDs below 1000 are *system
accounts*, for services, most of them with no password and no login shell;
the `base-passwd` package fixes the lowest ones, and packages create others
as they are installed. UIDs from 1000 are people. systemd can also hand a
service a *dynamic user*, a UID drawn from a reserved range when the service
starts and released when it stops, so that a service has an identity of its
own without an entry anybody manages.

## File permissions

Every file has an owner, a group and a *mode*: three sets of three
permissions, for the owner, for members of the group, and for everyone
else.

| Permission | On a file | On a directory |
| --- | --- | --- |
| `r`, read | read its bytes | list its names |
| `w`, write | change its bytes | add, remove or rename names in it |
| `x`, execute | run it as a program | pass through it to what is inside |

A mode is usually written in octal, a digit per set: `0640` is read and
write for the owner (6), read for the group (4) and nothing for others (0).
`ls -l` shows the same as `-rw-r-----`. A process's **umask** takes bits away
from every file it creates: with `0077`, nothing it creates is readable by
anyone but its owner.

{{#diagram users-and-permissions}}

The kernel checks in a fixed order, and only the first set that applies
counts. If the process's UID owns the file, the owner's bits decide; else, if
one of its groups is the file's group, the group's bits; else the others'.

Three more bits complete the mode. **setuid** on a program makes it run with
its owner's UID rather than its caller's; this is how `passwd` can write
`/etc/shadow` for a user who could not. **setgid** does the same for the
group, and on a directory makes new files inherit its group. The **sticky**
bit on a directory such as `/tmp` lets only a file's owner remove it.
Access control lists, `getfacl` and `setfacl`, add rules for further users
and groups where three sets are not enough.

## Root

UID 0 is special because the kernel makes it so: for root, most permission
checks simply pass. Root can read every file, end every process, load
kernel modules, change the network, mount file systems and bind the ports
below 1024. A program that needs one of these things has classically run as
root, and has then had all of them, which is the problem: a flaw in a time
server that only needed to set the clock gives an attacker the whole
machine.

Two classic mitigations come from that. A daemon starts as root, does the one
privileged thing -- opens port 80 -- and then switches for good to an
unprivileged user. And people do not log in as root, but become root for one
command, by `sudo`, which records who did what.

## Capabilities

Linux splits root's power into **capabilities**, each a single privilege
that the kernel checks on its own. Linux 6.12 has 41 of them, among them:

| Capability | What it allows |
| --- | --- |
| `CAP_NET_BIND_SERVICE` | binding a port below 1024 |
| `CAP_NET_ADMIN` | configuring interfaces, routes and the firewall |
| `CAP_NET_RAW` | raw and packet sockets, which see and forge any packet |
| `CAP_SYS_TIME` | setting the system clock |
| `CAP_CHOWN`, `CAP_DAC_OVERRIDE` | changing any file's owner; ignoring file permissions |
| `CAP_BPF` | loading programs into the kernel's BPF machine |
| `CAP_SYS_ADMIN` | a large remainder: mounting, namespaces and much more |

A process carries several sets of them. The *effective* set is what the
kernel checks now. The *permitted* set is what the process may make
effective. The *bounding* set is the ceiling: a capability outside it can
never be gained again, not even by running a setuid-root program. The
*ambient* set is what passes to a program the process executes. A service
that needs only to bind port 443 can therefore run as an ordinary user with
`CAP_NET_BIND_SERVICE` in its ambient set and nothing else in its bounding
set.

A last flag closes the loop: **no new privileges**, set on a process by
`prctl(PR_SET_NO_NEW_PRIVS)`, is inherited by every child and can never be
cleared. Under it, executing a setuid program or one with file capabilities
grants nothing, so a confined process cannot climb out through such a
program.

## Least privilege

In 1975 Jerome Saltzer and Michael Schroeder listed eight design principles
for protecting information in computer systems. One of them is the principle
of **least privilege**: "every program and every user of the system should
operate using the least set of privileges necessary to complete the job."
Its reason is damage control. A program that holds only what its work needs
can, when it fails or is taken over, do only that much harm, and what it
holds is short enough to review.

Applied to a Linux service, least privilege means: a user of its own, never
root; no capability but the ones its work needs; write access only to its
own directories; no network if it needs none; and no way back up, by no new
privileges. The same paper's principle of *fail-safe defaults* adds the
direction: start with nothing, and grant each thing by name.

## Caveats

- **Permissions are discretionary.** The owner of a file decides who may read
  it, and a program running as that owner can give its files away. Only
  confinement that the program cannot change, described in
  [Isolating a process](isolating-a-process.md), holds against a compromised
  owner.
- **Some capabilities are root in disguise.** `CAP_SYS_ADMIN` allows so much
  that it is nearly root; `CAP_DAC_OVERRIDE`, `CAP_SYS_MODULE`,
  `CAP_SYS_PTRACE` and `CAP_NET_RAW` each open a way to more. Granting one is
  a decision, not a detail.
- **setuid programs are attack surface.** Every setuid-root program on a
  system is a door to root for any local user who finds its flaw. Fewer is
  better, and a confined service should not be able to use any.
- **A group is a key that is easy to forget.** Membership of groups such as
  `disk`, `docker` or `sudo` grants root or near-root, and is easy to grant
  in passing.
- **Passwords are weak secrets.** A login by key, as SSH offers, cannot be
  guessed and is not reused across sites.
- **UIDs are only numbers.** A UID that a removed account leaves behind is
  given to the next account created, together with every file the old one
  still owns.

## Where atomos uses it

- No account on an atomos machine has a password: a person logs in with an
  SSH key, and password logins are forbidden.
  [Add users and SSH keys](../../guides/users/add-users-and-ssh-keys.md) is
  the guide to it.
- No service atomos runs is root unless it is one of a short, closed list of
  cases that cannot be anything else. A service runs as a dynamic user or a
  service account of its own, with an empty capability bounding set but for
  the grants it names, no new privileges, a umask of `0077`, and setuid and
  setgid programs refused.
- No file of an atomos image carries a setuid or setgid bit or a file
  capability, and no file a person makes in their home does anything with
  one: `/home` is mounted `nosuid`, a mount of its own. The root itself is
  not, by a ruling that keeps room for an SELinux policy; the kernel atomos
  ships today has no SELinux, and nothing on the image is setuid.
- Every program of a person's starts with a umask of `0077` too, wherever
  it starts: the desktop session and its apps, a login over SSH, and the
  person's own services. What a person saves has no permission for the
  group or for others; a file keeps the mode it has until its owner
  changes it with `chmod`.
- A kiosk never runs as root, and a service a project declares never does.
- Every account an image names is checked at build time against the
  accounts Debian and its packages create.
- The administrators of a project are not accounts on its machines: they are
  people with keys who sign the project's changes, as
  [Administrators and their rights](../../concepts/administrators-and-rights.md)
  explains. Root on a machine is theirs alone, and only theirs who hold
  `full` there: they act as root through `run0`, under their own names. An
  atomos machine has no `sudo`, and no group grants root, so a person's
  account in `users` never reaches it. atomos's own authority behind `run0`
  is not built yet, and how an administrator's login reaches it is still
  being decided; until then nobody reaches root through it.

## Specifications

- [credentials(7)](https://man7.org/linux/man-pages/man7/credentials.7.html),
  process identifiers and user and group identifiers
- [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html),
  the overview of Linux capabilities
- [PR_SET_NO_NEW_PRIVS](https://docs.kernel.org/userspace-api/no_new_privs.html),
  the Linux kernel's documentation of no new privileges
- [POSIX.1-2024, chmod](https://pubs.opengroup.org/onlinepubs/9799919799/functions/chmod.html),
  the file mode bits
- J. H. Saltzer and M. D. Schroeder,
  [*The Protection of Information in Computer Systems*](https://www.cs.virginia.edu/~evans/cs551/saltzer/),
  Proceedings of the IEEE 63(9), 1975
- [Debian Policy Manual, users and groups](https://www.debian.org/doc/debian-policy/ch-opersys.html#users-and-groups)

## Related

- [Isolating a process](isolating-a-process.md), confinement beyond
  permissions
- [Services and systemd](services-and-systemd.md), where a service's user
  and capabilities are written
- [SSH and its keys](../services/ssh.md), logging in without a password
- [Passphrases and key stretching](../cryptography/passphrases.md), why a
  password is stored as a slow hash
