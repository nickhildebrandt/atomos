# What atomos-search-feed may do

Feed a person's search service the changes of their home

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- the account atomos-search-feed: an account the image names, which owns what it keeps between its runs

## What it reads and writes

Nothing beyond the baseline.

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map
- fanotify_init fanotify_mark: it feeds a person's search service the changes of their home's file system (decision 0205), and therefore makes the fanotify_init and fanotify_mark system calls, which @system-service leaves out; has ProtectHome narrowed to read-only, as it opens each home's mount point where the mount table names it, and writes none of it

## The devices it reaches

Nothing beyond the baseline.

## The network it reaches

- no network: a network namespace of its own, with nothing in it
- no socket at all: it opens no socket of any address family

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- memory up to 32M: a ceiling: past it the kernel ends it
- 1 processes and threads at most: a ceiling on what it may start

## Its powers

- CAP_SYS_ADMIN: it grants ZFS's powers, makes a pool's datasets or asks a disk for its health (Q-218)
- the case of a home's changes: it feeds a person's search service the changes of their home's file system (decision 0205), and therefore makes the fanotify_init and fanotify_mark system calls, which @system-service leaves out; has ProtectHome narrowed to read-only, as it opens each home's mount point where the mount table names it, and writes none of it
- without RestrictSUIDSGID=: it opens files beneath a directory with openat2(2), which the seccomp rule of RestrictSUIDSGID= answers ENOSYS as a whole, as it cannot read the flags openat2 holds in a struct (systemd.exec(5)); harmless, as it writes nowhere but what is its own unit's alone and gone when it stops -- ProtectSystem=strict, no writable path and no directory of its own -- so that no file it could make set-user-ID is there for another, and NoNewPrivileges=yes keeps whatever it runs from gaining by one.

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

- send to or receive from an address it is not granted above: the kernel holds every socket of IP's it opens to them
- open a socket: it is granted no address family
- gain a privilege its parent did not have: no program it runs can climb above it
- write anywhere but where it is granted above: the system is read-only to it
- write in the persons' homes: it reads them, and they are no program's to change
- share its temporary files with another program: its /tmp is its own, in memory, and gone when it stops
- see the processes of another account: they are none of its business
- change the kernel's settings: the kernel is not a program's business
- load a kernel module: the kernel is not a program's business
- read the kernel's log: the kernel is not a program's business
- change how the machine's work is bounded: the control groups are systemd's
- set the clock, or read its discipline: the clock is the time service's
- change the machine's name: the name is the configuration's
- take realtime scheduling: it would starve the rest of the machine
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
