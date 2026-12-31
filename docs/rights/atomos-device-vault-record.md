# What atomos-device-vault-record may do

Tell the keyring what this machine's pool records of its device vault

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- root: it reads and writes the device vault's entry in its pool's record, which ZFS answers to root alone, and tells the keyring over its socket in a directory root's alone; with only the powers below, under the whole baseline

## What it reads and writes

- a /run of its own: no socket of another daemon's is there for it, nor one a later systemd adds
- /run/atomos-keyring/device, to read, where it is there: it tells the keyring over its socket there what the pool records of the device vault

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- /dev/zfs rw: what ZFS's programs ask its kernel module through (decision 0054)

## The network it reaches

- local sockets alone: the sockets bound to paths, reached across a network namespace of its own
- sockets of AF_UNIX: the address families it may open a socket in, and no other

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- 1min of running: past it the unit fails, said as a timeout

## Its powers

- CAP_SYS_ADMIN: it grants ZFS's powers, makes a pool's datasets or asks a disk for its health (Q-218)

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

- send to or receive from an address it is not granted above: the kernel holds every socket of IP's it opens to them
- gain a privilege its parent did not have: no program it runs can climb above it
- write anywhere but where it is granted above: the system is read-only to it
- see the persons' homes: they are no program's but their person's
- share its temporary files with another program: its /tmp is its own, in memory, and gone when it stops
- see the processes of another account: they are none of its business
- change the kernel's settings: the kernel is not a program's business
- load a kernel module: the kernel is not a program's business
- read the kernel's log: the kernel is not a program's business
- change how the machine's work is bounded: the control groups are systemd's
- set the clock, or read its discipline: the clock is the time service's
- change the machine's name: the name is the configuration's
- make a file that runs with its owner's rights: no file it drops can be used to climb back out
- take realtime scheduling: it would starve the rest of the machine
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- make the calls of @privileged: it is granted no capability those calls ask, and does not even make them
- make the calls of @resources: it changes nothing of what the kernel grants a process
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
