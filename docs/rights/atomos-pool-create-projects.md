# What atomos-pool-create-projects may do

Create the pool projects at the machine's first start

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- root: it makes pools and datasets, whose root directories ZFS gives to the user that makes them: they are root's, never a user's of the moment, whose uid the next service is given; with only the powers below, under the whole baseline

## What it reads and writes

- /efi/EFI/ATOMOS, to write: it records there, on the ESP, the GUID of the pool it creates, which the machine keeps

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- /dev/zfs rw: what ZFS's programs ask its kernel module through (decision 0054)
- block-sd rw, block-virtblk rw, block-blkext rw, block-mmc rw: the machine's disks, which a pool is looked for on and written to

## The network it reaches

- no network: a network namespace of its own, with nothing in it
- no socket at all: it opens no socket of any address family

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- 3min of running: past it the unit fails, said as a timeout

## Its powers

- CAP_SYS_ADMIN: it grants ZFS's powers, makes a pool's datasets or asks a disk for its health (Q-218)

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

- send to or receive from an address it is not granted above: the kernel holds every socket of IP's it opens to them
- open a socket: it is granted no address family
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
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
