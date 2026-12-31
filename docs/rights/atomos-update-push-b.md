# What atomos-update-push-b may do

Write a version an administrator pushes into slot b

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- root: it keeps the machine's versions: the slots' partitions, the ESP, the TPM and the firmware's variables are root's; with only the powers below, under the whole baseline

## What it reads and writes

- /run/atomos-update-restart: its runtime directory, which systemd makes and hands to it: gone at the latest when the machine stops
- /efi, to write: it writes the version's boot entry and the brake's ledger on the ESP
- a /run of its own: no socket of another daemon's is there for it, nor one a later systemd adds
- /run/atomos-update-floor, to read, where it is there: the minimum a version must meet, which it refuses a push below
- /run/atomos-update-hardware, to read, where it is there: the machine's hardware as recorded, which a version must support
- /run/atomos-brake, to read: the velocity brake's clock, by which it counts what it writes

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map
- @clock: it reads the kernel's discipline of the clock

## The devices it reaches

- /dev/disk/atomos/b rw, /dev/disk/atomos/b-verity rw: one update slot of the disk the machine started from, and nothing else of the disk (decision 0098)
- /dev, read-only: no link udev made is replaced, and a device opens only as its grants allow

## The network it reaches

- no network: a network namespace of its own, with nothing in it
- no socket at all: it opens no socket of any address family

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- 1d of running: past it the unit fails, said as a timeout

## Its powers

- the kernel's discipline of the clock, to read: whether the clock is synchronised and how far it may be off; it can change none of it
- without ProtectClock=: it reads the kernel's discipline of the clock, which ProtectClock= refuses; without CAP_SYS_TIME the kernel refuses every change.

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

- send to or receive from an address it is not granted above: the kernel holds every socket of IP's it opens to them
- open a socket: it is granted no address family
- hold a capability: it is granted none
- gain a privilege its parent did not have: no program it runs can climb above it
- write anywhere but where it is granted above: the system is read-only to it
- see the persons' homes: they are no program's but their person's
- share its temporary files with another program: its /tmp is its own, in memory, and gone when it stops
- see the processes of another account: they are none of its business
- change the kernel's settings: the kernel is not a program's business
- load a kernel module: the kernel is not a program's business
- read the kernel's log: the kernel is not a program's business
- change how the machine's work is bounded: the control groups are systemd's
- change the machine's name: the name is the configuration's
- make a file that runs with its owner's rights: no file it drops can be used to climb back out
- take realtime scheduling: it would starve the rest of the machine
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
