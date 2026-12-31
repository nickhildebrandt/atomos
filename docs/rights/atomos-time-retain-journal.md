# What atomos-time-retain-journal may do

Keep the journal for the security evidence's period by the clock the time service set

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- root: it removes the journal's files once the security evidence's period has passed, from journald's directories, which are root's: never a user's of the moment, whose uid the next service is given; with only the powers below, under the whole baseline

## What it reads and writes

- /var/log/journal, to write, where it is there: it removes the journal's files there once the security evidence's period has passed
- /run/log/journal, to write, where it is there: it removes the journal's files there once the security evidence's period has passed

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map
- @clock: it reads the kernel's discipline of the clock

## The devices it reaches

- a /dev of its own, with the pseudo devices alone: it is granted no device, and cannot see what the machine has plugged in

## The network it reaches

- no network: a network namespace of its own, with nothing in it
- no socket at all: it opens no socket of any address family

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- 10min of running: past it the unit fails, said as a timeout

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
