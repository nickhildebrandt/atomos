# What freespace may do

The service freespace, which the configuration declares

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- the account freespace: an account the image names, which owns what it keeps between its runs
- a member of the group atomos-gpio: the files of the device gpio it is granted are this group's

## What it reads and writes

- /var/lib/freespace: its state directory, which systemd makes and hands to it: what it keeps between its runs
- /run/freespace: its runtime directory, which systemd makes and hands to it: gone at the latest when the machine stops
- /srv/work/releases, to read: what it reads, without which it does not start
- /var/lib/freespace on the dataset data/freespace: what it keeps there outlives a boot, on the pool that holds the machine's state (decision 0094)

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- char-gpiochip rw: a device of the configuration's one vocabulary of devices, which the configuration grants it (Q-193)

## The network it reaches

- the network, over IPv4 and IPv6: it answers or asks on the network; who reaches it is the firewall's to say
- sockets of AF_UNIX, AF_INET, AF_INET6: the address families it may open a socket in, and no other
- tcp/9123 opened from the network home: the firewall's one list of openings opens it there, 300 a second, 50 at once from one address at most: service freespace (unlisted), which this file asked for

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

Nothing beyond the baseline.

## Its powers

Nothing beyond the baseline.

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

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
- set the clock, or read its discipline: the clock is the time service's
- change the machine's name: the name is the configuration's
- make a file that runs with its owner's rights: no file it drops can be used to climb back out
- take realtime scheduling: it would starve the rest of the machine
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
