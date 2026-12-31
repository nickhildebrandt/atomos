# What atomos-kiosk-program may do

The kiosk, showing https://intranet.example.com/lobby

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- the account kiosk: an account the image names, which owns what it keeps between its runs
- a process namespace of its own: it sees no process but its own, and can signal none
- a member of the group atomos-kiosk-screen: the compositor's socket, of which it is a client, is this group's alone to reach

## What it reads and writes

- /var/lib/atomos-kiosk: its state directory, which systemd makes and hands to it: what it keeps between its runs

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map
- chroot @pkey: it runs a web browser and therefore has MemoryDenyWriteExecute lifted, because it compiles the scripts of the pages it shows; ProcSubset lifted, because it reads the processor and the memory the machine has from /proc; RestrictNamespaces narrowed to net, pid and user, which its sandbox confines each page in; chroot allowed, which it shuts each page out of the file system with; and @pkey allowed, the memory protection keys V8 guards the code it compiles with

## The devices it reaches

Nothing beyond the baseline.

## The network it reaches

- the network, over IPv4 and IPv6: it answers or asks on the network; who reaches it is the firewall's to say
- sockets of AF_UNIX, AF_INET, AF_INET6: the address families it may open a socket in, and no other

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- counted with the work of the account 763: it runs as that account's work, bounded with the rest of it

## Its powers

- the case of a web browser: it runs a web browser and therefore has MemoryDenyWriteExecute lifted, because it compiles the scripts of the pages it shows; ProcSubset lifted, because it reads the processor and the memory the machine has from /proc; RestrictNamespaces narrowed to net, pid and user, which its sandbox confines each page in; chroot allowed, which it shuts each page out of the file system with; and @pkey allowed, the memory protection keys V8 guards the code it compiles with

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
- make a namespace but of net pid user: what its case confines its own work in, and no other
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- reach a device it is not granted: every device is a grant
