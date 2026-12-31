# What atomos-ingress-clients may do

Tell the XDP ingress program the clients that hold a lease

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- a user of the moment: systemd makes it up as it starts and takes it away after, so that nothing it leaves is another's
- a member of the group atomos-ingress: the pins' file system hands the one table it writes to this group
- a member of the group _kea: Kea's leases, which it tells the program the clients of, are this group's to read

## What it reads and writes

Nothing beyond the baseline.

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map
- bpf: it tells the XDP program the clients that hold a lease, through the one table of it the file system hands its group (decision 0086), with no capability, and therefore makes the bpf system call, which @system-service leaves out

## The devices it reaches

Nothing beyond the baseline.

## The network it reaches

- local sockets alone: the sockets bound to paths, reached across a network namespace of its own
- sockets of AF_UNIX: the address families it may open a socket in, and no other

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- memory up to 64M: a ceiling: past it the kernel ends it
- 4 processes and threads at most: a ceiling on what it may start

## Its powers

- the case of the packet filter's table: it tells the XDP program the clients that hold a lease, through the one table of it the file system hands its group (decision 0086), with no capability, and therefore makes the bpf system call, which @system-service leaves out

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

- send to or receive from an address it is not granted above: the kernel holds every socket of IP's it opens to them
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
- reach /etc/kea: another program's, which it has no business with, though the baseline would let it read it
- reach /run/kea: another program's, which it has no business with, though the baseline would let it read it
