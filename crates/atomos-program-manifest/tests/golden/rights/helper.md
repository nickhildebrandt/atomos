# What atomos-thumbnails may do

Make the pictures' thumbnails in helpers that confine themselves

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- a user of the moment: systemd makes it up as it starts and takes it away after, so that nothing it leaves is another's

## What it reads and writes

Nothing beyond the baseline.

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map
- @clock: it reads the kernel's discipline of the clock
- @sandbox: its helpers lay their own Landlock domain and seccomp filter before their work (decision 0139)

## The devices it reaches

- char-ptp r: the hypervisor's clock, to read, on a virtual machine of KVM's

## The network it reaches

- the network, over IPv4 and IPv6: it answers or asks on the network; who reaches it is the firewall's to say
- sockets of AF_UNIX, AF_INET, AF_INET6, AF_NETLINK: the address families it may open a socket in, and no other
- netlink: it hears the kernel's announcements of addresses and routes

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

Nothing beyond the baseline.

## Its powers

- the kernel's discipline of the clock, to read: whether the clock is synchronised and how far it may be off; it can change none of it
- helpers that confine themselves: each lays its own Landlock domain and seccomp filter before its work (decision 0139)
- without ProtectClock=: it reads the kernel's discipline of the clock, which ProtectClock= refuses; without CAP_SYS_TIME the kernel refuses every change.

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
- reach /etc/kea: another program's, which it has no business with, though the baseline would let it read it
