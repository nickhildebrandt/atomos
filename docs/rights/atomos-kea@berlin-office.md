# What atomos-kea@berlin-office may do

Hand addresses out on berlin-office

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- the account _kea: an account the image names, which owns what it keeps between its runs

## What it reads and writes

- /var/lib/kea: its state directory, which systemd makes and hands to it: what it keeps between its runs
- /run/kea/berlin-office: its runtime directory, which systemd makes and hands to it: gone at the latest when the machine stops
- /etc/kea/kea-dhcp4-berlin-office.conf, to read: what it reads, without which it does not start

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

Nothing beyond the baseline.

## The network it reaches

- the interfaces down to their frames, over IPv4: what a DHCP server is, which answers a client that has no address yet
- sockets of AF_UNIX, AF_INET, AF_PACKET, AF_NETLINK: the address families it may open a socket in, and no other
- netlink: it hears the kernel's announcements of addresses and routes

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

Nothing beyond the baseline.

## Its powers

- CAP_NET_BIND_SERVICE: it binds a port below 1024, without being root
- CAP_NET_RAW: it opens a raw socket, as a DHCP client or server does

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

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
