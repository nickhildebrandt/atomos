# What wireplumber@40907 may do

WirePlumber, the person's sound and video session manager

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- the person's account, nick: it is a program of the person's session, which acts for the person and may do no more than the person may

## What it reads and writes

- /run/wireplumber-40907: its runtime directory, which systemd makes and hands to it: gone at the latest when the machine stops
- of the person's own, /home/nick/.local/state/wireplumber, /run/user/40907: it is a program of the person's session, and works on what the person keeps there; nothing else of the home is there for it

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- char-alsa rw: a device of the configuration's one vocabulary of devices, which the configuration grants it (Q-193)
- char-video4linux rw, char-media rw: a device of the configuration's one vocabulary of devices, which the configuration grants it (Q-193)

## The network it reaches

- the kernel's own view of the network, and no socket a packet leaves by: what changing the firewall's sets is
- sockets of AF_NETLINK, AF_UNIX: the address families it may open a socket in, and no other

## The buses it speaks on

Nothing beyond the baseline.

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- 65536 open files: a ceiling on the files it holds open
- counted with the work of the account 40907: it runs as that account's work, bounded with the rest of it

## Its powers

Nothing beyond the baseline.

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
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- make the calls of @privileged: it is granted no capability those calls ask, and does not even make them
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
- reach /run/wireplumber-40907/runtime/systemd: another program's, which it has no business with, though the baseline would let it read it
