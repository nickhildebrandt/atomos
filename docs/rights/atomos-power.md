# What atomos-power may do

The power profiles and the empty battery's power-off

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- root: it writes the power profiles to the processors' and the firmware's settings, root's files under /sys, and asks systemd's manager over the system bus, which takes a power-off from root without asking polkit, to power the machine off at an empty battery; with only the powers below, under the whole baseline

## What it reads and writes

- /var/lib/atomos-power: its state directory, which systemd makes and hands to it: what it keeps between its runs
- /sys/devices/system/cpu, to write: it writes the processors' or the firmware's power settings there, as the profile held asks
- /sys/firmware/acpi/platform_profile, to write, where it is there: it writes the processors' or the firmware's power settings there, as the profile held asks
- a /run of its own: no socket of another daemon's is there for it, nor one a later systemd adds
- /run/systemd/notify, to read: it tells systemd it is ready over its manager's socket
- /run/dbus, to read: it starts poweroff.target (StartUnit, replace-irreversibly) at an empty battery, over the system bus
- /run/systemd/sessions, to read: logind's records of who is in front of the machine, by which it judges a change of the profile
- /run/systemd/users, to read: logind's records of who is in front of the machine, by which it judges a change of the profile

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- a /dev of its own, with the pseudo devices alone: it is granted no device, and cannot see what the machine has plugged in

## The network it reaches

- local sockets alone: the sockets bound to paths, reached across a network namespace of its own
- sockets of AF_UNIX, AF_NETLINK: the address families it may open a socket in, and no other
- netlink: it hears the kernel's announcements of addresses and routes

## The buses it speaks on

- the system bus, to ask systemd's manager: it starts poweroff.target (StartUnit, replace-irreversibly) at an empty battery, over the system bus

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

Nothing beyond the baseline.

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
- take realtime scheduling: it would starve the rest of the machine
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
