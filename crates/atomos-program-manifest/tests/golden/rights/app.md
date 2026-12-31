# What atomos-shell may do

The person's desktop shell

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- the person's account, ada: it is a program of the person's session, which acts for the person and may do no more than the person may

## What it reads and writes

- of the person's own, /run/user/1000: it is a program of the person's session, and works on what the person keeps there; nothing else of the home is there for it

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- the card and the keyboards of the console tty1, as logind hands them over: it is a compositor, which draws on the card logind hands it and takes the input logind hands it, and opens no device itself (decision 0293)

## The network it reaches

- local sockets alone: the sockets bound to paths, reached across a network namespace of its own
- sockets of AF_UNIX, AF_NETLINK: the address families it may open a socket in, and no other

## The buses it speaks on

- the person's bus, at /run/user/1000/bus: it is a program of the person's session, which serves or asks on it

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- weighed -100 by the out-of-memory killer: where it stands among what is ended first when the memory runs out

## Its powers

- the case of the grant of realtime scheduling: it grants realtime scheduling to a thread of the compositor's or the sound server's of the person at the screen (decision 0253), and therefore has RestrictRealtime lifted, because setting another user's thread's realtime policy is what it does; and ProtectProc lifted, because it reads the caller's /proc/\<pid\>/limits and /proc/\<pid\>/task, which another user's process hides; ProcSubset=pid stays

## What it may ask the person for

Nothing. A person's camera, microphone, screen, location, notifications, files and devices are asked for in the one protected dialog (decision 0297), by a program whose description names them, and the person decides; this one's names none.

## What it may never do

- send to or receive from an address it is not granted above: the kernel holds every socket of IP's it opens to them
- hold a capability: it is granted none
- gain a privilege its parent did not have: no program it runs can climb above it
- write anywhere but where it is granted above: the system is read-only to it
- see the persons' homes: they are no program's but their person's
- share its temporary files with another program: its /tmp is its own, in memory, and gone when it stops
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
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
