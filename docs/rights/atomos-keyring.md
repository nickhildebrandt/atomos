# What atomos-keyring may do

Open this machine's vault and hold it

Written by atomos from the program's manifest, as its unit is (decision 0411): each grant with its reason, and what its walls keep it from.

## Who it runs as

- root: it opens the machine's vault and holds its keys, which are root's, and answers NetworkManager, which is root; with only the powers below, under the whole baseline
- a member of the group tss: the TPM's resource manager, which it speaks to, is this group's to open

## What it reads and writes

- /run/atomos-keyring: its runtime directory, which systemd makes and hands to it: gone at the latest when the machine stops
- /var/lib/atomos-keyring/vault, to write, where it is there: it keeps the device vault in its dataset there
- a /run of its own: no socket of another daemon's is there for it, nor one a later systemd adds
- /run/systemd/notify, to read: it tells systemd it is ready over its manager's socket
- /run/dbus, to read: it restarts a unit whose credential it renewed (TryRestartUnit), and answers NetworkManager, over the system bus
- /run/systemd/tpm2-pcr-public-key.pem, to read, where it is there: the image's signed PCR policy, by which the TPM opens the vault's seal
- /run/systemd/tpm2-pcr-signature.json, to read, where it is there: the image's signed PCR policy, by which the TPM opens the vault's seal
- /run/atomos-early, to read, where it is there: it takes the unlock key the early unit opened the vault with from its socket there

## The system calls it makes

- @system-service memfd_secret: the set a well-behaved service makes, and the memory atomos keeps a secret in, which the kernel itself does not map

## The devices it reaches

- /dev/tpmrm0 rw: the TPM, through the resource manager in front of it

## The network it reaches

- local sockets alone: the sockets bound to paths, reached across a network namespace of its own
- sockets of AF_UNIX: the address families it may open a socket in, and no other

## The buses it speaks on

- the system bus, to ask systemd's manager: it restarts a unit whose credential it renewed (TryRestartUnit), and answers NetworkManager, over the system bus

Not said here yet: the names it owns on a bus and the Varlink interfaces it serves, which its description does not hold until roadmap M4.155.

## How much of the machine it may use

- memory that never leaves it: no swap and no core dump: it holds a secret, which a page swapped out or a dump would leave on a device

## Its powers

- without ProtectProc=: it reads the machine's processes by number, which hidepid= would hide from it.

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
- take realtime scheduling: it would starve the rest of the machine
- make a namespace: a namespace of its own would hide what it does from its walls
- change how the kernel runs its programs: its execution domain is the machine's
- make the system calls of another architecture: a second set of calls would pass its filter by
- make the calls of @privileged: it is granted no capability those calls ask, and does not even make them
- make the calls of @resources: it changes nothing of what the kernel grants a process
- map memory both writable and executable: nothing it is talked into downloading becomes something it runs
- reach a device it is not granted: every device is a grant
