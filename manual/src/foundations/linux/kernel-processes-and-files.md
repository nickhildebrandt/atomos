---
type: explanation
---

# The kernel, processes and files

A computer runs many programs at once, and none of them may read another's
memory, take the whole processor or write to the disk as it pleases. An
operating system is what makes that so. This page explains how Linux divides
the work between the kernel and the programs it runs, what a process is,
what a file is, and how the two meet in system calls -- the vocabulary every
other page of this part uses.

## Kernel and user space

The processor of a PC runs in one of two privilege levels that matter here.
Code in the higher one, *kernel mode*, may reach every byte of memory, every
device register and the tables that describe memory itself. Code in the lower
one, *user mode*, may reach only the memory it was given, and traps into the
kernel the moment it tries anything else.

The **kernel** is the one program that runs in kernel mode. Linux is a
kernel: it schedules programs onto the processors, gives each its memory,
drives the devices and decides who may do what. Everything else -- the
shell, a web server, the service manager -- runs in **user space**, in user
mode, and can only *ask* the kernel to act for it.

Linux is a *monolithic* kernel: its drivers, file systems and network stack
run inside the kernel, in one address space, rather than as separate
programs. A driver can therefore be fast, and a fault in a driver can bring
down the whole machine. Parts of it can be loaded while the machine runs, as
*kernel modules*, and a machine that loads none it does not need has less
code in its most privileged place.

{{#diagram kernel-processes-and-files}}

## System calls

A program asks the kernel for something by a **system call**: it puts a
number and its arguments into registers and executes an instruction
(`syscall` on x86-64) that switches the processor into kernel mode at a
point the kernel chose. The kernel checks the request, acts, and returns a
result or an error number: `EACCES` when permission is denied, `ENOENT`
when there is no such file.

Linux has about 460 system calls on x86-64, among them:

| System call | What it asks for |
| --- | --- |
| `openat`, `read`, `write`, `close` | a file opened, read, written and closed |
| `mmap` | memory, or a file seen as memory |
| `clone`, `execve`, `wait4` | a new process, a new program in it, its end awaited |
| `socket`, `connect`, `sendmsg` | a connection to another program or machine |
| `mount` | a file system attached to the tree |
| `ioctl` | anything a device offers that fits no other call |

Almost no program makes these calls itself. The C library, on Debian the GNU
C Library, wraps each in a function, and a program written in another
language usually goes through it too. The boundary is the same either way:
everything a program can do to the machine passes through a few hundred
well-defined doors, and the kernel guards each of them. That is also why the
kernel can confine a program by refusing some of those doors, as
[Isolating a process](isolating-a-process.md) explains.

## Processes

A **process** is a program while it runs: its code, its memory, its open
files and the identity it acts under. Each has a number, the *process ID*,
and a parent, the process that started it. The kernel keeps them as a tree,
with process 1 at the root, the first program the kernel starts. When a
parent exits first, its children are handed to process 1, which also
collects the exit status of every orphan so that it does not linger.

A new process is made in two steps that Unix has used since the 1970s.
`fork` (on Linux, `clone`) makes a copy of the calling process; `execve`
replaces the program in a process with another, keeping the process ID and
the open files. A shell runs a command by forking itself and executing the
command in the child. The kernel copies memory lazily, only when either side
writes to a page, so the copy is cheap.

Each process has:

- **Its own virtual memory.** Every address a program uses is translated by
  the processor's page tables into physical memory the kernel assigned. Two
  processes may use the same address and see different bytes, and a process
  cannot name memory it was not given.
- **Its credentials.** A user ID and group IDs, and a set of capabilities,
  which decide what the kernel allows it. [Users, permissions and
  capabilities](users-and-permissions.md) explains them.
- **Its file descriptor table.** Small integers -- 0, 1, 2 and up -- each
  naming something the process has open. By convention 0 is standard input, 1
  standard output and 2 standard error.
- **Its signals.** Short notices the kernel delivers, such as `SIGTERM`, a
  request to stop, and `SIGKILL`, which ends the process and cannot be caught.

A process that runs in the background without a terminal and offers a
service to others is a *daemon*. Starting, watching and stopping daemons is
the service manager's work, [Services and systemd](services-and-systemd.md).

### Threads and scheduling

A process may run several *threads*: paths of execution that share its
memory and files. To the Linux scheduler every thread is a task of its own.
The scheduler gives each runnable task a share of a processor; Linux 6.6
replaced the long-standing Completely Fair Scheduler with EEVDF, which also
weighs how soon a task should run. A process can be held to a share of the
processors and of memory by a *control group*, which the service manager
creates for every service.

Beside that fair share, a thread may run under a *realtime policy*,
`SCHED_FIFO` or `SCHED_RR`, at a priority from 1 to 99: a runnable realtime
thread runs before every ordinary one, whatever their share. That is what a
thread with a deadline needs -- the one that fills a sound card's buffer
before it runs dry, the one that hands the screen its next frame -- and
what a runaway thread must not have, since it would keep a processor from
everything else. Three things keep it in bounds: the kernel leaves ordinary
threads 5 % of each second whatever runs realtime; a process's limit of
realtime time, `RLIMIT_RTTIME`, ends a thread that runs longer than that
without waiting for anything; and `SCHED_RESET_ON_FORK` keeps the policy
from passing to the thread's children. Setting a realtime policy is a
privilege (`CAP_SYS_NICE`, or a raised `RLIMIT_RTPRIO`).

## Files and the tree

On Unix, "everything is a file" is a slight exaggeration with a useful core:
a great many things are reached through the same calls, `open`, `read`,
`write` and `close`, by a name in one tree that starts at `/`.

- A **regular file** is a sequence of bytes on a file system.
- A **directory** maps names to files.
- A **symbolic link** is a file that holds another path.
- A **device file** in `/dev` stands for a device: `/dev/nvme0n1` for a whole
  disk, `/dev/tpmrm0` for the TPM. Reading it reads the device.
- A **socket** or a **pipe** connects two programs.
- The **pseudo file systems** `/proc` and `/sys` are not stored anywhere: the
  kernel makes them up as they are read. `/proc/<pid>/` describes a process,
  and `/sys` the devices and many of the kernel's settings.

Behind a name stands an *inode*: the record of the file's type, owner,
permissions, size and where its data lies. A name is only a link to an
inode; a file can have several names, and its data goes when its last name
is removed and nobody holds it open.

### Mounting

A disk holds one or more file systems, and a file system becomes reachable
only when it is **mounted**: attached at a directory of the tree, its
*mount point*. Everything under that directory is then the mounted file
system's. The tree a process sees is therefore built at runtime, from many
file systems, and need not be the same for every process -- the basis of
the *mount namespaces* that give a service a tree of its own.

The Filesystem Hierarchy Standard says what goes where: programs in
`/usr/bin`, libraries in `/usr/lib`, configuration in `/etc`, data that
changes in `/var`, files in memory that are gone at the next start in `/run`
and `/tmp`. Debian has merged `/bin`, `/sbin` and `/lib` into `/usr`, so that
everything a release installs is under one directory. That is what lets a
system put the whole of its software on one read-only file system.

## From power on to the first process

The firmware starts a boot loader, which loads the kernel and an *initial
file system* into memory; the kernel unpacks the initial file system and
runs its first program as process 1. That program finds the real root file
system, mounts it and hands over to the service manager, which starts
everything else. [How a PC starts](../boot/how-a-pc-starts.md) and
[Unified kernel images](../boot/unified-kernel-images.md) tell this part in
detail.

## Caveats

- **The kernel is one trust domain.** A flaw in any driver or file system is
  a flaw in the most privileged code on the machine. Fewer modules loaded,
  fewer devices exposed and fewer system calls allowed shrink the code an
  attacker can reach, but do not remove it.
- **Root is not the kernel.** A process running as root is still in user
  space and still asks; but root can load modules, write to devices and
  change the kernel's settings, so in practice root that is not confined can
  become the kernel.
- **"Everything is a file" leaks.** Many devices and kernel interfaces are
  driven by `ioctl` calls whose meaning differs per device, and a few
  important ones -- network interfaces, routes -- are no files at all and are
  reached over netlink sockets.
- **Memory is overcommitted.** Linux grants more memory than it has, on the
  bet that not all of it is used. When the bet fails, the out-of-memory
  killer ends a process to free memory, which may be one you care about.
  Limits per service are the defence.
- **A process sees more than it needs by default.** Unless confined, every
  process can list every other in `/proc`, read most of `/etc` and reach the
  network. Confinement is something added, not the starting point.

## Where atomos uses it

- Every atomos image runs Debian 13's Linux kernel, the 6.12 series, and
  blocks the kernel modules a machine has no use for, so that they cannot be
  loaded even by root.
- Process 1 of every atomos machine is `atomos-init`, a small program of
  atomos's own in the initial file system: it mounts the verified system and
  the writable layer over it and then executes the service manager, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  describes.
- The system of an atomos machine is the merged `/usr` tree and its
  neighbours, read-only and checked block by block, and only `/etc`, `/var`
  and the memory file systems are written while it runs.
- atomos's own programs make every system call beyond what Rust's standard
  library makes through one crate, `atomos-syscall`, so that the code that
  talks to the kernel directly is in one place and reviewed there.
- On a machine with a desktop session, no program of a person's may set a
  realtime policy for itself. One service, `atomos-realtime`, holds
  `CAP_SYS_NICE` and grants it on request over the system bus, through the
  interface PipeWire already asks: `SCHED_RR` with `SCHED_RESET_ON_FORK`
  at a priority of at most 20, to a thread of the sound server or the
  compositor of the person at the screen, whose process limited its own
  realtime time to at most 200 ms first, and at most two such threads of
  the sound server's and one of the compositor's a person at once. Who
  asks is told by the bus's pidfd of the caller, never by a number the
  caller names. Realtime threads run ahead of every ordinary one, so the
  service keeps a canary, on RealtimeKit's model: a thread of its own at
  the top of ordinary scheduling that cheeps every quarter of a second.
  When it goes unheard for three quarters of a second, realtime threads
  have kept the processors from everything else, and every thread granted
  is put back to ordinary scheduling at once. The kernel's own throttle,
  which keeps a twentieth of every second for ordinary threads, is why
  the threshold is under a second.

## Specifications

- [POSIX.1-2024](https://pubs.opengroup.org/onlinepubs/9799919799/),
  *IEEE Std 1003.1-2024, The Open Group Base Specifications Issue 8*
- [syscalls(2)](https://man7.org/linux/man-pages/man2/syscalls.2.html), the
  Linux system calls, from the Linux man-pages project
- [The Linux kernel user-space API guide](https://docs.kernel.org/userspace-api/index.html)
- [Filesystem Hierarchy Standard 3.0](https://refspecs.linuxfoundation.org/FHS_3.0/fhs-3.0.html),
  *The Linux Foundation*
- [proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html), the process
  information pseudo file system
- [sched(7)](https://man7.org/linux/man-pages/man7/sched.7.html), the
  scheduling policies and their limits
- D. M. Ritchie and K. Thompson,
  [*The UNIX Time-Sharing System*](https://dl.acm.org/doi/10.1145/361011.361061),
  Communications of the ACM 17(7), 1974

## Related

- [Users, permissions and capabilities](users-and-permissions.md), who a
  process acts as
- [Isolating a process](isolating-a-process.md), how the kernel gives a
  process a smaller world
- [Services and systemd](services-and-systemd.md), the process that starts
  all the others
- [Disks, partitions and filesystems](../storage/disks-and-filesystems.md),
  what is mounted
