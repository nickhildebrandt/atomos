---
type: explanation
---

# Isolating a process

Permissions decide what a user may do. They do not stop a program running as
that user from reading everything the user can read, seeing every other
process, reaching the whole network and asking the kernel for any of its
hundreds of system calls. Most flaws are exploited through exactly that
surplus. Linux therefore offers ways to give one process a smaller world.
This page explains the mechanisms -- namespaces, control groups, seccomp,
Landlock and mandatory access control -- how a service manager combines them
into a sandbox, and how far each one reaches.

This page builds on
[The kernel, processes and files](kernel-processes-and-files.md) and
[Users, permissions and capabilities](users-and-permissions.md).

## Defence in depth

No single mechanism is enough, because each answers a different question:

| Question | Mechanism |
| --- | --- |
| What can the process see? | namespaces |
| How much may it use? | control groups |
| Which system calls may it make? | seccomp |
| Which files may it reach, whoever it runs as? | Landlock, mount namespaces, mandatory access control |
| Which privileges can it ever gain? | the capability bounding set, no new privileges |

An attacker who takes over a confined program has to break through each
layer that stands between it and what they want. Layers that fail
independently multiply the work, which is the meaning of *defence in depth*.

{{#diagram isolating-a-process}}

## Namespaces: what a process can see

A **namespace** gives a process its own instance of something the kernel
otherwise shares among all processes. Linux has eight:

| Namespace | What the process gets of its own |
| --- | --- |
| mount | its own tree of mounted file systems |
| PID | its own process numbers; it sees only the processes inside |
| network | its own interfaces, addresses, routes and firewall |
| user | its own mapping of user and group IDs, and capabilities that count only inside |
| UTS | its own host name |
| IPC | its own System V message queues and shared memory |
| cgroup | its own view of the control group tree |
| time | its own offsets of the boot and monotonic clocks |

A process enters new namespaces when it is created, by flags to `clone`, or
later by `unshare` and `setns`. A service in a network namespace of its own
with no interface but loopback cannot open a connection to anything, however
it is taken over. A mount namespace lets a service see `/home` as empty,
`/usr` as read-only, and its own private `/tmp`.

The **user namespace** is the one that lets an unprivileged process build
the others: inside it the process may be UID 0 with every capability, but
only over the objects of namespaces it created, and the IDs it uses are
mapped onto a range outside that belongs to the user who made it. Rootless
containers and many build tools rest on this. The same power makes user
namespaces a large attack surface, since code that was once reachable only
by root becomes reachable by anyone who can create one.

**Containers**, as containerd and other runtimes run them, are no kernel
feature of their own: a container is a process in a set of new namespaces,
with a root file system from an image, held by control groups and filtered
by seccomp.

## Control groups: how much it may use

A **control group**, *cgroup*, holds a set of processes and everything they
start. In the unified hierarchy of cgroup version 2, controllers attached to
a group limit and account for:

- memory, `memory.max`, beyond which the kernel reclaims and then ends
  processes of that group alone;
- processor time, as a weight or a hard quota;
- the number of tasks, `pids.max`, which stops a fork bomb;
- input and output to block devices.

Limits protect the rest of the machine from one service that misbehaves or is
abused: a machine out of memory becomes a service out of memory, and the
rest goes on.

## Filtering system calls with seccomp

**seccomp** in its filter mode lets a process install a small program, in
the kernel's classic BPF, that the kernel runs on every system call the
process makes from then on. The filter sees the call's number and its
arguments as values, and answers: allow, fail with an error, end the
process, or log. A filter can only be added to, never removed, and it is
inherited by every child.

Most of the about 460 system calls are never needed by a given service. A
filter that allows only the ones it needs removes the rest from what an
attacker can reach: obscure, rarely tested calls in which kernel flaws are
found again and again. Installing a filter requires either
`CAP_SYS_ADMIN` or the *no new privileges* flag, so that a filter cannot be
used to trick a setuid program into failing in a dangerous place.

systemd groups calls into named sets. `@system-service` is the set an
ordinary service uses; `@mount`, `@module`, `@reboot`, `@raw-io`, `@swap` and
`@clock` are examples of sets a service normally has no use for.

## Landlock: which files it may reach

**Landlock**, in Linux since 5.13, lets an unprivileged process restrict
itself: it creates a *ruleset* of the kinds of access it is ever to have --
reading files, writing them, executing, making directories, connecting to a
TCP port -- adds rules that grant some of them below particular directories,
and enforces it. From then on the kernel refuses every other access, in
addition to the ordinary permissions, for the process and all its children.
Each kernel release extends what a ruleset can cover, counted as *ABI*
versions; Linux 6.12 has ABI 6, which also confines signals and abstract
Unix sockets to the process's own domain.

Landlock is the tool for a program that knows what it is about to do: an
archive reader that opens one file and writes into one directory can confine
itself to exactly that before it reads a byte of untrusted input.

## Mandatory access control

**Mandatory access control** puts a policy over the owners of files: a
profile, loaded by the administrator, says what a program may reach,
whatever user it runs as and whatever the file's mode says. Linux has
several such *security modules*. SELinux labels every file and process;
AppArmor, which Debian enables by default, describes each confined program
by the paths it may use. Debian ships AppArmor profiles for a number of its
daemons; some of them only name a program and confine nothing
(`flags=(unconfined)`).

A profile is a second policy beside the service's unit, and two policies
written by hand drift apart. The sound way is to compile both from one
description of the program: the unit's walls say what it sees and writes,
the profile what it may read and execute beyond that, which capabilities it
uses and which signals it takes, each layer deciding only what it alone can
decide.

{{#diagram one-description-two-walls}}

## The sandbox of a systemd service

A service manager is the natural place to apply all of this, because it
starts every service and knows what each one is. systemd turns each
mechanism into a line of the unit:

| Directive | Mechanism | Effect |
| --- | --- | --- |
| `NoNewPrivileges=yes` | no new privileges | nothing it runs can gain rights |
| `CapabilityBoundingSet=` | capabilities | the ceiling of what it can ever hold |
| `ProtectSystem=strict` | mount namespace | the whole tree read-only but for its own directories |
| `ProtectHome=yes`, `PrivateTmp=yes` | mount namespace | no home directories; a `/tmp` of its own |
| `PrivateNetwork=yes` | network namespace | no network but loopback |
| `RestrictAddressFamilies=` | seccomp | only the socket families it names |
| `SystemCallFilter=@system-service memfd_secret` | seccomp | only the calls of an ordinary service, and the one that makes memory the kernel itself does not map, which every secret is kept in |
| `ProtectKernelTunables=yes` and the like | mount namespace | `/proc/sys` and `/sys` read-only |
| `DevicePolicy=closed`, `DeviceAllow=` | cgroup device filter | only the devices it names |
| `MemoryMax=`, `TasksMax=` | control groups | a limit of its own |
| `DynamicUser=yes` | users | a user of its own, gone when it stops |

`systemd-analyze security <unit>` scores a unit by how many of these it uses,
from 0, confined, to 10, exposed.

## Caveats

- **The kernel is still shared.** Every mechanism on this page is enforced by
  the same kernel the confined process talks to. A flaw in a system call the
  filter allows can break all of them at once. Only a separate kernel -- a
  virtual machine -- removes that.
- **User namespaces widen the kernel's surface.** They let unprivileged code
  reach kernel paths written for root, and several kernel flaws were
  reachable only through them. A service that needs none should not be able
  to create one, which `RestrictNamespaces=` enforces.
- **A filter is only as good as its list.** A seccomp allow-list that is too
  wide protects little; one that is too narrow breaks the program on a rare
  path, which then gets the filter removed. Lists have to be derived from
  what the program does and tested.
- **Confinement is lost through what is shared.** A sandboxed program that may
  talk to a privileged service over a socket or D-Bus can ask it to act, and
  that service's checks of its caller become part of the sandbox.
- **Not every program survives every option.** `MemoryDenyWriteExecute=`
  breaks programs that compile code at runtime, and a private network breaks
  anything that needs the network. Each option has to fit the service.

## Where atomos uses it

- Every service atomos writes runs with one hardening baseline: no new
  privileges, `ProtectSystem=strict`, a private `/tmp`, an empty capability
  bounding set unless something is granted, `@system-service` and `memfd_secret`
  as its system call filter, a closed device policy, no write-and-execute memory and a
  network namespace of its own when it reaches no network. A daemon a
  package ships gets a hardening drop-in of its own, and each is held to an
  exposure ceiling measured with `systemd-analyze security`.
- What a service may do beyond the baseline is a positive grant visible in
  its unit -- a capability, a device, a writable path, an address family --
  and the baseline itself has no switch. The firewall follows the same rule;
  [Closed by default](../../concepts/closed-by-default.md) is the page on
  it.
- A service a project declares gets the same baseline. [Choose where a
  program of your own runs](../../guides/services/choose-where-a-program-runs.md)
  is the guide to declaring one, and [Workloads and the entries that keep
  their data](../../concepts/workloads.md) explains the other way a program
  of a project's runs, from an image in the cluster.
- A build runs dpkg and its maintainer scripts in a user namespace of
  subordinate IDs, without root, and compiles sources in a sandbox with no
  network and no key, so that what a package or a source does at build time
  stays inside it.
- Each app of the atomos Desktop is to run as a service of its own, in a
  sandbox atomos builds itself from namespaces, Landlock and a seccomp
  allow-list per app; this is planned, not built.
- Every system service's AppArmor profile is compiled at build from the
  same manifest as its unit, named as its unit is, and laid in the image
  under `/etc/apparmor.d`; Debian's profiles that only name a program are
  not shipped. Loading them before any service starts, completing each by a
  trace of the program, and the profiles of a person's session's services
  are planned, not built. The
  [hardening module](https://github.com/nickhildebrandt/atomos/blob/main/docs/modules/hardening.md#apparmor) says
  how each rule is compiled.

## Specifications

- [namespaces(7)](https://man7.org/linux/man-pages/man7/namespaces.7.html)
  and [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
- [cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html),
  *Control Group v2*, the Linux kernel's documentation
- [Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html),
  the Linux kernel's documentation, and
  [seccomp(2)](https://man7.org/linux/man-pages/man2/seccomp.2.html)
- [Landlock](https://docs.kernel.org/userspace-api/landlock.html),
  unprivileged access control, the Linux kernel's documentation
- [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html),
  the sandboxing options of a unit
- [AppArmor](https://docs.kernel.org/admin-guide/LSM/apparmor.html), the
  Linux kernel's documentation

## Related

- [Users, permissions and capabilities](users-and-permissions.md), the
  layer beneath
- [Services and systemd](services-and-systemd.md), where the sandbox is
  written
- [Virtual machines](../availability/virtual-machines.md), isolation by a
  kernel of its own
- [Containers and Kubernetes](../availability/containers-and-kubernetes.md),
  namespaces put to work at scale
