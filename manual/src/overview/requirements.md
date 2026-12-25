---
type: reference
---

# Requirements

atomos runs on one machine type: an x86-64 PC that starts in UEFI, with
Secure Boot under your project's keys and a TPM 2.0. A virtual machine's
vTPM counts as a TPM 2.0. Every boot disk holds at least 20 GB.

Its processor has x86-64-v3, the instruction sets AVX2, BMI1 and BMI2,
FMA and MOVBE, which every program of atomos is built for. That is Intel's Core from Haswell
(2013), its Pentium and Celeron from Tiger Lake (2020), its small
processors from the N100 (2023), and AMD's Excavator (2015) and Zen.
Many older small boxes, router boards and mini PCs with a TPM 2.0 lack
it -- Intel's Pentium and Celeron up to Jasper Lake, such as the Celeron
N5105, and AMD's embedded G-series of Jaguar and Puma cores, such as the
GX-412TC -- and atomos does not run on them. On such a processor
`atomos` and every program of an image end at an illegal instruction
before their first line, and a machine stops at its start, without a word
of atomos's: the check that would say why is compiled for x86-64-v3
itself. Only a virtual machine whose hypervisor presents an older
processor than its host's is told why, in one sentence, before anything
changes. So check a machine's processor against this page before you
install atomos on it.

## What one image needs

Beyond the machine type, each image needs what its configuration asks of
the hardware:

| Dimension | What is counted |
| --- | --- |
| Memory | The memory to start and to run, in quarters of a gibibyte |
| Processors | The logical processors online |
| Capabilities | x86-64-v3, AES-NI, VT-x or AMD-V, an IOMMU, TPM 2.0, UEFI and Secure Boot, each where the image needs it |
| Disks | How many, and how large each is |
| Network ports | The wired ports the configuration names |

Every build works these out at two levels and shows both in its summary.
The **minimum** is what the image does not run below. The **recommended**
level is what it runs well on. The build records both beside the image,
and every update carries them under its signature.

## Where a machine is checked

The same comparison runs in three places:

- `atomos install` checks the machine before it writes anything. Below the
  minimum it stops. Below the recommended level it stops unless the
  machine's configuration acknowledges each warning, `below-recommended-*`,
  with a reason.
- Every update is checked on the machine before it is written to a slot.
  A version the machine falls short of is refused, the refusal goes to the
  journal, and the running version stays.
- `atomos doctor --image <uki>` shows what the machine has beside what the
  image needs, and exits with 4 where the machine falls short of the
  minimum. It shows the processor's flaws the kernel names in
  `/sys/devices/system/cpu/vulnerabilities` too -- in a virtual machine
  the host's, judged neither way -- and judges each finding of the
  hardware's rules, `processor-vulnerable` among them, by what the record
  says of the configuration. What a level or a rule needed and is not
  reported is one neutral line, `note: not judged, neither met nor short:
  ...`, never a warning; what could not be read is warned of as
  `hardware-unread`, naming the file and the error.

## The computer that builds

atomos builds images on a computer of your own, the build machine. It is
Debian 13, trixie, on an x86-64 PC: the one build machine atomos supports
and tests, and the one its release is a package for. ARM is out of scope,
as a build machine and as a machine atomos runs on. On another Linux
distribution, atomos can be built from its source, and is not supported;
the programs an image carries are then built with it, as [Programs of
atomos's own](../concepts/what-a-build-delivers.md#programs-of-atomoss-own)
explains.

A build needs the network once for each of Debian's packages: the build
cache keeps every package it fetched for later builds. It needs no
privilege: it runs as an ordinary user, and still makes a system whose
files belong to `root`. Ownership is carried as data rather than applied to
files, and where a tree has to be a real filesystem, as it does for apt,
the build's sandbox gives the files their owners inside a user namespace.

### The build sandbox

The first build that installs packages needs what the sandbox runs in:

- A kernel that lets an ordinary user make a user namespace and mount an
  overlay in it, which is Linux 5.11 or newer.
- `newuidmap` and `newgidmap`: Debian's and Ubuntu's package `uidmap`, or
  Fedora's `shadow-utils`.
- A range of at least 65,536 subordinate user and group IDs for the person
  who builds, in `/etc/subuid` and `/etc/subgid`. Debian's and Fedora's
  `useradd` gives every account it makes such a range. An account made
  before can be given one with
  `usermod --add-subuids 100000-165535 --add-subgids 100000-165535 <user>`.

A build machine that lacks any of these is told so by name.

Where `no_new_privs` is set, as in an agent's session or a container run
with `no-new-privileges`, `newuidmap` cannot map the range. A build there
can still take every step from the build cache, and a build that would run
a package's programs is refused, saying why.

[Isolating a process](../foundations/linux/isolating-a-process.md) explains
user namespaces, and [Users and
permissions](../foundations/linux/users-and-permissions.md) explains
`no_new_privs`.

### Ubuntu's restriction of user namespaces

From 24.04 on, Ubuntu lets a program that AppArmor does not confine make a
user namespace, but takes every capability in it away, unless the
program's own AppArmor profile allows it with `userns`. The setting is
`kernel.apparmor_restrict_unprivileged_userns = 1`. The build's sandbox is
a user namespace, so atomos needs that permission.

atomos's source ships the profile, `packaging/apparmor/atomos`. Its profile
`atomos` allows the user namespace and nothing else, and covers atomos where
a system-wide installation puts it, `/usr/local/bin/atomos` or
`/usr/bin/atomos`. Install it once, as root, with
`install -m 0644 packaging/apparmor/atomos /etc/apparmor.d/atomos`, and load
it with `apparmor_parser -r /etc/apparmor.d/atomos`. This is the way Ubuntu
supports, and the one its own packages take for programs with a sandbox of
their own.

The same file holds a second profile, `atomos-sandboxed`, for what atomos
runs in the sandbox: Debian's maintainer scripts. Before the first of them
starts, atomos asks for them to run under it. That profile has no `userns`,
no `mount` and none of the capabilities that reach the kernel's own code.
So the permission is atomos's own, and not the permission of the programs
it runs. An installed profile older than this atomos, without the second
profile, stops the build, which says to install the file again.

Installing the profile still means that any user who can run the installed
atomos can make a user namespace through it, in which atomos then runs
Debian's scripts. A copy of atomos that its user can write, such as one
under a home directory, is deliberately not covered: a profile that let
any program of that name make user namespaces would undo the restriction
for every user of the machine. Turning the restriction off for the whole
machine, with `sysctl kernel.apparmor_restrict_unprivileged_userns=0`, also
works, and is not recommended for the same reason. A build on such a
machine without the profile is refused before anything starts, and the
refusal says this.

### Other distributions

atomos is not supported on other distributions, but the requirements were
tested on several of them. Debian from 12, Ubuntu from 22.04, Fedora, Arch
and RHEL with its rebuilds from 9 let every user make a user namespace as
they come, and have the kernel the sandbox needs. SELinux's default policy
lets an unconfined user make one, which is also why rootless Podman works
there. RHEL 8's kernel, Linux 4.18, is too old, and a build there is
refused by name. Ubuntu 24.04 with the restriction on and the profile
installed, and Fedora 43 with SELinux enforcing, passed the sandbox's tests
and a build that installs packages, with no AppArmor or SELinux denial.

What can stand in the way is named before a build starts, with the setting
that does it:

| What | Where | What the build says |
| --- | --- | --- |
| `kernel.unprivileged_userns_clone = 0`, `user.max_user_namespaces = 0` | Hardened kernels, and some distributions' defaults | The setting, which is a `sysctl` |
| AppArmor's restriction | Ubuntu from 24.04 | The profile the preceding section names |
| No `newuidmap`, or no range in `/etc/subuid` | Minimal installations, and accounts made before the distribution gave ranges | The package to install, or the `usermod` command the preceding section names |
| `no_new_privs` | Agents' sessions, and containers run with `no-new-privileges` | The setting, and that cached steps still build |

What can only be seen when it happens is named where a user namespace is
refused:

- A container whose seccomp profile refuses user namespaces, as Docker's
  default profile does and Podman's does not.
- An SELinux policy that refuses one to the program's domain. The audit log
  says so.
- An AppArmor profile that atomos runs under and that does not allow
  `userns`.
- A `newuidmap` that refuses the range, because `/etc/subuid` names
  another user's range.
