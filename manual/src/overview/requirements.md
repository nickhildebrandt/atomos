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
| Capabilities | x86-64-v3, AES-NI, VT-x or AMD-V, an IOMMU, TPM 2.0, UEFI and Secure Boot, and, for a desktop or a kiosk on a screen, a graphics card other than NVIDIA's or none at all, each where the image needs it |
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

### To build atomos itself

Who builds atomos from its source, tests images with it or changes it needs
the following. A version is the oldest that atomos accepts; where none is
given, Debian 13's is the one that is tested:

| To | You need | Debian 13 package |
| --- | --- | --- |
| Get and build atomos | Git, Python 3, a C toolchain, pkg-config | `git` `python3` `build-essential` `pkg-config` |
| | Rust through rustup, in the version that `rust-toolchain.toml` pins | `rustup` |
| | OpenSSL 3.5.10 | `libssl-dev` |
| | GTK 4.18, libadwaita 1.7, GtkSourceView 5.16, VTE 0.80 | `libgtk-4-dev` `libadwaita-1-dev` `libgtksourceview-5-dev` `libvte-2.91-gtk4-dev` |
| | GStreamer 1.26, libinput 1.28 | `libgstreamer1.0-dev` `libinput-dev` |
| | Graphviz, which draws the manual | `graphviz` |
| | Room: 16 processors, 32 GB of memory and an 80 GB disk were enough; the least is not known | |
| Build images | Linux 6.6 with user namespaces, `newuidmap`, and 65,536 subordinate IDs for your account | `uidmap` |
| | 10 GB of free disk, and network access to Debian's archive | |
| Test images | QEMU, OVMF, swtpm | `qemu-system-x86` `ovmf` `swtpm` `swtpm-tools` |
| | `/dev/kvm`, open to your account | |
| Develop atomos | everything named so far, and the tools that `cargo xtask setup` installs | |
| | 32 GiB of memory; 100 GB of free disk, and 350 GB for the full checks | |

The commands that install all of this on Debian 13 are in the README of
atomos's source.

### The build sandbox

The first build that installs packages needs what the sandbox runs in:

- A kernel that lets an ordinary user make a user namespace, and Linux 6.6
  or newer, whose tmpfs keeps the attributes that the overlay in the
  namespace marks its upper layer with.
- Memory and swap that together hold at least the largest room a step of
  the build may write -- 128 MiB beside what its packages unpack to, for a
  step that installs packages, and 4 GiB for OpenZFS -- with that much free
  as each step runs, under the control group's `memory.max`.
- `newuidmap` and `newgidmap`: Debian's and Ubuntu's package `uidmap`, or
  Fedora's `shadow-utils`.
- A range of at least 65,536 subordinate user and group IDs for the person
  who builds, in `/etc/subuid` and `/etc/subgid`. Debian's and Fedora's
  `useradd` gives every account it makes such a range. An account made
  before can be given one with
  `usermod --add-subuids 100000-165535 --add-subgids 100000-165535 <user>`.
  An account from a directory gets its range through the source
  `/etc/nsswitch.conf` names for `subid:`, such as FreeIPA's through SSSD,
  `subid: sss`, or by a line in `/etc/subuid` past the directory's highest
  `uidNumber`, as [Give accounts their subordinate
  ids](../guides/building/give-accounts-subordinate-ids.md) shows.

A build machine that lacks any of these is told so by name.

Where `no_new_privs` is set, as in an agent's session or a container run
with `no-new-privileges`, `newuidmap` cannot map the range. A build there
can still take every step from the build cache, and a build that would run
a package's programs is refused, saying why.

A recipe's own sandbox -- the one OpenZFS's module or the XDP program is
compiled in -- needs neither `newuidmap` nor a range of subordinate IDs:
it maps the person who builds alone, and runs under `no_new_privs` too. The toolchain it compiles with is
still laid from Debian's packages, in the package steps' sandbox, until
atomos's own base replaces them: under `no_new_privs`, such a step builds
from the build cache, and one the cache does not hold is refused as a
package step is.

[Isolating a process](../foundations/linux/isolating-a-process.md) explains
user namespaces, and [Users and
permissions](../foundations/linux/users-and-permissions.md) explains
`no_new_privs`.

### Ubuntu's restriction of user namespaces

From 23.10 on, Ubuntu lends an unprivileged program a user namespace only
where the program's own AppArmor profile allows it one; a program that
AppArmor does not confine gets one with no capability in it. The setting is
`kernel.apparmor_restrict_unprivileged_userns = 1`. The build's sandbox is
a user namespace, so atomos needs that permission.

atomos's source ships the profiles, `packaging/apparmor/atomos`. Install
the file once, as root, with
`install -m 0644 packaging/apparmor/atomos /etc/apparmor.d/atomos`, and load
it with `apparmor_parser -r /etc/apparmor.d/atomos`. The profiles attach to
atomos where only root can write it -- `/usr/local/bin/atomos`,
`/usr/bin/atomos`, and `/usr/lib/atomos/atomos`, where the release's
package puts it -- and to no other copy. There are three, one for each
part:

- **`atomos`**, the command line: everything the person may do, and no
  user namespace. Code a person loads into it, with `LD_PRELOAD` or
  `LD_AUDIT`, runs under this profile and is refused the namespace as the
  person is; so is a tracer's, for as long as it traces the command line.
- **`atomos//sandbox`**, the sandbox. atomos starting itself again, and
  nothing else, moves into it, and the kernel marks that start `AT_SECURE`,
  so that the C library drops `LD_PRELOAD`, `LD_AUDIT` and the rest of its
  unsafe environment on the way. It may make the namespace and the
  sandbox's mounts in it -- its overlay, `/proc`, a tmpfs, `/dev`'s
  pseudo-terminals, the build's directories bound in -- and use the
  capabilities the sandbox uses there. Whoever has the command line start
  atomos chooses its arguments, as a variable's command can, so under this
  profile atomos refuses anything but the inside of a sandbox before it
  reads its arguments: not even `--version` is answered there.
- **`atomos-sandboxed`**, stacked on it for every program the build runs in
  the sandbox, Debian's maintainer scripts: no namespace, no mount, and
  none of the capabilities that reach the kernel's own code. atomos asks
  for it before the first of them starts, and a sandbox under a profile
  shipped before this one is refused, saying how to install the current
  one.

Installing the profiles still means that any user who can run atomos can
make a user namespace through it: the sandbox makes one for every build,
with an overlay, `/proc`, a tmpfs, pseudo-terminals and bound directories
in it, over a tree of what the person's configuration names. The kernel's
code behind them is in reach of every such user, as it is on a machine
without the restriction.

What a profile cannot stop is said in the file too. Most of all, a tracer
that is itself unconfined, such as a person's own debugger, follows atomos
through its start into the sandbox -- AppArmor checks no profile's rules
against an unconfined tracer -- and is lent what the sandbox is, and no
more. A tracer that attaches to a running sandbox is refused by the part
that makes the namespace and by its warden, which make themselves
undumpable; the parts started inside the namespace let it in, as the
kernel lets the namespace's owner trace them. Both are open risks that the
project's owner has not accepted. Where an administrator has set
`kernel.apparmor_restrict_unprivileged_unconfined` to 0 (Ubuntu sets it to
1), anybody can change to the sandbox's profile with `aa-exec`, as to any
of Ubuntu's own profiles that allow `userns`.

A copy of atomos that its user can write, such as one under a home
directory, is deliberately not covered: a profile that let any program of
that name make user namespaces would undo the restriction for every user
of the machine, and a build by such a copy is refused before anything
starts, saying this. Turning the restriction off for the whole machine,
with `sysctl kernel.apparmor_restrict_unprivileged_userns=0`, also works,
and is not recommended for the same reason. Where the file is kept once
atomos is installed without a package is not decided yet.

### Other distributions

atomos is not supported on other distributions, but the requirements were
tested on several of them. Debian from 12, Ubuntu from 22.04, Fedora, Arch
and RHEL with its rebuilds from 9 let every user make a user namespace as
they come. SELinux's default policy lets an unconfined user make one, which
is also why rootless Podman works there. The sandbox needs Linux 6.6 or
newer, since the programs' upper layer is a tmpfs: Debian 13 (Linux 6.12)
and Ubuntu 24.04 (Linux 6.8) have it; Debian 12 (Linux 6.1), Ubuntu 22.04
(Linux 5.15) and RHEL 9 (Linux 5.14) do not, and a build there is refused
by name, as on RHEL 8 (Linux 4.18). Ubuntu 24.04 with the restriction on
and the profile installed, and Fedora 43 with SELinux enforcing, passed the
sandbox's tests and a build that installs packages, with no AppArmor or
SELinux denial.

Before a build's first package step, atomos sets the sandbox up once, with
every step a run takes. Where one fails, it names the step, what the kernel
answered and what on this computer is known to answer so. `atomos doctor
--for build` does the same at any time, as [How a machine is
installed](../concepts/how-a-machine-is-installed.md#what-atomos-doctor-checks)
explains. What can stand in the way, with the setting that does it:

| What | Where | What the build says |
| --- | --- | --- |
| `kernel.unprivileged_userns_clone = 0`, `user.max_user_namespaces = 0` | Hardened kernels, and some distributions' defaults | The setting, which is a `sysctl` |
| AppArmor's restriction | Ubuntu from 23.10, and so every long-term release from 24.04 | The profiles the preceding section names |
| No `newuidmap`, or no range from the `subid:` source | Minimal installations, accounts made before the distribution gave ranges, and accounts from a directory | The package to install, or the two ways to a range the preceding section names; for a package step only |
| `no_new_privs` | Agents' sessions, and containers run with `no-new-privileges` | The setting, and that cached steps still build |
| Linux older than 6.6 | Debian 12, Ubuntu 22.04, RHEL 9 | The release, and the version the sandbox needs |
| Memory and swap together less than the largest room a step may write | Small machines, and machines without swap | The room, why it is that large, and the memory and swap there are |
| A cache on tmpfs before Linux 6.6, on OpenZFS before 2.2, on XFS made with `ftype=0`, or on an overlay | Small or old machines, and containers' roots | The file system, and where to keep the cache instead |

Where a user namespace or a mount in it is refused, the causes known to
refuse it are named, the likeliest first:

- A container whose seccomp profile refuses user namespaces, as Docker's
  default profile does and Podman's does not.
- An SELinux policy that refuses one to the program's domain. The audit log
  says so.
- An AppArmor profile that atomos runs under and that does not allow
  `userns`.
- Where no security module explains it, a seccomp filter, such as a
  systemd unit's `SystemCallFilter=`.

`newuidmap`'s verdict on the range is the one that counts: where it refuses
the range, because `/etc/subuid` names another user's range or none, what
atomos read of the source, the files or SSSD, is said beside it.
