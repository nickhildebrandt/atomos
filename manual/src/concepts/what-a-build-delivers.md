---
type: explanation
area: building
---

# What a build delivers

`atomos build` turns a machine's configuration into the files that put the
machine into service: a signed boot image, the system it starts and the
record of how both were made. This page explains the route a build takes,
what its summary says, each file it writes and where atomos's own programs
come from. It also explains the two things a build can do besides: test
what it built, and build only its recipes.

## The route

A build works out its whole route before it fetches anything: it reads the
configuration, checks it, derives the plan and lists every step it is going
to take. It checks the configuration exactly as `atomos validate` does. A
build that checked less would succeed on a configuration that validate
refuses.

Each step is named by what it does: the module's step, with its
particulars after a colon, such as `Set hostname: gw01`. Its place on the
route, such as `[14/31]`, says how far the build is.

A step that was done before is not done again. Its result is put back from
[the build cache](the-build-cache.md), the module that makes it is never
called, and the step says `cached` where its time would be. A build from a
full cache and a build from an empty cache make the same image.

## While it runs

On a terminal, the running step is one line: its activity indicator, its
name and the time it has taken. Once the step logs anything, its newest
line, such as apt's `Unpacking linux-image-...`, is a dim line of its own
below it, set off by `╰─` and cut where the terminal ends, so that the time
stays on the step's line. A step that fetches says how much of how much it
has, in words, such as `12.3 MiB of 40.1 MiB`, before its time. There is no
progress bar. When a step ends, its line becomes the check-marked line of a
finished step, and the next step starts below it.

The running step's line is one column shorter than the terminal, so that a
line drawn again in place never wraps. [How atomos
speaks](how-atomos-speaks.md#standard-error-and-standard-output) explains
how wide every other line is, and what is written where there is no
terminal.

The programs that run in the build's sandbox, such as apt, print hundreds
of lines on standard output and standard error. The build reads them
rather than letting them through: line by line, in the order they came,
into the log; the newest under the running step's line; and the last
thirty into the error when one of the programs fails. What the sandbox
says of itself is kept apart: that it waits for another build's package
step, as a note, or why it failed, as part of the error.

## The summary

When the build ends, its summary says what it built and how:

- The configuration, the Debian release and the state of Debian's archive
  the build took.
- How many steps ran and how many came from the cache.
- How many packages dpkg installed, each recorded by its version and
  SHA-256.
- What was fetched: how many files, how many bytes, in how long and over
  how many connections at most, as
  [How a build fetches](how-a-build-fetches.md) explains.
- Two sizes, because there are two things: the **root filesystem**, packed
  as a squashfs compressed with zstd for a slot of its own, and the **boot
  image** that starts it. The boot image alone starts no machine: it reads
  its system from a slot, which the installer writes. Each size is given as
  a person reads it and, in brackets, to the byte.
- The key the boot image is signed with, and how long the build took.
- The **decisions** atomos took for the machine, each with its reason: the
  host name from the project, the time zone from the site, the clock's
  servers where `time.servers` is not written.
- One row for each file the build wrote.
- What the image needs of the hardware, as
  [Requirements](../overview/requirements.md) explains.

Warnings follow the summary, and the build cache's collection after them:
what it freed and what it kept.

## The files

A build writes its files into the current directory, named after the
configuration's `name`, unless `--output` names them otherwise:

| File | What it is |
| --- | --- |
| `<name>.efi` | The unified kernel image: the kernel, the initial file system and the command line in one file that the firmware starts, signed for Secure Boot. Its command line carries the root hash of the system. |
| `<name>.root.raw` | The system, which the installer and every update write into a system slot. |
| `<name>.root-verity.raw` | The system's verity partition: the hash tree the kernel checks every block of the system against as it reads it. |
| `<name>.loader.efi` | The boot loader that starts the unified kernel image from a slot. |
| `<name>.manifest.json` | The build record: every input of the build, which explains the image afterwards and lets a later build take exactly the same inputs, as [Building from a record](building-from-a-record.md) explains. |
| `<name>.cdx.json` | The bill of materials, made from the record, as [The vulnerability scan](the-vulnerability-scan.md) explains. |

A build writes no disk, for an installation or for a virtual machine. A
disk is laid out by the installer, in the sectors of the disk it goes onto:
an installation's by `atomos install`, and a medium or a virtual machine's
disk by `atomos installer write`. A virtual machine's disk is one raw image
that every hypervisor imports. [How a machine is
installed](how-a-machine-is-installed.md) explains how a disk is laid out.

Where a configuration asks for key material of its own, such as an SSH
key the build makes, the build also writes that material into the
machine's keys directory and says so in a summary of its own. [The keys of
a build](the-keys-of-a-build.md) explains what the build makes, keeps and
signs with.

## The version

A build's version is the moment of its locked inputs, to the minute,
written as `20261214T0517Z`. The environment variable
`ATOMOS_BUILD_VERSION` names another version, written the same way;
anything else in it is refused before the build starts. It is for two
builds of the same inputs that must be two versions, such as an update and
the version it updates, in a test of the update. Either is written inside
the signed image, in its `os-release` and the `.osrel` section of the
unified kernel image, as [The keys of a
build](the-keys-of-a-build.md#the-version-inside-the-signed-image)
explains. The record still says when the build was made.

Debian's archive is reached at the mirror the build machine names in
`ATOMOS_MIRROR`, or else at the fastest mirror that serves verified bytes;
the summary's `Mirror` row says which, and how it was chosen ([from the
nearest mirror](how-a-build-fetches.md#from-the-nearest-mirror)).

## Built, then tested

`atomos build --test` builds the image and then tests the first file it
placed, as `atomos test` does, in one command. It shows the build's route
and summary, then the test's route and summary, and then every warning of
both.

What the build places is what ships: the same files a build without
`--test` places. The image the test boots is made from those files and
kept in the build cache, never beside them, and no command builds an image
for a test alone. A claim that does not hold fails the command, as it fails
`atomos test`, after the files are in place. `--report` writes the test's
reports as `atomos test` does, never `lcov` or `cobertura`: the test of a
build measures nothing, and only [a coverage
run](how-a-machine-is-tested.md#a-coverage-run) writes them. [How a machine
is tested](how-a-machine-is-tested.md) explains how the test runs, and
[Expectations and claims](expectations-and-claims.md) what it asks.

A test needs what starts its machines: QEMU with its UEFI firmware, KVM
and swtpm with what makes each machine's TPM. Where one of them is
missing, the image is built and placed but not tested, and the build says
so in the warning `not-tested`, naming what is missing. The image is fine
to ship, but it has not passed a test, and the build does not say that it
has.

## Its recipes alone

Some steps build software from source in the build's sandbox, such as
the firmware releases' manifest and every file it keeps by its hash,
OpenZFS for the image's kernel and the XDP ingress program. These are the
configuration's recipes. `atomos build --recipes-only` builds them into the
build cache and nothing else. It is for a build machine whose cache is to
hold them before its builds start, as a CI pipeline builds them once before
its tests build their images in parallel.

It runs the plan's steps from the first to the last one that builds from
source, as a build runs them. A machine of a project is planned on the
project's lock list, as its build is: the packages a recipe is built with
are the ones the lock list's state of Debian's archive gives, so the
recipes it keeps are the ones the build asks for. It reads the lock list
and never writes it. For each recipe it says whether it was **in
the cache** or **built, and kept in the cache**, with the beginning of its
key. A configuration none of whose steps builds from source -- a virtual
machine's with no pool and no ingress program, whose kernel lays no
firmware -- says that it has no recipes, and runs nothing.

The steps run against key material made for the run and dropped at its
end: a Secure Boot key, and any public key the project has not made yet,
such as the other end of a link. A recipe is kept under a key of its own
inputs alone: its module, the kernel and the packages it is built with. So
what is kept is what every build of the same inputs finds, whatever key
signs its image. No image, record or key is written.

Two builds that ask for one recipe at the same time build it once: the
second waits for the first and finds its result in the cache. A build that
is killed while it builds a recipe holds nobody up. The command fails where
a step or a recipe fails, and says which.

## Programs of atomos's own

An image carries programs of atomos's own: `atomos-init`, which becomes the
first process of the image's system, the time service `atomos-time`,
atomos Setup, `atomos-setup`, which installs the machine from an installer
medium, and others that a configuration needs, such as `atomos-keyring`, which opens
the machine's vault, `atomos-trial-generator`, which lays a version on
trial's settings over the units that stop the machine, or
`atomos-connection-table`, which sizes the connection table by the
machine's memory at every start, or `atomos-power`, which manages power by
what the hardware has. Every image carries `atomos-layers-generator` as
well, which lays the base's floor of memory and the workload's bounds
over their slices at every start. They cannot come from Debian's archive, as the kernel
does. The release's package puts them beside the `atomos` program, in
`/usr/lib/atomos`, with the atomos Manual and the atomos Desktop, and a
build looks for them there. A working copy of atomos's source builds them
as they ship, all of them together, with `cargo xtask release programs`,
which gathers the desktop and builds the manual beside them; a build then
names the one directory they are in with `--programs target/release`. The
lists of the crates each program is built from, which the image's bill of
materials names, are laid by a second step,
`. ci/release-flags.sh; release_lay "$PWD" "$PWD/target"`: without them
the bill says the crates of atomos's own programs are not known.

Every build reads the init, the time service and atomos Setup; it asks for each other
program only where the configuration needs it, and one that is not there
is named with the directory it was looked for in and the command that
builds it. Each program is checked
before it is used: a program built for another machine, or a file that is
not a program, is refused by the build rather than at boot. The programs
are linked against Debian's libraries, as everything in the image is. The
build checks that the image has every library each program names, and
carries `atomos-init`'s loader and C library into the initial file system,
where nothing else of the system is yet.

## Related

- [The keys of a build](the-keys-of-a-build.md)
- [Building from a record](building-from-a-record.md)
- [Debian underneath](debian-underneath.md)
- [The build cache](the-build-cache.md)
- [The vulnerability scan](the-vulnerability-scan.md)
- [Your first image](../get-started/first-image.md)
- [Requirements](../overview/requirements.md)
