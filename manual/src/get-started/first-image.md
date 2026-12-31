---
type: tutorial
area: building
listing: get-started/first-image
---

# Your first image

In this tutorial, you make an atomos project, describe one machine, check the
description, build an image of Debian 13 for the machine, write the machine's
disk from it, and start that disk in a virtual machine that atomos tests for
you. Every command you type here is
one that atomos's own pipeline runs too, and every output shown is the output
it compares.

## What you build

You build a project called `first-image` with one machine of the same name.
The machine is a virtual machine: atomos builds its image, and the installer
writes its disk from the image as one file every hypervisor imports. It has a
British keyboard, and its services speak British English. It has no network
of its own and keeps nothing between boots, which makes it the smallest
machine atomos builds.

At the end, you have the following:

- A project directory that holds the configuration, the project's vault and
  the keys that sign the machine's image.
- The machine's image, its system signed for Secure Boot.
- `first-image.img`, the machine's disk, written from the image, and
  `first-image.vmdk` beside it.
- A test report: every claim the configuration implies, each asked of the
  running machine.

## Before you begin

You need the following:

- A build host with Debian 13 and atomos installed on it.
- QEMU and a software TPM for the last step. These are the Debian packages
  `qemu-system-x86`, `swtpm` and `swtpm-tools`, with access to `/dev/kvm`.
  The machine's UEFI firmware is atomos's own OVMF, which an atomos built
  from its source lays with `cargo xtask setup`, in the checkout's
  `target/sysroot`. atomos finds it there through the variable
  `ATOMOS_SYSROOT`, which the checkout's `.cargo/config.toml` sets for
  what cargo runs: run atomos through cargo (`cargo run --release --bin
  atomos -- test`), or set `ATOMOS_SYSROOT=<checkout>/target/sysroot` for
  `target/release/atomos`.
- Network access to Debian's archive, and about 10 GB of free disk space for
  the build cache.

The tutorial takes about half an hour. The first build takes most of it,
because it fetches Debian's packages. A second build reuses them.

## 1. Make a project

Make a directory for the project, go into it, and let atomos write the first
files:

<!-- stage 3: atomos init asks for a passphrase at the terminal, and shows a recovery key of its own whose words are typed back; stage 3 follows the page and types them -->
```console,ignore
$ mkdir first-image
$ cd first-image
$ atomos init --mail you@example.org --people 1 --organisation "Example Workshop" --title "My first atomos image"
...
```

`--mail` is your mail address: the project's list of administrators names
each of them with it, so that whoever reads the list knows whom to ask.
`--people` is how many people work from the project's site -- here you
alone. atomos weighs what an outage costs by it, and only you know it, so
every site states it. `--organisation` and `--title` are what the document
of every release says first: the organisation the project is of, as it
names itself, and what the project is for a reader. They are facts only you
know, so the project states them, and atomos builds no image of a project
that leaves them out.

`atomos init` asks you twice for a passphrase. The passphrase protects your
administrator key, the key that opens the project's vault. Then it prints the
project's recovery key, once. Write the recovery key down and keep the paper
where you keep other important documents. atomos does not store it anywhere,
and it is the only way back in if you lose your administrator key.

The last table `atomos init` prints lists what it made:

| File | What it is |
| --- | --- |
| `atomos.project.yaml` | The project file: what the project's machines share, such as their site and their networks. It also lists you as the project's administrator. |
| `first-image.atomos.yaml` | The machine file: what this one machine is. `atomos init` writes every block in it as a comment. |
| `atomos.project.vault` | The project's vault, sealed to your key and to the recovery key. It holds the project's secrets, and the vault of its own a machine's image carries ([the machine's vault](../concepts/trust-and-keys.md#the-machines-vault)). |
| `atomos.project.keys/` | The keys that sign the machine's image for Secure Boot, and its PCR policy keys. They stay on this computer: `atomos init` adds the directory to `.gitignore`. To build the machine on another computer, bring the directory along, with its signing keys; the machine's vault is not in it, the project's vault keeps it. |
| `AGENTS.md` | What a coding agent working on the project reads first: the commands it runs to check a change, and the limits it keeps. Where the directory has an `AGENTS.md` already, `atomos init` adds its part after yours, unless yours says it already. |

Two lines of `atomos.project.yaml` are left as comments: the organisation
the project is of, and the project's title. Only you know them, and the
document every release of the project comes with begins with them, so
`atomos validate` asks for them until they are there. Open
`atomos.project.yaml`, take the `#` off the line `# organisation:` and the
line `# title:`, and write your own after each key -- this tutorial's
project writes `organisation: Example Workshop` and `title: My first atomos
image`. The line `language: en` below them is the language that document is
written in, as atomos recommends it: write your organisation's, such as
`de`, where it is another.

## 2. Describe the machine

Open `first-image.atomos.yaml` in an editor and replace its content with
these lines:

```yaml
{{#include ../../listings/get-started/first-image/first-image.atomos.yaml}}
```

Each field says one thing about the machine:

- `target: vm` makes the image reach its machine as the disk of a virtual
  machine, which the installer writes from the image. The other target is
  `installation`, for a computer that atomos installs onto its own disks.
- `keyboard` sets the keyboard layout, and `locale` the language and
  formats the machine's services speak. A command line, such as an SSH
  login, speaks English whatever `locale` says.
- `sleep` says whether the machine may be suspended. How long the machine's
  log keeps what it is told is the project's to say, once for every machine:
  `atomos init` wrote it into `atomos.project.yaml` as `retention`
  ([retention](../concepts/retention.md)).

Everything you leave out is atomos's standard or follows from what you
wrote. The next step shows what atomos derived, and why.

## 3. Check the configuration

Check what you wrote:

```console
$ atomos validate
Validate ./first-image.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
 ✓ [3/6] Check build inputs on this machine [..] s
 ✓ [4/6] Check secret references against the vault [..] s
 ✓ [5/6] Gather the files and values the build reads [..] s
 ✓ [6/6] Derive build plan [..] s
┌─ Configuration valid ────────────────────────────────────────────────────────────────────────────┐
│ File          ./first-image.atomos.yaml                                                          │
│ Name          first-image                                                                        │
│ Packages      0                                                                                  │
│ Users         0                                                                                  │
│ Expectations  295                                                                                │
│ Build steps   27                                                                                 │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
...
├─ Risk ───────────────────────────────────────────────────────────────────────────────────────────┤
│ level    low                                                                                     │
│ reach    no network the internet reaches into                                                    │
│ traffic  it carries no other machine's traffic                                                   │
│ data     it keeps no data an image does not make again                                           │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

`atomos validate` reads the project and the machine, checks every field, and
works out the build without running it. The summary shows three things to
read:

- **Expectations** are the claims the configuration implies about the running
  machine. atomos asks each one of the machine in the last step.
- **Decisions** are what atomos decided for you, each with its reason. For
  example, the machine keeps nothing between boots, because `target: vm`
  declares no pool to keep it on.
- **Risk** says how exposed the machine is. This one is not reachable from
  the internet at all.

You are the project's administrator, so a machine of the project takes
the versions you push to it with `atomos publish`, over mutual TLS, on the
networks its receiver answers on: by default, the networks the project runs
that the machine is on. This machine is on no network yet, so nothing
reaches it, and a version reaches it by stick until it is on one -- and,
once it is, has a vault that gives its receiver the key `atomos publish`
accepts it by: see [the machine's
identity](../concepts/updates-and-boot-assessment.md#the-machines-identity).

## 4. See a mistake caught

atomos refuses a configuration that it cannot build exactly as written,
before it builds anything. To see this, make a typing mistake in the last
line of the machine file, so that it reads:

```yaml refused syntax
{{#include ../../listings/refused/first-image-mistake/first-image.atomos.yaml}}
```

Then check again:

<!-- listing: refused/first-image-mistake -->
```console
$ atomos validate
? failed
Validate ./first-image.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[schema-mismatch]: sleep: expected one of allowed, never here, and found another word
  --> ./first-image.atomos.yaml:12:8
   |
12 | sleep: ******
   |        ^^^^^^
   = help: did you mean `allowed`?
error: refused: 1 refusal above
note: what it means and what to do: https://atomos.ts13.de/manual/reference/warnings/schema-mismatch.html
```

The error names the field, then the file, the line and the column of the
mistake; it shows the line with the value masked and the mistake marked
beneath it, and suggests the word you probably meant. Correct the line to `sleep: allowed` before you go
on.

## 5. Build the image

Build the machine's image:

<!-- stage 3: a build fetches Debian's packages and takes minutes; stage 3 follows the page and builds it -->
```console,ignore
$ atomos build
...
```

Before it builds, the build says in one line that an atomos image carries
the proprietary parts its hardware needs -- processor microcode, firmware
and codecs such as H.264 that patents cover -- and that building one agrees
to their terms. Nothing asks you about them. [What is not free in an
image](../concepts/what-is-not-free.md) names each part and why it is
there, and `atomos validate` says which a machine carries; this virtual
machine carries none.

The build shows its route, every step it is going to take, and works through
them one line each. The first build fetches Debian's packages
into the build cache, so it takes several minutes. The next build of the same
project reuses what it can. At the end, the summary names the files the build
wrote beside the project:

| File | What it is |
| --- | --- |
| `first-image.efi` | The machine's boot image: its kernel and what starts its system, signed with the project's Secure Boot key, and the version it is -- the moment of the build's inputs -- inside that signature. |
| `first-image.root.raw`, `first-image.root-verity.raw` | Its system, and the hashes the kernel verifies the system by as it reads it. |
| `first-image.loader.efi` | The boot loader that starts the boot image from the machine's disk. |
| `first-image.manifest.json` | The build record: every input of the build, every package with its version and checksum, and the time of the build. |
| `first-image.cdx.json` | The bill of materials, in CycloneDX format, for scanners and audits. |

## 6. Write the machine's disk

A build makes one image for every target. The disk a virtual machine starts
from is written from it by the installer, as an installed computer's disks
are:

<!-- stage 3: writing the disk reads the build of step 5, which stage 3 makes; stage 3 follows the page and writes it -->
```console,ignore
$ atomos installer write first-image.img first-image.atomos.yaml
...
```

The disk is one image for every hypervisor: a raw disk, byte for byte, that
QEMU, libvirt and Proxmox import as it is. The file holds only what is
written on the disk; the rest is a hole that takes no room on your disk.
Beside it, the installer writes `first-image.vmdk`, a few lines of text
through which VMware is to read the same file. No VMware product has read
it yet: that test is still to come (roadmap M11.7), and until then VMware
support is unverified. Name the file with `.img` or `.raw`. The installer checks every file of the build against its record, and the boot
image against the project's Secure Boot certificate, before it writes
anything. Then it lays the disk out: the boot image on its EFI System
Partition, the system in its first slot, and the second slot empty for the
next version. The disk is laid out in 512-byte sectors, as a hypervisor
presents a disk unless you tell it otherwise. For a hypervisor you tell to
present the disk in 4096-byte sectors, add `--sector-size 4096`.

## 7. Start the machine and test it

Start the image in QEMU and ask it every claim it carries:

<!-- stage 3: a test starts the image in QEMU, which only stage 3 does; stage 3 follows the page and starts it -->
```console,ignore
$ atomos test first-image.img --keys atomos.project.keys/first-image
...
```

`--keys` names the directory the build kept the machine's keys in,
`atomos.project.keys/first-image/`. An image file does not say which project
it came from, so `atomos test` needs to be told where its keys are. The test
reads the certificate of the project's Secure Boot key in the project's keys
directory, `atomos.project.keys/`, the parent of `--keys`, never the key
itself, and enrols it in the virtual machine's firmware, so that the machine
starts under Secure Boot, as it does in use. Without `--keys`, `atomos test`
refuses the image before it starts anything.

Before it starts anything, `atomos test` says how much memory and how many
processors the machines it starts need, and how much your machine has free.
Where they need more memory than is free, it starts nothing and says so,
with the `--memory` option that gives the machine less.

`atomos test` starts the machine with its Secure Boot certificate enrolled and a
software TPM, waits for it to boot, and then asks each claim from inside the
machine and from a second machine beside it. After every claim holds, it
breaks each claim on purpose and checks that the test notices, so that a
claim that cannot fail does not count as proof. The summary lists every claim
with its answer. A claim that does not hold fails the test and says why.

## What you learned

- `atomos init` makes a project: its files, its vault, your administrator
  key and the recovery key.
- A machine file says what a machine is in a few lines. atomos derives the
  rest, and says what it derived.
- `atomos validate` checks a configuration before any build, and names the
  line and column of a mistake.
- `atomos build` makes a signed image, with a record of every input.
- `atomos installer write` writes a virtual machine's disk from the image,
  one file every hypervisor imports.
- `atomos test` proves that the running machine does what the configuration
  says.

## Next

- [Add a network and SSH](network-and-service.md) puts a machine on a
  network, with SSH that answers there alone.
- [How atomos works](../overview/how-atomos-works.md) explains the path from
  configuration to tested machine.
- [Commands](../reference/commands.md) lists every command and option.
