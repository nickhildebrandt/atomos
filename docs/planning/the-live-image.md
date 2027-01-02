# The live image, flashing, and doing all of it without a terminal

26 September 2026 · decomposition, not a decision

> **Superseded 2026-12-20** by [Q-370 as amended](../QUESTIONS.md#settled)
> (the owner, voice, 2026-12-18): there is **no live image and no separate
> installer image**. Every image carries the installer, atomos Setup, as a
> profile of its signed UKI (roadmap M8.24, into which M8.3 is merged), but
> atomos's own cluster VMs, whose pools the host creates when it provisions
> them; a raw or QEMU image written directly boots into Setup first, and
> Setup creates the pools. The system runs from its slots, held by dm-verity
> ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)),
> never from memory, and nothing boots over the network
> ([decision 0063](../decisions/0063-one-machine-type.md), Q-404). This
> decomposition records the design of September to December 2026 as
> history; what holds is [atomos Setup's row](roadmap/README.md) and
> [the disks](../output/disks.md).

> **Changed 2026-12-13** (Q-405, [decision 0063](../decisions/0063-one-machine-type.md)): there is no live
> medium of another kind. The installer image is built like any atomos
> system -- slots, verity, TPM, Secure Boot -- with the installer role on
> top, and it is a boot disk like any other, 20 GB at least with its payload
> beside it.

> **Since decided:** the payload is on a partition beside the live system's
> ESP (Q-292 a); the live installer is the project's, made at any time and
> carrying every installable image of the project in its newest build -- an
> image has no releases, every build is its next version, and several
> versions are kept only on an installed machine as the update's fallback
> (Q-324); one command writes it, a live image or a target onto
> a medium, building first what is missing or changed, with a TUI where
> nothing is given and none where everything is (Q-323); and every medium
> carries the Secure Boot certificate on its ESP (Q-323).

Three things were asked for together, and they are one feature with three faces:

- **A live image that carries finished images.** `atomos` builds one, and any
  number of already-built atomos images go into it. Its terminal interface asks
  which of them to install.
- **It can be flashed** — from that interface, or entirely from the command line.
- **Everything is possible without the interface.** Whatever atomos can do, it
  can do through the `atomos` command with a settings file and no terminal at
  all.

The third is the one that shapes the other two, and it is worth being plain
about why. It is **not** convenience: it is what lets the keyring test the whole
product without a person, and what lets somebody write an image to a stick from
a script. A feature that exists only behind a menu is a feature no pipeline can
check.

## What already exists to build on

| | |
| --- | --- |
| A finished image is one file | The UKI: kernel, initramfs, root filesystem and command line in one `.efi` the firmware loads ([the UKI](../output/uki.md)) |
| The machine's bindings are a file | [`atomos-settings`](../settings.md): the name, the wiring, the disks, how the vault opens |
| The program that binds a machine | atomos Setup (roadmap M8.24; the `atomos-installer` stub removed by decision 0156), with the terminal interface — and §7's rule that it confirms every binding live |
| An image can be booted and asked | [`atomos-testd`](../boot/testd.md) answers the claims a configuration produced, on the machine |

## The steps

### 1. `atomos` does everything the installer does, with no terminal

Before the interface, the operations underneath it — because an operation that
only exists inside a menu cannot be tested, and because the interface should be
a *way to reach* them rather than the only one.

The shape, to be confirmed: one verb per operation, each taking a settings file
and each refusing rather than asking when something is missing.

```console
$ atomos settings check machine.settings.yaml     # it is a settings file, and consistent
$ atomos install --settings machine.settings.yaml --image gw.efi --disk /dev/sda
$ atomos flash --image live.efi --disk /dev/sdb
```

**Needs first:** nothing that does not exist. The settings file is built, the
image is one file, and what each verb does to a disk is the installer's storage step
([installer step 2](the-installer.md)).

### 2. The live image: a build output that carries other builds

An image with the installer in it instead of a system, plus **a payload**: one or
more finished `.efi` files and, beside each, what it is — the configuration's
name and description, so that a menu can say more than a file name.

```console
$ atomos live --output live.efi --carry gw.efi --carry laptop.efi
```

Two questions this step has to answer, and both are design rather than typing:

- **Where the payload lives.** A UKI section of its own is the neat answer (the
  format already carries several), and 200 MB per image is a `.efi` a firmware
  has to load whole. The alternative is a partition beside the ESP that the
  installer mounts — which is not one file any more, and "one file a machine
  boots" is a property this project has defended everywhere else.
- **What the live system is.** It is an atomos image like any other — the same
  kernel, the same init, the same read-only root — with the installer (atomos
  Setup, M8.24) as what it runs instead of a machine's services. Which makes it the first image
  built from something other than an operator's YAML, and that is worth saying
  out loud rather than discovering.

**Needs first:** step 1, and an answer to both of the above.

### 3. The interface, and only then

The terminal interface asks which image to install, which disks to use, which
socket each network is on, and what the machine is called — and then does
exactly what step 1's verbs do. Nothing it can do is unreachable from the
command line, which is the rule this page exists for.

**Needs first:** steps 1 and 2, and the installer's own live confirmation (§7).

### 4. Flashing

Writing a live image to a removable disk, from the interface or from the command
line. It is the same operation either way, and the command-line form is the one
the pipeline uses.

What makes it more than `dd`: the refusals. A disk that is mounted, a disk that
is the one this machine booted from, a disk whose size the image will not fit —
each is a question to ask before the first byte rather than after it.

**Needs first:** step 1.

## What this cut deliberately does not decide

- **The interface's shape.** That is work with a person in front of it.
- **The verbs' names.** Step 1 sketches three; they are a proposal, and a CLI
  surface is curated ([§11b](../../CONTRIBUTING.md)).
- **How the payload travels.** Named above as the question it is, not answered.
