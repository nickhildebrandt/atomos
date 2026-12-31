# `atomos test`

How a built image is tested from the command line: `atomos test <image>` on any
image, and `atomos build --test`, which is the same run straight after a build
whose failing claim fails the build. The master prompt asks for both
(sections 21 to 23); Q-144 decided how the claims only a network can answer are
asked ([the prober](the-prober.md)) and that QEMU and its firmware take an
exception of their own under §15 for these two commands. The acceptance tests
have done all of it since the prober was built; this is what the command line
needs on top.

## What has to be true first

**The claims are in every image.** `atomos test` must work on an image this
machine did not build, so what is to be asked of it travels with it. Every UKI
carries three PE sections beside `.osrel` and `.cmdline` — `.claims`,
`.nets` and `.world`, in the formats the test daemon's specification gives —
which the firmware stub ignores and `atomos test` reads without booting
anything. A virtual machine's disk carries its UKI on its ESP, which `atomos
test` reads through the same layout the build wrote.

**How the networks are wired is in it too.** A network comes up on the socket
its binding names: a hardware address from the settings, a PCI slot from the
configuration. `.nets` says each network's binding, so that `atomos test` gives
the machine the cards it looks for, and the prober a card at the other end of
each wire.

**What is not built is said, not failed.** Some claims are derived for what
nothing makes true yet — the first boot's unit, a pool the installer has not
made. The acceptance tests excuse them by name; a person running `atomos test`
cannot be asked to. A claim the derivation knows to be about something not
built carries that, and the daemon reports it as `unbuilt`, with why — not a
pass, not a failure, and listed in the result, as the summary lists what is not
built.

## What `atomos test <image>` does

1. Reads the claims, networks, world and wiring out of the image.
2. Builds the prober — a configuration compiled into atomos, built like any
   other, kept in the cache — or takes it from there.
3. Starts the prober, a card on each wire, then the image, its cards where its
   bindings look for them; the image with as much memory as it asks for.
4. Reads both daemons' reports off their serial lines: the image's own claims,
   asked by the daemon laid over it, and the prober's.
5. Says the result in the §6 form — each failed claim with the declaration it
   came from, what was found, and what to do — and exits non-zero on a failure.

Every image has a daemon when it is tested: what boots is the image made from
it for a test (Q-184), and no build makes one (Q-185).

### How the two machines are put together

- **The image is never written to.** A disk the installer wrote is the backing file of
  a qcow2 overlay in the run's directory, which holds its ESP written again
  around the test image (`atomos_image::overlay`) and which QEMU attaches
  with `snapshot=on`: the image is opened read-only, and what the machine
  writes while it is tested goes to a file QEMU throws away. A `.efi` is
  booted from a disk this command writes around it, with the project's own
  disk writer, in the run's directory. Either way the machine has one disk,
  as once installed. The format is what the file is (`atomos_image::read`),
  never what its name ends in.
- **A wire is a Unix socket in a directory only this user can read** -- QEMU's
  `stream` network, the prober's end listening, the image's connecting -- not
  a TCP port on the loopback, which every user of the machine can reach and
  which has to be found free first.
- **A card where the binding looks for it.** A network bound to a hardware
  address gets a card with that address; one bound to a PCI slot on the first
  bus gets a card in that slot. What cannot be put in a virtual machine that
  way -- a slot on another bus or another function, a bond, two networks on one
  socket, which the prober does not stand on yet -- is refused before anything
  starts, naming the network and why; so is a network bound to nothing, whose
  card the image would not know.
- **Memory**: what the image's system needs while it starts -- the UKI the
  firmware loads, the initrd its stub copies out of it in one piece, and the
  archive the kernel unpacks out of that -- and room to run, as the system's
  row of [the requirements](../requirements.md) says it and
  `atomos test --help` with it, unless `--memory` says otherwise.
- **The prober** is built from its configuration, compiled into this program,
  into `prober/` under the cache, with the init and the daemon beside this
  program: like any build, it is quick once its steps are kept.

## Exception

QEMU (`qemu-system-x86_64`) and the firmware (`OVMF_CODE_4M.secboot.fd`,
`OVMF_VARS_4M.fd`, atomos's own OVMF as atomos's sysroot lays it since
2026-12-30, Debian's `ovmf` before) are programs and files on the build
machine that these two commands use, and no other: §15 gets a ninth entry, as
narrow as the sandbox's, and the preflight check says what is missing — and
that KVM is — before anything is built.

## Order of work

1. The `.claims`, `.nets` and `.world` sections in every UKI, and the bindings
   in `.nets`. **Built.**
2. `unbuilt` claims, and the excuses in the acceptance tests that they replace.
   **Built**, for the one claim about unbuilt work every machine made: the
   first boot's.
3. Reading them back out of a UKI and out of a virtual machine's disk.
   **Built**: [a section out of a UKI](../output/uki.md#reading-a-section-back),
   and [the UKI out of a disk](../output/disks.md#read-back) in each of the four
   formats.
4. The QEMU runner in the command line, under its exception: `atomos test`.
   **Built** — [the command](../../manual/src/concepts/how-a-machine-is-tested.md), CONTRIBUTING §15.9.
5. `build --test` running it.
