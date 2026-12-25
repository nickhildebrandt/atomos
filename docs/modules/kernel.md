# kernel

## Summary

What the machine boots, installed into the image it boots. Every atomos machine
starts from a [Unified Kernel Image](../output/uki.md), so every image needs a
kernel and the EFI stub the UKI is assembled around. Neither is a field: there
is nothing to choose between, and a configuration that could ask for no kernel
would describe a system nobody can start.

The module makes **one build step, always**, and installs through [apt](apt.md):

| Package | Why |
| --- | --- |
| `linux-image-amd64` | The metapackage that tracks Debian's current kernel ABI |
| `systemd-boot-efi` | The stub the UKI is built around. Nothing about it is a boot loader, and nothing installs one |
| `intel-microcode`, `amd64-microcode` | Both vendors' processor microcode, on a real machine of a project that writes `proprietary: true` ([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md), Q-521). Nearly every update is a published processor vulnerability; the image does not know the processor, and the wrong vendor's is inert. None on a virtual machine: the kernel loads no microcode under a hypervisor |
| `firmware-linux-nonfree`, `firmware-misc-nonfree` | The general firmware, on a real machine of a project that consents: a network card, storage controller or graphics card that needs a blob to come up is not a [driver category](drivers.md) anybody thinks to name. None on a virtual machine, whose hardware needs none |

All of it comes **from the image being built**, not from the machine running
the build. Taking `/boot/vmlinuz` and the stub off the builder would make the
image depend on which distribution the operator happens to run, and installing
them together means the kernel, its modules and the stub are one set.

It also makes sure **no distribution initramfs** ships. Installing a kernel on
Debian pulls `initramfs-tools`, whose hook builds one; this system's initramfs is
[built by atomos](../output/initramfs.md) and lives in the UKI, so Debian's
would be thirty-six megabytes nothing reads. Two things stop it, because the
first is somebody else's script: `INITRD=No` in the environment every package is
installed under, which the hook reads and exits on — and, after the install, the
removal of any `/boot/initrd.img-*` that appeared anyway.

Not the two other ways there are. Recording `initramfs-tools` as installed
without installing it — the first atomos did — makes dpkg's database say
something that is not so (§12a). A drop-in — the pattern
[Q-057](../QUESTIONS.md#settled) settled on — has nowhere to go: `update-initramfs.conf` reads no
directory of drop-ins, and its `update_initramfs=no` stops an update (`-u`), not
the creation (`-c`) the kernel's own hook asks for. `INITRD=No` is the switch
that hook reads.

## No module that is blocked, and none that needs one

The modules no atomos machine loads -- the protocols, FireWire, the old
filesystems and `vivid` of [the blocklist](hardening.md#the-blocklist)
-- are **not in the image at all** (the owner, 2026-12-20): 68 files of
Debian's 6.12 kernel, 2.77 MB compressed. dpkg leaves each one's file out of
the kernel's package as it unpacks it, by a `path-exclude` of
[apt](apt.md#what-dpkg-leaves-out)'s, and the package's own `postinst` runs
`depmod` over what it did unpack: `modules.dep`, `modules.alias` and the rest
are Debian's own, naming nothing that is not there. Nothing is deleted from
what a package laid ([§12a](../../CONTRIBUTING.md#neutralise-never-delete)).

What that could break, the step proves it did not, after every install, for
each release under `/usr/lib/modules`:

- **Every module's file is one the step reads**, `.ko` or `.ko.xz`. A module
  compressed another way (`.ko.zst`, should Debian move to it) would be
  neither proven nor refused, and a tree with files and not one module the
  step reads would hold every proof below of nothing: either stops the
  build, naming the file or the release. A release's directory with no file
  at all is no module tree.
- **No blocked module is in the tree**, whichever way its file spells a `-`
  or a `_`. A filter that no longer matched the kernel's file names would
  ship them silently; the build stops instead, naming the file.
- **Every module that stayed finds every module it needs.** Each module's
  `.modinfo` names the modules whose symbols it uses (`depends`, worked out
  by the kernel's build); the step reads it from every module -- about 4,200
  of them, decompressed on every processor -- and each name has to be a
  module of the tree or one built into the kernel (`modules.builtin`). A
  module that needs a blocked one refuses the image, naming both: the
  blocklist names every module that depends on one it names, and a kernel
  that grew a new one is found at the build, not on a machine that cannot
  load it. The reader (`atomos_kernel_modules::modinfo`) is held to kmod's
  `modinfo` over every module of the build machine's kernel, and fuzzed
  (`read_modinfo`).

- **No blocked module is built into the kernel**, as `modules.builtin` lists
  it: a module built in is never loaded, so the kernel's refusal by name
  never meets it. Debian 13's kernel builds none of them in.

The kernel refuses every blocked module by its name as well, as defence in
depth: `module_blacklist=` on its command line
([the blocklist](hardening.md#the-blocklist)) -- a module that reaches the
machine another way, `insmod` from any path among them, is refused all the
same.

## Parameters

No field of its own. Two fields reach it:

| Field | Type | Default | Required | What it changes here |
| --- | --- | --- | --- | --- |
| `target` | `installation`, `vm` or `test_world` | none: a choice | yes | `vm` and `test_world` leave out the microcode and the general firmware |
| the project's `proprietary` | `true` or `false` | none: a choice | yes | `false` leaves out the microcode and the general firmware; the build then refuses any package of Debian's `non-free` components, of a codec under a patent pool, or of no provenance it can tell ([the warning](../warnings/proprietary-left-out.md)) |

The step carries `proprietary: taken` or `proprietary: left out` as an input,
so that one kind of kernel step is never served the other's from the cache,
and says which in its summary: `Install Linux kernel, microcode and firmware`
or `Install Linux kernel`.

There is no field for a kernel flavour, a version or a set of modules: the
kernel is Debian's, untouched, with every module it ships but the ones every
image blocks ([below](#no-module-that-is-blocked-and-none-that-needs-one);
[§12c](../../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions)).

## Prerequisites

**Needed by** [`zfs`](zfs.md) on its machine (Q-464): the pool's module is
built against this kernel, and this module plans its step on every image, so
the need always holds ([`atomos module show kernel`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)
names it).

It runs after [system-file](system-file.md), [apt](apt.md) and
[packages](packages.md) — after the packages the configuration asked for, so
that two package installs in one build happen in an order somebody can predict.

After every step has run, the delivery step takes what this module installed
out of the image and builds the UKI from it
([what a build puts in it](../output/uki.md#what-a-build-puts-in-it-and-where-each-piece-comes-from)):
the kernel from `/boot/vmlinuz-*` into the UKI's own section — removed from the
root filesystem, with the `/vmlinuz` links Debian made to it — the stub from
`/usr/lib/systemd/boot/efi/linuxx64.efi.stub`, and -- where the machine takes
them -- both microcode files to the front of the initramfs, where the kernel's early loader applies them before it
does anything else ([the microcode goes first](../output/initramfs.md#the-microcode-goes-first)).
Before assembling anything it asks the kernel's own configuration whether it
can mount this image — `squashfs` and `overlay`, each built in or a module the
initramfs carries, and squashfs with zstd built in — and refuses a kernel that
cannot. No loop device: the system is read from its slot, not from a file
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)).

## Declared ports

None. A kernel opens nothing; the firewall it runs is [the firewall
module's](firewall.md).

## Hardening

What this module holds to:

- **Debian's kernel, untouched.** No custom build, and no `depmod` of our
  own: the modules every image blocks are never unpacked, and the kernel's
  `postinst` lists the rest. A squashfs decompresses on demand, so a module
  nobody loads never reaches memory.
- **Microcode on every real machine of a consenting project**, loaded early
  from the UKI — the only way an update applies before the kernel has done
  anything with the processor. A project that takes nothing proprietary is
  told what that costs, and acknowledges it.
- **No distribution initramfs**, so there is one initramfs in the image and it is
  the one this project wrote.

What it deliberately leaves to others: the kernel command line that enforces
signed modules (`lockdown=integrity module.sig_enforce=1`) and hardens the
rest ([every word](hardening.md#the-kernels-command-line)) is written by the
delivery step, and the kernel settings and the module blocklist are the
[hardening](hardening.md) module's.

## Tests

`crates/atomos-modules/tests/kernel.rs`, against a sandbox that records what it
is asked and, in one case, plays the hook that makes an initramfs anyway:

| Test | Level | What it proves |
| --- | --- | --- |
| `every_image_gets_a_kernel_and_the_program_that_starts_it` | L1 | `linux-image-amd64` and `systemd-boot-efi` are asked for |
| `no_package_builds_an_initramfs_in_this_image` | L1 | `INITRD=No` is in the install's environment |
| `an_initramfs_that_appeared_anyway_does_not_ship` | L1 | The initramfs is gone and the kernel beside it is still there |
| `the_step_is_there_whatever_the_configuration_says` | L1 | One step, `Install Linux kernel, microcode and firmware`, with or without other packages |
| `a_real_machine_of_a_project_that_consents_gets_both_vendors_microcode_and_the_firmware` | L1 | All four of microcode and firmware on a real machine under `proprietary: true` |
| `a_virtual_machine_gets_no_microcode_and_no_firmware_blobs` | L1 | `target: vm` drops all four, whatever the project consents to |
| `a_real_machine_of_a_project_that_takes_nothing_proprietary_gets_the_kernel_alone` | L1 | `proprietary: false` drops all four; the step says `Install Linux kernel` and carries `proprietary: left out` |
| `a_module_tree_whose_every_need_is_met_is_left_as_dpkg_unpacked_it` | L1 | Needs met by a module compressed or not, or built in; `-` and `_` one character |
| `a_module_that_needs_a_blocked_one_refuses_the_image_naming_both` | L1 | The step stops, naming the module, what it needs, the release and the blocklist |
| `a_blocked_module_the_filter_did_not_keep_out_refuses_the_image` | L1 | A blocked module's file, spelt either way, stops the step |
| `a_module_that_cannot_be_read_refuses_the_image_naming_its_file` | L1 | A module that is no xz, no ELF object or no regular file stops it, named |
| `a_module_compressed_another_way_refuses_the_image_naming_its_file` | L1 | A module compressed in a way the step does not read (`.ko.zst`, `.ko.gz`) stops it, alone or beside one it reads |
| `a_tree_with_files_and_no_module_the_step_reads_refuses_the_image` | L1 | A release's tree with files and not one module the step reads stops it; an empty one is no module tree |
| `a_kernel_with_a_blocked_module_built_in_refuses_the_image_naming_it` | L1 | A blocked module in `modules.builtin`, spelt either way, stops the step, naming it and the file; one that stays, built in, does not |
| `a_tree_of_modules_without_modules_builtin_refuses_the_image` | L1 | A tree of modules without `modules.builtin` stops it, naming the file |
| `a_list_of_modules_built_in_that_is_not_depmod_s_refuses_the_image` | L1 | A `modules.builtin` not of depmod's form, read by the one reader of the kernel's module files, stops it, naming the file and the line |
| `a_module_s_name_and_needs_are_read_from_its_modinfo`, `what_is_no_module_s_object_is_refused_for_what_it_lacks` | L1 | The `.modinfo` reader: names and needs, extended section numbering, and every way an object is cut short or lies |
| two property tests | L1 | No bytes, and no changed byte of a module, make the reader panic or name an empty module |
| `every_module_of_the_running_kernel_is_read_as_modinfo_reads_it` | L2 oracle | Every module of the build machine's kernel read as kmod's `modinfo` reads it |

The claims made about this, answered on the booted machine -- the
revision on every machine, the packages where the machine takes them, said
at the project's consent:

| Claim | Level | What it asks |
| --- | --- | --- |
| `base:microcode/intel`, `base:microcode/amd` | L2 | The image's list (`/usr/lib/atomos/packages`) names each microcode package |
| `base:firmware` | L2 | The same for `firmware-linux-nonfree` |
| `hardening:not_shipped/protocols`, `/firewire`, `/filesystems`, `/test_drivers`, `/iscsi` | L2 | One module of each blocked category is in no file of the running kernel's tree, and `modprobe --config=/dev/null` says it is not found; broken by a file of its name put there |
| `hardening:modules/needs_met` | L2 | Every module of the running kernel's tree finds each module its `.modinfo` names, as `modinfo` reads it, in the tree or built in; broken by `llc` moved aside, which `stp` and `bridge` need |
| `base:microcode/revision` | L2 | `/proc/cpuinfo` reports a microcode revision. In a virtual machine the hypervisor decides the revision and refuses updates from the guest, so this says which revision the processor runs and not that *our* update was the one applied; that the update reaches the kernel early is proved by the delivery step's own test, which finds both files at the start of the initramfs |

And the one claim nothing else can make: the acceptance tests in
`crates/atomos-cli/tests/qemu.rs` build the office gateway example and boot it
under UEFI firmware in QEMU, and the virtual machine example from the disk
the installer wrote for it, the one raw image every hypervisor takes. The firmware starts the stub, the stub starts this kernel and the
kernel hands over to `atomos-init` — and, for the office gateway, systemd reaches
`multi-user.target`. That is L4, for everything this module installed. The
record the build writes beside the image lists `linux-image-amd64` among the
installed packages.

## Pitfalls

- **One kernel, exactly.** A second `linux-image-*` under [packages](packages.md)
  puts a second `/boot/vmlinuz-*` in the image, and the delivery step refuses an
  image with more than one: a UKI holds one kernel.
- **There is no kernel to choose.** No flavour, no version, no backport — Debian
  stable's current kernel, and the next stable's when Debian releases it.
- **A `vm` image carries no microcode and no general firmware.** Right for
  virtual hardware, whose processor runs what its host loads; an image meant
  for a real machine is built with another target.
- **`proprietary: false` takes the microcode away too.** The processor then
  runs whatever revision its own firmware brought; the warning
  `proprietary-left-out` says so until the project acknowledges it.
- **`/boot` has no kernel in it.** The kernel lives in the UKI and only its
  configuration stays beside it, so a tool looking for `/boot/vmlinuz-*` on the
  running machine finds nothing.

## Example

### Minimal

There is nothing to write. Every image gets a kernel:

```yaml
# appliance.atomos.yaml
```

### Realistic

A machine installed onto real hardware, of a project that writes
`proprietary: true` -- as the documentation's does -- gets the kernel, the
stub, both vendors' microcode and the general firmware:

```yaml
# gw01.atomos.yaml
description: Gateway for the Berlin office
```

A virtual machine gets the kernel and the stub, and no microcode or firmware
blobs:

```yaml
# runner.atomos.yaml
description: A stateless virtual machine
target: vm
```

### Refused

There is no field for the kernel, and an unknown field is refused rather than
ignored:

```yaml refused syntax
# appliance.atomos.yaml
kernel: linux-image-rt-amd64
```

## See also

- [apt](apt.md) — installs everything here, with `INITRD=No` in its environment
- [drivers](drivers.md) — the firmware a hardware category adds on top
- [hardening](hardening.md) — the kernel settings, and which modules may load
- [The Unified Kernel Image](../output/uki.md) — what the kernel becomes part of
- [The initramfs](../output/initramfs.md) — the one this system boots instead of
  Debian's
- [The schema](../schema/README.md#a-virtual-machines-disk-is-the-installers) —
  the `vm` target
