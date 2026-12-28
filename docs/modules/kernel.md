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

And on a real machine **the same step lays the devices' firmware and the
processors' microcode** after the
kernel, from the kernel's own modules as the install left them, from their
projects' own releases, never from Debian's packages (roadmap M24.15,
[decision 0300](../decisions/0300-the-exit-from-debian.md)):

| From | What, and when |
| --- | --- |
| linux-firmware 20261124, its maintainer's signature over the tar | The firmware the drivers of the image's families ask for: on a real machine the network's and the storage's (Q-466), and each hardware category's. Each module of a family -- by the directories of the kernel's tree its family has, and every module it needs by `modules.dep` -- with the firmware its `.modinfo` names, patterns among them, and what `WHENCE` keeps for it by its `Driver:` stanzas; each file under its own licence, as `WHENCE` says it: the free ones always, the rest where the project writes `proprietary: true` ([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md), amended 2026-12-23). Under `/usr/lib/firmware`, with the licence texts of what is laid and the release's licence table under `/usr/share/doc/linux-firmware`. NVIDIA's files (`nvidia/`) never: NVIDIA's graphics are not supported in 1.0 (D-20261227-1051) |
| Intel's microcode 20261110, pinned by atomos's SHA-256 | `intel-ucode/` -- not `intel-ucode-with-caveats/` -- on a real machine of a project that consents (Q-521): nearly every update is a published processor vulnerability, the image does not know the processor, and the wrong vendor's is inert. Intel signs no file and no tag; each update carries Intel's signature, which the processor checks |
| linux-firmware's `amd-ucode/` | AMD's microcode, under the same consent |
| sof-bin v2026.09.2, pinned by atomos's SHA-256 | The audio DSP's firmware and topologies under `/usr/lib/firmware/intel`, with the audio category and the consent: Intel's signed firmware alone, never the community's (which only Chromebooks and development boards take), and no logger dictionaries |

None of it on a virtual machine, whatever hardware category it names
(Q-466: "a `vm` target carries none"): the kernel loads no microcode under a
hypervisor, and virtual hardware needs no firmware. A card passed through to
a virtual machine gets no firmware from atomos; bringing it up is its
owner's.
The releases are unpacked once for every machine, never once for each
(the coordinator's ruling of 2026-12-27). Each is fetched by the build
facility and held to its pin and its project's word ([the finished
releases](../build/recipes.md#finished-releases)); every file of it the
step admits -- all but NVIDIA's -- is kept in the build's one store of
files by hash, and what is kept, under this module's epoch and the
releases' pins alone, is their manifest: each file's path, SHA-256, size,
mode and licence, each link's target. So every machine of a base line --
and the warming of the acceptance tests' recipes, which runs this step
since the module says a step of it that lays firmware builds from source
(a virtual machine's lays none, asks nothing and is given no facility) --
asks for the one manifest,
and the next build fetches and unpacks nothing: the manifest served brings
every file it names into the build's root, so the files one machine leaves
stay for the next ([the cache](../build/cache.md)). Each build reads it,
selects as above, and takes only the files it names from the store; one
the store has lost is unpacked again. NVIDIA's files, any link that reaches
one and the texts of their licence are neither kept nor laid, nor judged
under either consent. Beside each release's files the step
lays its licence table, `/usr/share/doc/<release>/files.tsv`: the files of
it the image holds, a line each with its licence -- under
`proprietary: false` saying that the release's archive was fetched whole
and only its free files taken -- which the record names as the release's
firmware and the bill of materials as a `firmware` component; and it
writes `/usr/lib/atomos/firmware`, a line a file in `sha256sum`'s form:
what it laid, which the claims read.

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
| `target` | `installation`, `vm` or `test_world` | none: a choice | yes | `vm` and `test_world` leave out the microcode and every firmware file, whatever hardware category they name (Q-466) |
| `hardware` | categories | none | no | Each category adds its family's firmware |
| the project's `proprietary` | `true` or `false` | none: a choice | yes | `false` leaves out the microcode, SOF and every firmware file whose licence is its vendor's own terms, takes a file only where its SPDX expression is made of free licences atomos knows (`atomos_kernel_firmware::whence::FREE`), and refuses the build, naming the release and the file, where a licence a driver asks for is not known to be free (`NOASSERTION`, `NONE`, an identifier not known); the build then refuses any package of Debian's `non-free` components, of a codec under a patent pool, or of no provenance it can tell ([the warning](../warnings/proprietary-left-out.md)) |

Where it lays firmware, the step carries the families, what the consent
admits (`proprietary` or `free`), whether the microcode is taken, and each
release's version and pin as its inputs, so that one machine's step is
never served another's from the cache, and says so in its summary:
`Install Linux kernel, lay its devices' firmware and the microcode` where
the microcode is taken, `Install Linux kernel, lay its devices' firmware`
where it is left out, and `Install Linux kernel` on a virtual machine,
which lays no firmware whatever hardware category it names (Q-466).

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
| `the_step_is_there_whatever_the_configuration_says_and_lays_a_real_machine_s_firmware` | L1 | One step; on a real machine it lays the firmware too, with or without other packages, and says so, naming the microcode only where it is taken; a virtual machine, a hardware category named or not, lays none |
| `a_real_machine_takes_its_firmware_by_the_consent_and_a_virtual_one_none` | L1 | Under `proprietary: true` every file and the microcode, under `false` the free files alone, on `target: vm` none, whatever category it names; the network's and storage's families first, linux-firmware's pin among the inputs, and no package of Debian's microcode or firmware asked for |
| `the_firmware_laid_is_named_in_its_record` | L1 | Of the stand-in facility's releases, a few files each, on a kernel of no module tree: AMD's and Intel's microcode laid with the consent, every file under `/usr/lib/firmware` in the record and every record line laid |
| `what_the_drivers_ask_is_laid_with_its_texts_and_recorded_and_nothing_else` (unit) | L1 | Of releases of a few members each: what the drivers ask for laid with its licence's texts and every file and link to one in the record; a vendor's terms, the microcode and SOF only with the consent; SOF's community firmware and dictionaries never |
| `each_release_s_table_names_the_files_laid_with_their_licences` (unit) | L1 | Each release's licence table names the files laid of it with their licences, not the release's every file; under `proprietary: false` it says the archive was fetched whole and only its free files taken |
| `a_free_build_takes_no_file_that_is_not_free` (unit) | L1 | Under `proprietary: false`, with every file of the release asked for, every file laid is under a licence `WHENCE`'s reader judges free; no table of a release left out |
| `nvidia_s_files_are_never_taken_and_never_refuse_a_build` (unit) | L1 | A driver asking for NVIDIA's files, directly and through a link outside their directory: under either consent laid with none of them, no text of their licence, the table naming D-20261227-1051 |
| `a_file_the_store_lost_is_unpacked_again_and_the_same_laid` (unit) | L1 | A store that lost a file the kept manifest names: the releases unpacked again and the same tree laid; a store that keeps nothing refuses, said |
| `every_input_of_the_step_asks_for_the_one_recipe` (unit) | L1 | Every input a machine's step can have -- each set of families, either consent, the microcode or not -- asks for one recipe |
| `every_machine_the_acceptance_tests_build_asks_the_recipe_the_warming_makes` | L1 | Every pairwise variant, configuration of the CLI's tests and fixture project's machine that lays firmware asks for the one recipe the example projects' machines ask for, which the warming makes; every step that asks for it says it builds from source, so the warming runs it |
| `a_plan_of_the_kernel_s_step_alone_builds_from_source` (unit) | L1 | A real machine's plan of the kernel's step alone builds from source by the registry: the build is given the facility, and `--recipes-only` runs the step; a virtual machine's step, which lays no firmware, does not |
| `a_release_that_is_not_what_its_project_says_refuses_the_build` (unit) | L1 | One fault a release: not fetched, its tar broken, its `WHENCE` missing or unreadable, a file or a licence's text `WHENCE` names not in the tar, a member of a kind it does not lay, a link to what it leaves out, a directory it lays not in it -- each refuses the build, saying which |
| `the_step_lays_its_result_into_the_image_and_refuses_what_it_cannot` (unit) | L1 | The step lays the result into the image, a directory the image has left as it is; a family the planner makes none of, a build without a facility, an image whose firmware directory is a link, and a fetch that fails refuse it |
| `a_release_the_step_does_not_know_refuses_the_build` (unit) | L1 | A finished release of the base line the step lays with no family, the microcode or the audio is refused by name, never laid with the audio |
| `the_pinned_releases_lay_every_family_whole` (unit, ignored) | L2 measurement | On a build VM, the three pinned releases unpacked once into a store, then every family of a real kernel taken from it under either consent: every file in the record with its bytes, every record line laid; counts, sizes, time and peak memory printed ([measurement 0365](../measurements/0365-the-firmware-a-kernel-s-drivers-ask-for.md)) |
| `the_firmware_asked_is_each_carried_module_s_own` (unit) | L1 | Each carried module's `.modinfo` firmware, compressed or not, by `modules.dep`'s closure; a tree without `modules.dep`, an unreadable `modules.dep` or module refuses |
| `a_real_machine_takes_network_and_storage_and_its_categories` (unit) | L1 | Network and storage, then each category, each once |
| `atomos-kernel-firmware`'s tests | L1 | `WHENCE` 20261124 read whole; what `check_whence.py` refuses refused; the selection exactly what the modules open in a modelled release, as a property; a file outside `WHENCE` never selected; a driver's stanza kept for it, a link to a directory with what it reaches ([the crate](../../crates/atomos-kernel-firmware/src/lib.rs)) |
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
revision on every machine, the firmware where it is laid, the microcode at
the project's consent -- each read from the one record the step laid by:

| Claim | Level | What it asks |
| --- | --- | --- |
| `base:firmware` | L2 | `sha256sum --check --strict` of `/usr/lib/atomos/firmware`: every file laid is there with the bytes laid; broken by a spoilt line of the record. That the record names every firmware file the image holds but a package's is the build's: the finished image's audit refuses a file under `/usr/lib/firmware` neither the record (with its bytes) nor a package (dpkg's list or alternatives) owns, or both do (`every_firmware_file_is_the_record_s_or_a_package_s_and_never_both`, `atomos-engine`) |
| `base:microcode/intel`, `base:microcode/amd` | L2 | The record names a file of `/usr/lib/firmware/intel-ucode/` and of `amd-ucode/microcode_amd`; broken by those lines taken out |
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
- **A `vm` image carries no microcode and no firmware at all**, whatever
  hardware category it names (Q-466). Right for virtual hardware, whose
  processor runs what its host loads; an image meant for a real machine is
  built with another target, and a card passed through to a virtual
  machine is its owner's to bring up.
- **Firmware outside the families is not laid.** A camera's, a USB serial
  adapter's or an accelerator's firmware -- what Debian's
  `firmware-misc-nonfree` carried beside the rest -- belongs to no family
  of Q-466, so its device stays dark.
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
stub, both vendors' microcode and its network's and storage's firmware:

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
- [drivers](drivers.md) — the hardware categories, whose families' firmware this module lays
- [The finished releases](../build/recipes.md#finished-releases) — linux-firmware, Intel's microcode and SOF, pinned
- [hardening](hardening.md) — the kernel settings, and which modules may load
- [The Unified Kernel Image](../output/uki.md) — what the kernel becomes part of
- [The initramfs](../output/initramfs.md) — the one this system boots instead of
  Debian's
- [The schema](../schema/README.md#a-virtual-machines-disk-is-the-installers) —
  the `vm` target
