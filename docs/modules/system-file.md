# system-file

## Summary

The one place a system configuration file is written. Every module that puts a
file into `/etc` goes through it, and so does the one that writes
`/usr/lib/os-release`, so that the conventions this project settled once apply
everywhere without anybody remembering them
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).

It is a base module: other modules call it through Rust, and the configuration
cannot address it. It contributes no build step of its own. It is registered so
that a module declaring that it runs after `system-file` names something real.

What it decides, for every file it writes:

- **Mode `0644`, owner `root`.** Not defaults but the only values. A system file
  that is group-writable is one somebody else can change; one that is not
  world-readable is one a service running as its own user cannot read.
- **A two-line header** saying that atomos wrote the file, why, and that changes
  are replaced on the next build — so somebody finding the file on a running
  machine knows that editing it is pointless and what to edit instead.
- **A newline at the end**, added when the contents lack one.
- **No unit.** A path in one of systemd's directories -- one it reads units
  from (`atomos_objects::UNIT_DIRECTORIES`: `/etc/systemd/system`, its
  `.control` and `.attached` siblings, `/usr/lib`, `/lib` and
  `/usr/local/lib`'s `systemd/system`, and the system-wide directories of a
  person's manager), runs generators from
  (`atomos_config::schema::GENERATOR_DIRECTORIES`), reads presets from
  (`PRESET_DIRECTORIES`) or runs programs from at shutdown or around sleep
  (`SHUTDOWN_AND_SLEEP_DIRECTORIES`) -- or above one, `/usr/local/lib/systemd`
  -- is refused by `install`, `install_value`, `link` and `replace`, naming
  the path: the image's tree itself refuses it to every writer
  ([the module kit's `Rootfs`](../../crates/atomos-modulekit/src/rootfs.rs),
  `Error::Reserved`, `Reserved::Units`), and `replace` asks the tree (`Rootfs::admits`)
  before it takes anything away. A file there is a unit or a unit's drop-in, and a link there
  enables or masks one -- systemd loads what it points at as a unit -- or
  runs a generator, which only the [unit module](systemd-unit.md) renders:
  it writes through `install_unit`, the same header and the same
  conventions, and that function takes a `systemd::Builder`, a value whose
  one field is private to the unit module and holds the tree's one grant
  to place a unit, so no other code can call it. A unit in an image is the
  unit module's typed record rendered, or it is not written; the oracle
  that holds the built images to that is the unit module's
  ([its tests](systemd-unit.md#tests)).
- **No kernel setting as text.** A path in a directory the kernel is set
  by at boot (`atomos_objects::KernelDirectory::searched`: `sysctl.d`,
  `modules-load.d` and `modprobe.d` under `/etc`, `/usr/local/lib`,
  `/usr/lib` and `/lib`, and the files Debian's packages link into them,
  `/etc/sysctl.conf` and `/etc/modules`) -- or above one -- is refused by
  `install`, `install_value`, `link` and `replace`, naming the path: the
  image's tree itself refuses it to every writer, as it refuses systemd's
  directories, naming the class of directory and its one writer
  (`Error::Reserved`, `Reserved::Kernel`; the primitivesplan study §2.10,
  decision 0275), so a file that comes past this module is refused as
  well. What is there is a module's kernel parameters, loaded modules and
  modules' options, each a typed resource (`parameter`, `loaded`,
  `options`), and `install_kernel` writes them through their realisers,
  `atomos-composition`'s `realiser_sysctl` and `realiser_kmod` (roadmap
  M3.138), each its kind's one entry in `Realisers`, of the form that is
  asked a set at a time -- every resource of the kind the instance
  declares, together (decision 0275, amended 2026-12-28):
  one file an instance and directory, under the name it has always had
  (`KernelDirectory::file`, the one spelling of its path), laid by the
  tree's one door there (`Rootfs::lay_kernel`, by a grant this module
  alone holds, `KernelGrant`, which lays the realisers' files and nothing
  else), the header
  above, then a line a key **in the order of the keys** -- so that a
  file's bytes are a function of what was declared and never of the order
  it was declared in -- and nothing at all where the instance sets nothing
  there. Two spellings of one key are one line (`net/ipv4/ip_forward` is
  `net.ipv4.ip_forward`; an interface's dot, `eth0.10`, is held as `/`;
  a module's `-` is `_`); two values of one key, a key that starts with
  `-` (sysctl.d(5)'s "ignore a failure"), and a blocked module -- which
  only the kernel's command line keeps from loading however it is asked
  for (`module_blacklist=`), as modprobe.d(5)'s `blacklist` stops an
  alias alone -- are refused, naming them, in the asking module's name.

## Parameters

None. Nothing in the configuration says "write this system file", and the schema
has no field for it ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)).
The face other modules see is four functions
([§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)),
and a fifth the unit module alone can call:

| Function | What it writes | For |
| --- | --- | --- |
| `install(rootfs, &SystemFile)` | The header, then the contents | Every configuration file outside the unit directories and the directories the kernel is set by |
| `install_value(rootfs, &SystemFile)` | The contents and nothing else | A file whose whole content is one value. `/etc/hostname` is the machine's name; a header there is two comment lines that `hostname` and a shell script would read as part of the name. Refused in the unit directories and the directories the kernel is set by, as `install` refuses them |
| `install_unit(rootfs, &SystemFile, Builder)` (crate-private) | The header, then the contents, wherever the path is | A unit or a unit's drop-in, rendered by the [unit module](systemd-unit.md), the one holder of a `Builder` |
| `link(rootfs, &SystemLink)` | A symbolic link, its target stored exactly as written | A setting that is a link: `/etc/localtime`, `/etc/vconsole.conf`, `/etc/default/locale` |
| `install_kernel(rootfs, module, (kind, name), because, &[Resource])` | The header, then a line a kernel parameter, loaded module or module's options, in the order of their keys; `kind` the kind whose realiser writes, `ResourceKind::Sysctl` for `sysctl.d`, `ResourceKind::KernelModule` for `modules-load.d` and `modprobe.d` together | `sysctl.d`, `modules-load.d` and `modprobe.d`: the hardening's settings, a way out's and a tunnel's, the connection table's, ZFS's, bonding's and the wireless country |

`SystemFile` has three fields: `path` (absolute, inside the image), `contents`,
and `because` — one line saying why, which goes into the header, the build log
and any error. `SystemLink` has `path`, `target` and `because`; a link has no
contents, so its reason reaches the build log only.

There is no argument for a mode, an owner or a group. A file that needs
different permissions — a secret, above all — is not a system file and needs a
different module.

What the configuration says reaches this module through the module that owns
each field:

| Field | Module | What it writes here |
| --- | --- | --- |
| `name`, `description` | [identity](identity.md) | `/usr/lib/os-release`, `/etc/motd`, `/etc/machine-info` |
| `hostname`, `domain` | [hostname](hostname.md) | `/etc/hostname` (a value), `/etc/hosts` |
| `timezone` | [timezone](timezone.md) | `/etc/localtime` (a link) |
| `keyboard` | [keyboard](keyboard.md) | `/etc/default/keyboard`, `/etc/vconsole.conf` (a link) |
| `locale` | [locale](locale.md) | `/etc/locale.conf`, `/etc/default/locale` (a link), and `/etc/locale.gen` for any locale but `C.UTF-8` |
| `hardware: [wifi]`, `country` | [drivers](drivers.md) | `/etc/modprobe.d/90-atomos-wireless.conf` |
| `networks`, `dns` | [networks](networks.md), [unbound](unbound.md), [kea](kea.md), [networkmanager](networkmanager.md) | `/etc/resolv.conf` on a machine that runs a network, `/etc/unbound/unbound.conf` and `/etc/unbound/atomos.d/*.conf`, `/etc/kea/kea-dhcp4-<network>.conf` and its parts, `/etc/NetworkManager/conf.d/90-atomos.conf`, `/etc/modprobe.d/90-atomos-bonding.conf` |
| `ssh` | [ssh](ssh.md), [systemd-unit](systemd-unit.md) | `/etc/ssh/sshd_config`, written whole -- Debian's defines what no fragment takes back, the SFTP subsystem started through the account's shell -- and a drop-in for `sshd-keygen.service` |
| `firewall`, and every image | [firewall](firewall.md) | `/etc/atomos-firewall/declaration.json` |
| every image, at each package install | [apt](apt.md) | `/etc/apt/sources.list.d/debian.sources`, `/etc/dpkg/dpkg.cfg.d/99-atomos`, `/etc/apt/apt.conf.d/99-atomos.conf` |
| every image | [hardening](hardening.md), [time](time.md) | `/etc/sysctl.d/90-atomos.conf`, `/etc/udev/rules.d/72-atomos-graphics-device.rules`, `/etc/atomos/time.yaml`, and on a virtual machine `/etc/udev/rules.d/70-atomos-ptp-kvm.rules` |
| `pools`, but where the backup acts on them | [storage](storage.md) | `/etc/udev/rules.d/91-atomos-zfs.rules`: `/dev/zfs` root's alone |

## Prerequisites

None. It declares no predecessor, and it contributes no step, so nothing waits
for it: the modules that write through it — `systemd-unit`, `hostname`,
`locale`, `timezone`, `keyboard`, `identity`, `hardening`, `drivers`, `ssh`,
`time`, `unbound`, `kea`, `networkmanager`, `kiosk`, `storage` — name it in their
`after` list, the
fallback that says a module whose code another calls is registered. Where their
steps run is worked out from what each reads and writes
([the plan](../build/plan.md#the-order-is-worked-out)).

What it needs from the image is a path it can write: every directory above the
file has to be a directory, and the tree refuses rather than follows a symbolic
link on the way.

## Declared ports

None. A file opens nothing; what a configuration file a service reads says
about ports is the business of the module that wrote it, and every opening goes
through [the firewall](firewall.md).

## Hardening

What it applies is the file convention of
[§5a](../../CONTRIBUTING.md#the-standards-live-inside-the-shared-module): one
mode, one owner, a header that says where the file came from. None of it can be
switched off, because there is no argument for it — a module that wrote its own
file could forget the mode, and a module that calls this one cannot.

What it deliberately does not do:

- **It does not hold secrets.** There is no way to ask for `0600`, so a key or a
  password cannot be written through it by accident.
- **It does not look up which package owns a path.** The convention that a
  configuration file is not written on top of a file a package owns is kept by
  the callers, which write fragments into the directories programs read
  (`unbound/atomos.d`, `sysctl.d`, `conf.d`) or rewrite a configuration file
  whole where a fragment cannot take back what it says (`sshd_config`,
  `chrony.conf`), and by the package
  module, which stops the build when a package replaces a file this project
  wrote ([§12](../../CONTRIBUTING.md#the-build-notices-when-foreign-software-takes-one-of-our-files)).

## Tests

The module has no derived expectation of its own. Whether a file was written
correctly shows only in whatever reads it, so the claims about it are made by
the modules that call it, at the level where the system reads the file.

| Test | Level | What it proves |
| --- | --- | --- |
| `a_system_file_says_where_it_came_from` | L1 | `/etc/hosts` starts with `# Written by atomos:`, names `hostname`, and says to change the configuration instead |
| `a_file_that_is_a_value_is_the_value_and_nothing_else` | L1 | `/etc/hostname` is exactly the name and a newline — the defect it guards against was found by a daemon asking a machine whose name began with a hash mark |
| `a_system_file_has_the_one_mode_a_system_file_has` | L1 | Both kinds of file are `0644` |
| `building_twice_gives_the_same_tree` | L1 | A second run over the same tree writes the same bytes rather than appending |
| `the_base_module_contributes_nothing_on_its_own` | L1 | A configuration produces no `system-file` step |
| `the_base_module_says_so_if_a_step_ever_reaches_it` | L1 | A step that did reach it is refused, naming `systemfile::install`, rather than ignored ([§6a](../../CONTRIBUTING.md#6a-no-silent-behaviour)) |
| `the_standard_library_has_an_order_that_can_be_satisfied` | L1 | Every module that names it as a predecessor is placed after it |
| `the_system_file_writer_refuses_the_directories_the_kernel_is_set_by` | L1 | A file or a link in `sysctl.d`, `modules-load.d` or `modprobe.d`, wherever their readers look, is refused through every way by the tree, naming the path and the kernel's realisers as their one writer; beside them is written |
| `the_kernel_s_settings_are_written_by_their_realiser_and_refused_in_the_asker_s_name` | L1 | `install_kernel` writes `0644`, root's, the lines in key order; a key, value, module, options, name or reason the vocabulary refuses, a resource of another kind and a path the tree refuses are each refused naming the asking module |
| `a_module_s_load_and_options_are_its_instance_s_two_files` | L1 | One instance's load and options of a module, one set: its file of `modules-load.d` and its file of `modprobe.d`, each with the header |

All of these are in `crates/atomos-modules/tests/build.rs`. The claims that show
the system read what this module wrote belong to its callers — for example
`system:hostname/live` and `system:locale/live` (L3), `hardening:running/<unit>`
(L3), and the ruleset loading on the booted machine in the acceptance test (L4).

## Pitfalls

- **Editing a system file on a running machine changes nothing for long.** The
  header says so: the next build replaces it. Change the configuration.
- **A copy under `files` does not go through this module.** It has the mode,
  owner and group the configuration gave it -- or, for a mode not written,
  Git's ([files](files.md#parameters)) -- and it is refused when it lands on
  a path a module writes — [the complete list](files.md#pitfalls) is on the
  `files` page. `/etc/hostname` is refused even without `hostname`,
  because the hostname defaults to `name` and is always written. A copy onto
  any other file a module writes is stopped by the build, which names both
  writers.
- **The header is a `#` comment.** `install` is for files whose grammar reads
  `#` as a comment; a file that is a value goes through `install_value`.
- **The tree refuses rather than guesses.** A directory where a file goes, a file
  where a link goes, and a symbolic link anywhere above the path are each an
  error naming the path — a package that made `/etc` a link would otherwise
  have every file land somewhere else.

## Example

The module takes no parameters, so what the examples show is what leads to it.

### Minimal

Even a machine's file that says nothing writes system files — the hostname
from its name, the identity, the locale, the clock, the hardening settings,
the firewall's ruleset and the package sources:

```yaml
# appliance.atomos.yaml
```

### Realistic

Every one of the machine's identity fields — `keyboard`, `locale`, `sleep` —
and the description each become a file or
a link written through this module — and so do the name, the domain and the
clock the [project](../project/atomos.project.yaml) gives the machine:

```yaml
# gw01.atomos.yaml
description: Gateway for the Berlin office

keyboard: de
locale: de_DE.UTF-8
```

### Refused

A copy onto a file a field already decides is refused before anything is built,
because which of the two survived would depend on the order the builder ran
them in:

```yaml refused files.to
# appliance.atomos.yaml
files:
  - from: ./hostname
    to: /etc/hostname
```

## See also

- [systemd-unit](systemd-unit.md) — writes every unit through this module
- [account](account.md) — the base module for the four account files, which are
  a registry rather than configuration and have conventions of their own
- [apt](apt.md) — the other half of the convention: it notices when a package
  takes a file this module wrote
- [files](files.md) — the escape hatch that copies a file byte for byte, with
  its own metadata
- [What a module is](../build/modules.md#what-a-package-may-not-take) — the
  record of who wrote which path
