# packages

## Summary

What a system needs, written down as a list of Debian package names. It is
[§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)'s small
face on [apt](apt.md): a list and nothing else. There is no field for
recommends, for a version or for a mirror, because what those would be is
decided once, in the module this one calls, for every image.

The whole list is **one build step**, not one per package. apt resolves a set,
and installing the same set one package at a time is both slower and a different
result; a step per package would also carry the tree in and out of the sandbox
once each, which is the expensive part of the work. The names are sorted and
repeats dropped before the step is made, so two configurations listing the same
packages in a different order are the same step and the same cache key
([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)).

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `packages` | list of strings | empty | no | Debian binary package names to install, from the official archive, without their recommends |

Each name is checked against Debian policy before anything is built: at least
two characters, lowercase letters, digits, `+`, `-` and `.`, starting with a
letter or a digit. A version constraint (`nginx=1.22`), a path, or two names in
one string is refused, naming the line.

An empty or absent list produces no step.

## Prerequisites

It declares [apt](apt.md), which it calls. Where its step runs among the
others is worked out from what each step reads and writes (Q-106): a step that
installs packages writes anywhere, so a file copied into a directory a package
made, or a service running a program a package installed, comes after it.

What it needs at build time is what apt needs: the Debian mirror, reachable from
the build machine, and a sandbox to run in.

## Declared ports

None. Installing a package opens nothing, and starts nothing: **a plain
package brings programs; a service runs only through a module** (Q-398).
What a package's maintainer script enabled -- a service, a socket, a timer, a
path unit -- the image's preset disables, unless a module runs it
([apt](apt.md#a-plain-package-brings-programs)),
and the build says so for each unit, as a
[note](../warnings/package-unit-disabled.md), information, naming the module that runs
it where atomos has one:

```text
note[package-unit-disabled]: openssh-server brings ssh.service; it is left disabled -- the `ssh` module runs it
```

A unit a module of the configuration runs or decides is not said: listing
`openssh-server` beside an `ssh` block says nothing. The note comes from
`atomos build`, not `atomos validate`: what a package's script enables is
known only from the script. A package's own port has no field of the
configuration to open it either: the firewall drops everything nobody named.

## Hardening

Everything [apt](apt.md#hardening) carries, and nothing this block can change:
no recommends and no suggests, nothing interactive, one mirror with its security
archive, signed sources, the index and the downloaded archives taken out
afterwards, the periodic update jobs disabled, every unit a package's script
enabled and no module runs disabled by the preset, and a build that stops if a package replaces a file a
module wrote.

What the block deliberately does not have:

- **No version field.** Builds run against the mirror as it is today
  ([§13](../../CONTRIBUTING.md#13-reproducibility-and-cache)): a pinned version
  is a pinned vulnerability.
- **No recommends switch.** Every package is attack surface and room in the
  system's slot, which is fixed
  ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)).
- **No third-party source.** Everything comes from the official Debian archive,
  all four components
  ([§12c](../../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions)).

## Tests

`crates/atomos-modules/tests/packages.rs` runs the planned step against a
sandbox that records what it is asked. Level one: what the module asks for.

| Test | What it proves |
| --- | --- |
| `the_packages_are_sorted_so_that_two_ways_of_writing_a_set_are_one_step` | `vim, tcpdump` and `tcpdump, vim` give the same step key |
| `the_packages_are_installed_and_nothing_refreshes_the_index`, `what_no_caller_can_ask_for_is_on_every_command_line` | The list reaches `apt-get install` with the standards in front of it |
| `a_configuration_with_no_packages_asks_for_none_of_its_own` | No list, no step |
| `a_step_without_what_it_needs_is_refused_rather_than_guessed_at` | A step with no names in it is refused rather than run as "install nothing" |
| `a_build_with_no_sandbox_says_so_rather_than_installing_nothing` | The error says there is no sandbox, and that `apt-get` cannot be run |

The claims, derived from the block and answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `packages:installed/<name>` | L2 | The image's list, `/usr/lib/atomos/packages`, has its paragraph — the `Package:` line whole, so that `vim` cannot pass on `vim-common`. Broken by taking the paragraph off the list |
| `packages:tooling_absent` | L2 | Of every image, whatever its list: no program of the package tooling — `dpkg`, `apt-get`, `sqv`, `gpgv`, `debconf`, `ucf`, `adduser`, `perl` — that the list does not name its package of (Q-402). Broken by taking dpkg off the list and putting a `dpkg` where there is none |

A finished image carries no dpkg to ask ([the package
tooling](../build/packages.md#6-the-package-tooling-taken-out)): what is
installed is the build's own record, written into the image as its list, and
that nothing was left half-installed -- `unpacked`, `half-configured`,
waiting on a trigger -- is no claim of the running machine any more but a
refusal of the build, before dpkg is taken out. The acceptance boot of the
lobby's kiosk example answers them for `chromium`. Nothing claims what a package *does*: a name says which software, not
what it is for, and the network test of the [apt](apt.md#tests) module is where
a real install is proved to resolve dependencies nobody named.

## Pitfalls

- **A misspelt name is found by the build, not when the file is checked.** The
  check knows the shape of a package name and has no package index — `validate`
  stays offline. The build looks every name of every step up in the archive's
  signed indexes before any step runs, and refuses all the names it has not
  got at once, each with the packages nearest it (`vimm`: `vifm`, `vim` and
  `vimb` are packages) and nothing installed. A virtual package is one of them:
  which package provides it belongs in the file. When the archive could not be
  asked, apt refuses the name when it runs, as it always did.
- **Recommends are never installed.** A package that is useless without one of
  its recommends needs that one written down too.
- **What a package's script makes for one machine is not in the image.**
  A package that brings ssl-cert makes the snakeoil key
  and certificate as it is installed; so does `openssh-server` its host keys.
  The package facility takes them out after the install; the machine makes
  its own host keys at its start, and no snakeoil pair at all
  ([apt](apt.md#what-a-package-makes-for-one-machine)) -- nothing for the list
  to say. A build refused for a private key a package made is one whose
  package that catalogue does not know yet: report it.
- **A package that replaces a file a module wrote stops the build** — for
  example one that ships its own version of a file under `/etc` this project
  writes. The message names the file and the module.
- **udisks is named for itself.** `udisks2` enters an image only where the
  list names it: that is what lays its mount options -- UDF mounted
  read-only alone -- and their claim ([hardening](hardening.md#udf-read-only),
  decision 0203). A package that needs udisks, `gnome-disk-utility` say, is
  refused unless `udisks2` is in the list beside it, before any step runs
  and again on the finished tree: the refusal names the package that brings
  udisks and the line to write, `- udisks2`, beside the list's first line.
  And udisks never shares an image with `polkitd`: udisks asks polkit one
  action for a check, a repair and a label alike, so a seated person would
  check and repair a medium as root, unconfined. A list naming both is
  refused at the entry that makes the pair, and an image that would hold
  both, whatever brings `polkitd`, is refused by the build (decision 0203,
  until Files' host-access profile, M22.23).
- **No `man-db`.** No image carries a manual page or `man`: every program's
  help is its `--help`, in English, and the documentation is on the web
  (D-20261227-2253-5, [apt](apt.md#what-dpkg-leaves-out)). A list naming
  `man-db` is refused by `atomos validate` at that entry, with this reason.
  A package that depends on it is refused by the build instead, once the
  packages are installed: the build's own work below `/usr/share/man` sets
  off man-db's trigger there, which only dpkg could run (REQ-IMAGE-380).
- **One kernel only.** A second `linux-image-*` package puts a second kernel
  under `/boot`, and the build refuses an image with more than one
  ([kernel](kernel.md#pitfalls)).
- **A kept package step is served only while the archive is as it was.** When
  the archive has changed, the step runs again ([the cache](../build/cache.md));
  when it could not be asked, the kept step is served and the build says so as
  its last line — `--fresh` installs today's packages.
- **The list is a set.** Order does not matter, and a name written twice is
  installed once.

## Example

### Minimal

```yaml
# gw01.atomos.yaml
packages:
  - tcpdump
```

### Realistic

A router's operator tools, and a few things for whoever sits at its console:

```yaml
# gw01.atomos.yaml
description: Gateway for the Berlin office

packages:
  - vim
  - tcpdump
  - mtr-tiny
  - ethtool
  - iperf3
```

### Refused

A version is not part of a name:

```yaml refused packages
# gw01.atomos.yaml
packages:
  - nginx=1.22
```

## See also

- [apt](apt.md) — the base module underneath, and every standard it carries
- [drivers](drivers.md) — packages for hardware, by category rather than by name
- [files](files.md) — what no package provides
- [The schema](../schema/README.md#which-debian-and-how-much-of-it) — which
  Debian, and why there is only one
