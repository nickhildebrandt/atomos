# atomos

**atomos builds immutable, signed Linux system images from one declarative
YAML project, and boots each image in a virtual machine to test that it does
what its configuration says.**

You describe your machines -- routers, servers, kiosks, desktops -- with their
networks, services, storage and secrets. atomos checks the description as a
whole, builds one signed image for each machine and tests it. By design a
running machine is never changed in place: it gets a new image and returns to
the last one that worked if the new one fails; today no machine that atomos's
installer set up can take a second version yet.

> **State: pre-release.** There is no version 1.0 and no release to download;
> you build atomos from source. Configuration, commands and disk formats still
> change without migration. Do not use atomos in production yet.
>
> Today's images are built from Debian 13's packages. atomos is leaving Debian:
> a base of its own, built from source, is under construction and does not boot
> a machine yet.

[Status](#status) ·
[What you need](#what-you-need) ·
[Build and install](#build-and-install-atomos) ·
[Your first image](#your-first-image) ·
[Development](#development) ·
[Documentation](#documentation)

## How it works

This is the design; [Status](#status) says how much of it works.

1. **Describe.** `atomos validate` checks the whole project, derives what you
   left out, says why, and rates each machine's risk.
2. **Build.** `atomos build` makes the image in a sandbox, without root: a
   signed kernel image and a read-only system under dm-verity, so that Secure
   Boot covers every block. The image has no package manager.
3. **Test.** `atomos test` boots the image in QEMU with Secure Boot and a
   software TPM, checks every claim the configuration makes, and then breaks
   the claims it can, to prove that their checks can fail.
4. **Run.** A machine has two system slots. An update goes into the free one,
   and stays only if the machine starts well with it. Data is kept on ZFS,
   secrets in a vault that the machine opens through its TPM.

## Status

| Part | State |
| --- | --- |
| Describe a project: validation, derived decisions, risk (`atomos validate`) | Available <!-- roadmap: M3.6 M3.30 M5.16 --> |
| Build an image from Debian 13's packages (`atomos build`) | Available <!-- roadmap: M15.21 M15.28 M15.29 --> |
| Test an image in a virtual machine (`atomos test`) | In progress <!-- roadmap: M3.24 M3.16 --> |
| Verified boot, two system slots, updates with rollback (`atomos publish`) | In progress <!-- roadmap: M8.15 M8.5 M9.1 M9.19 M9.5 --> |
| Secrets, administrators and their rights (`atomos vault`, `atomos admin`) | In progress <!-- roadmap: M18.25 M8.13 M8.4 M18.28 M18.43 --> |
| Repeatable builds and vulnerability scans (`atomos lock`, `atomos scan`) | In progress <!-- roadmap: M15.22 M2.7 M4.3 --> |
| Routers: DHCP, DNS, firewall, several uplinks, threat feeds | In progress <!-- roadmap: M5.4 M5.6 M5.53 M5.55 M4.55 --> |
| ZFS storage, and backup from its snapshots | In progress <!-- roadmap: M19.4 M19.5 M10.24 --> |
| Installing on physical machines (`atomos installer write`) | In progress <!-- roadmap: M8.24 M8.6 M8.15 --> |
| The atomos Desktop: its own compositor and shell, and apps ported from GNOME | In progress <!-- roadmap: M22.5 M22.3 M12.12 M12.13 --> |
| Cluster services: k3s, S3 storage | In progress <!-- roadmap: M5.1 M23.1 --> |
| The keys of a certificate authority, and metrics of atomos's own programs | In progress <!-- roadmap: M18.2 M7.2 --> |
| **Replacing Debian:** atomos's own base, built from source | In progress <!-- roadmap: M24.3 M24.5 M24.21 --> |
| **Replacing GTK:** atomos's own interface library | In progress <!-- roadmap: M22.499 M22.502 M22.507 --> |
| **Replacing NetworkManager and Kea:** atomos's own network manager and DHCP server | In progress <!-- roadmap: M21.1 M21.27 M21.41 --> |
| A server that builds versions and rolls them out, sign-in for people (atomos Identity) | Planned <!-- roadmap: M9.2 M9.4 M6.5 M6.6 --> |
| PostgreSQL, virtual machines as guests, a certificate service, stored metrics and logs with dashboards | Planned <!-- roadmap: M5.9 M11.1 M11.2 M18.7 M7.6 --> |

*Available*: complete. *In progress*: built in part, or built and not yet
through the release tests. *Planned*: decided, not built. The states follow
from the [roadmap](docs/planning/roadmap/README.md), and a check holds them to it.

## What you need

**The machine an image runs on** is an x86-64 PC or virtual machine with UEFI,
Secure Boot under your own keys, a TPM 2.0 (a virtual one counts) and boot
disks of at least 20 GB. Its processor has x86-64-v3: Intel Core from Haswell
(2013), AMD from Excavator (2015). A desktop or kiosk draws on Intel graphics
from Broadwell or AMD graphics from GCN; NVIDIA graphics are not supported.
[All requirements](manual/src/overview/requirements.md).

**The computer you work on** runs Linux on such a processor; it needs no TPM.
atomos is built and tested on Debian 13 alone, and `cargo xtask setup` and the
package below are Debian's. What we know of other systems: on 7 December 2026
Ubuntu 24.04 and Fedora 43 passed a test of building images, not repeated since;
on Ubuntu 26.04 LTS atomos does not start, because its OpenSSL, 3.5.5, is too
old. Planned for 1.0: one download that runs on Debian, Ubuntu LTS, Fedora, Arch
and openSUSE.

Testing an image needs a computer whose clock source is `tsc`, as this command
says: `cat /sys/devices/system/clocksource/clocksource0/current_clocksource`. An
image without a network takes its time from that computer. Where the source is
another, as in the virtual machine we tried, building works, but four claims of
the image below fail: three about its time and one about its journal.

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

The versions are the oldest that atomos accepts. Where none is given, we know
of no limit and have only tried Debian 13's. The commands below install all of
this, and the smaller libraries that the table leaves out; [the host's
tools](docs/host-tools.md) lists them.

## Build and install atomos

These commands run as they stand on a new Debian 13, under an account that may
use `sudo`. First the source, and what compiles its build program:

<!-- debian-13: source -->
```sh
sudo apt update
sudo apt install git build-essential rustup libssl-dev
git clone https://github.com/nickhildebrandt/atomos.git
cd atomos
```

rustup only fetches Rust. Which version comes from `rust-toolchain.toml` in the
checkout, and the first `cargo` command installs it, however old the rustup
package is. On a system without that package, take rustup from
[rustup.rs](https://rustup.rs).

Then install the libraries and tools the build needs. The command asks for root
through `sudo`, and only where something is missing:

<!-- debian-13: host -->
```sh
cargo xtask setup --for package
```

Build every program of atomos, its desktop and its manual. The last line prints
the version and the commit you built:

<!-- debian-13: build -->
```sh
cargo xtask build programs
target/release/atomos --version
```

Make the Debian package from them and install it:

<!-- debian-13: package -->
```sh
ci/release-package.sh --compile target/debian
sudo apt install ./target/debian/atomos_*_amd64.deb
atomos --version
```

The package puts `atomos` on your path, with the programs it lays into images.
It is how atomos is installed today; the download planned for 1.0 replaces it.
[Building atomos](docs/building.md) explains each step, and
[Verify a release](manual/src/releases/verify-a-release.md) says how you will check
one.

## Your first image

Install what starts a virtual machine, and give your account access to KVM:

```sh
sudo apt install qemu-system-x86 ovmf swtpm swtpm-tools
sudo usermod -aG kvm "$USER"
```

Log out and in again; `id -nG` then lists `kvm`. Make a project in a directory of
its own:

```sh
cd ~
mkdir first-image && cd first-image
atomos init --mail ada@example.org --people 1 --organisation "Example Office" --title "My first image"
```

It asks twice for a passphrase for your administrator key, and proposes one of
eleven words: write it down and press Enter to take it, or type your own. It then
shows the project's recovery key once: 27 words that you write on paper and type
back.

Describe the project's one machine, a virtual machine, and check it:

```sh
cat > first-image.atomos.yaml <<'END'
target: vm
keyboard: us
locale: C.UTF-8
sleep: allowed
END
atomos validate
```

Build its image, write its disk, and test it. `atomos build` names the
proprietary parts in an image -- processor microcode, firmware, codecs under
patent pools -- and by building one you agree to their terms: [what is not
free](manual/src/concepts/what-is-not-free.md).

```sh
atomos build
atomos installer write first-image.img first-image.atomos.yaml
atomos test first-image.img --keys atomos.project.keys/first-image
```

The first build downloads Debian's packages. The test starts the disk in a
virtual machine and lists every claim with its answer: `✓` where it holds, `✗`
with the reason where it does not. If one fails, the command ends with an error
that says how many, and where it kept what the machine said.
`first-image.img` is a raw disk that QEMU, libvirt and Proxmox import.

Installing on a physical computer, from a stick that `atomos installer write`
makes, is only partly built and has no guide yet: a machine whose TPM opens its
secrets cannot be installed. Start with a virtual machine.

[The tutorial](manual/src/get-started/first-image.md) explains each step. The
[example projects](examples) show an office router and file server, a company
of three sites, a kiosk and a laptop. Every command explains itself with
`--help`.

## Development

In the checkout, set up everything the checks need, once. The last two lines
fetch the list of known vulnerabilities that the checks read, and keep it fresh:

```sh
cargo xtask setup
git config core.hooksPath .githooks
cargo xtask schedule install
cargo xtask schedule run advisory-snapshot --checkout .
```

Then, for a change:

```sh
git switch -c feat/my-change
cargo test --locked -p atomos-yaml   # the tests of the crate you changed
cargo xtask validate                 # stage 1, before each commit
cargo xtask test                     # stage 2, for a finished change
```

There is no hosted CI: these commands are the pipeline. [The development
machine](docs/development-machine.md) says what a computer needs and how long
each step takes. [CONTRIBUTING.md](CONTRIBUTING.md) holds the rules, each with
the check that enforces it; it is long, so read its parts on commits and on the
stages first. The repository on GitHub carries the source and nothing else.

## Documentation

| For | Read |
| --- | --- |
| People who use atomos | [The atomos Manual](manual/src/index.md): tutorials, guides, concepts, and [every command](manual/src/reference/commands.md). It is written for version 1.0, so it can describe what is not built yet; the table above says what works. |
| People who work on atomos | [The design documentation](docs/README.md), [the decisions](docs/decisions/README.md), [the roadmap](docs/planning/roadmap/README.md), [the open questions](docs/QUESTIONS.md) |
| People who check atomos | [What a release holds](docs/releases.md), [what atomos downloads](docs/downloads.md), [the threat model](docs/threat-model.md) |

## Security

Report a vulnerability privately, as the [security policy](SECURITY.md) says.

## Licence

atomos is licensed under the [Apache License 2.0](LICENSE). The apps and crates
ported from GNOME are GPL-3.0-or-later, and some shared crates are offered under
MIT as well; each crate's manifest names its licence.
