# atomos

**atomos builds immutable, signed Debian 13 system images from one
declarative YAML project, and tests each image in a virtual machine against
the behaviour its configuration implies.**

A project describes a set of machines -- the networks they run or join,
the services they offer, what they show on a screen, their storage and
their secrets. atomos
checks the description as a whole and states every decision it derives from
it. It then builds each machine's image from Debian's own packages in an
unprivileged sandbox and signs it for Secure Boot. Finally it boots the image
beside a test machine that checks every claim the configuration makes. A
running machine is never changed in place: it receives a new image, verified
block by block, and returns to the previous one if the new one does not
prove itself.

> **Pre-release software.** atomos has not reached version 1.0. Until then,
> the configuration schema, the command line and the on-disk formats change
> without compatibility or migration, and the only supported system is
> Debian 13 (trixie) on amd64. The [status table](#status) shows what is
> built and what is planned.

## Contents

- [Design](#design)
- [Status](#status)
- [Requirements](#requirements)
- [Install a release](#install-a-release)
- [Build from source](#build-from-source)
- [Build the Debian package](#build-the-debian-package)
- [First steps](#first-steps)
- [Documentation](#documentation)
- [Development](#development)
- [Security](#security)
- [Licence](#licence)

## Design

- **One declarative project.** Machines, sites, networks, services and
  secrets are described in YAML. `atomos validate` checks the schema, the
  coherence of each machine and the rules of the whole project, explains
  every value it derives, and rates each machine's risk.
- **Images, not installations.** A machine boots a signed Unified Kernel
  Image. Its system is a read-only partition verified by dm-verity, whose root
  hash is on the signed kernel command line, so Secure Boot covers every
  block. A finished image carries no package manager.
- **Built from Debian.** Debian 13's packages, pinned in the project's lock
  list and verified against the signed archive, are installed by dpkg in an
  unprivileged build sandbox. Every build records what it installed.
- **Tested before use.** `atomos test` boots an image in QEMU with a software
  TPM, places a prober on each of its networks, and checks every claim the
  configuration implies; breakers show that each claim can fail.
- **Secure by default.** Every firewall is closed by default, every daemon is
  hardened, and the project's secrets are in an encrypted vault that a
  machine opens through its TPM. Releases carry two signatures, Ed25519 and
  ML-DSA-87, and both must verify.
- **Updates with rollback.** Every boot disk holds two system slots. A new
  version is written into the free slot, counted at boot, and kept only once
  it proves itself.
- **One machine type.** An x86-64 PC with UEFI, Secure Boot and TPM 2.0,
  physical or virtual. Data is kept on ZFS.

## Status

| Capability | Status |
| --- | --- |
| Projects: configuration, validation, derived decisions, warnings and risk level (`atomos validate`) | Available <!-- roadmap: M3.6 M3.30 M5.16 --> |
| Image build from Debian 13's packages in an unprivileged sandbox, with no package tooling in the image (`atomos build`) | Available <!-- roadmap: M15.21 M15.28 M15.29 --> |
| Lock list of every package an image installs, and a build repeated from an earlier build's record (`atomos lock`) | In progress <!-- roadmap: M15.22 M2.7 --> |
| Verified boot: Secure Boot keys per project, signed kernel image, two system slots under dm-verity | In progress <!-- roadmap: M20.5 M8.15 M8.5 --> |
| Secrets: the project vault encrypted to each administrator, a machine's vault sealed to its TPM under a signed PCR policy | In progress <!-- roadmap: M18.25 M8.13 M8.4 --> |
| Administrators: personal keys that expire, a recovery key, and a fixed catalogue of rights held per machine or site (`atomos admin`) | In progress <!-- roadmap: M18.28 M18.29 M18.43 --> |
| Image tests in QEMU: every claim checked by a prober on each network, and breakers (`atomos test`) | In progress <!-- roadmap: M3.24 M3.16 --> |
| Updates pushed to a machine over mutual TLS, with boot counting and rollback (`atomos publish`) | In progress <!-- roadmap: M9.1 M9.19 M9.5 --> |
| Vulnerability scan of an image's bill of materials (`atomos scan`) | In progress <!-- roadmap: M4.3 --> |
| Networks a machine runs: DHCP and DNS with Kea and Unbound, bonding, several uplinks, DNS threat feeds, IP reputation, flood limits | In progress <!-- roadmap: M5.4 M5.6 M5.53 M5.55 M4.55 --> |
| Storage on ZFS, and backup from its snapshots | In progress <!-- roadmap: M19.4 M19.5 M19.6 M10.24 --> |
| Installation on physical machines (`atomos install`, `atomos installer write`) | In progress <!-- roadmap: M8.24 M8.6 M8.15 --> |
| A kiosk, and a desktop session on the machine's screen | In progress <!-- roadmap: M20.6 M12.1 --> |
| The atomos Desktop: GNOME's shell and apps ported to Rust, every app confined in its own service | In progress <!-- roadmap: M22.5 M22.3 M12.12 M12.13 --> |
| The atomos Network Manager: one reconciler for links, addresses and routes, and `atomos-firewall` for the packet filter, in place of NetworkManager, pppd and keepalived | In progress <!-- roadmap: M21.1 M21.27 --> |
| Signed releases: a Debian package for Debian 13, with its bill of materials and provenance | In progress <!-- roadmap: M2.4 M2.9 --> |
| The atomos Manual | In progress <!-- roadmap: M14.4 M14.12 --> |
| Management Plane: builds, signs and rolls out a project's versions | Planned <!-- roadmap: M9.2 M9.4 --> |
| Cluster services: k3s, PostgreSQL through CloudNativePG, atomos's own S3 | In progress <!-- roadmap: M5.1 M5.9 M23.1 --> |
| Virtual machines on KubeVirt | Planned <!-- roadmap: M11.1 M11.2 --> |
| Identity management: atomos Identity, written new from the standards | Planned <!-- roadmap: M6.5 M6.6 --> |
| Certificate authority and device identity | In progress <!-- roadmap: M18.2 M18.7 --> |
| Metrics, logs and dashboards | In progress <!-- roadmap: M7.2 M7.6 --> |
| Modules of one's own: clone atomos and add one to its code, as the manual's page shows | Available <!-- roadmap: M3.199 --> |

**Available** means built, and every roadmap item behind the capability is
complete. **In progress** means built in part, or built and still awaiting
the release tier's acceptance tests. **Planned** means decided and not yet
built. Each row names the items of the [roadmap](docs/planning/roadmap.md)
it rests on, and the pipeline holds the status to them.

## Requirements

- **Build machine:** Debian 13 on amd64, with a processor that supports
  x86-64-v3 (AVX2, BMI1 and BMI2, FMA, MOVBE): Intel Core from Haswell on,
  AMD from Excavator on. Testing an image needs KVM.
- **Target machine:** an x86-64 PC of the same processor level with UEFI,
  Secure Boot under the project's own keys, TPM 2.0, and boot disks of at
  least 20 GB each. A virtual machine qualifies with a virtual TPM.

[What a machine needs](docs/requirements.md) gives the details and the
reasons.

## Install a release

A release is a Debian package for Debian 13 on amd64, published with a list
of SHA-256 sums that the release key signs: Q-410's composite of ML-DSA-87
and ECDSA P-384, the owner's one key, with which he signs each version
himself (D-20261229-1147-8). There is no public download location yet, and
no release is signed before the owner has made the key and its public half
is committed to this repository ([Releases](docs/releases.md#making-the-key)
says where).

The two files [docs/release-key-ed25519.pem](docs/release-key-ed25519.pem)
and [docs/release-key-mldsa87.pem](docs/release-key-mldsa87.pem) are the
halves of the test key, sealed in the test laptop's TPM: it signs only the
test laptop's images and never a release, and is in service until
2027-01-02 (D-20261222-2202, D-20261229-0241), when it is retired in
writing. Their fingerprints are on [Releases](docs/releases.md#the-release-key).
Check a release as [Releases](docs/releases.md#checking-a-release) says --
its signatures and every file's sum -- and only then install it:

```sh
sudo apt install ./atomos_<version>_amd64.deb
```

## Build from source

On a Debian 13 machine, install Git, a C toolchain, rustup and OpenSSL's
development files -- the checkout's build program links OpenSSL and no
other C library -- and fetch the source:

<!-- debian-13: source -->
```sh
sudo apt update
sudo apt install git build-essential rustup libssl-dev
git clone https://github.com/nickhildebrandt/atomos.git
cd atomos
```

Install what building and packaging atomos needs beyond Debian's
defaults -- the C libraries atomos links against and the tools of the
package -- from the one list `ci/tools.tsv`, which says why each is there;
`cargo xtask setup` alone adds what the checks and the tests need. It asks
for root through `sudo` only for what needs it, and only where something is
missing:

<!-- debian-13: host -->
```sh
cargo xtask setup --for package
```

Build the command line, the programs it places into images, the atomos
Desktop and its Manual, together and the way a release builds them --
everything a build of an image refuses without, every program in one set,
so that cargo resolves each with the features of the release, the commit
stated and the build machine's paths left out. The first `cargo` in the
checkout installs the Rust release that `rust-toolchain.toml` pins:

<!-- debian-13: build -->
```sh
cargo xtask build programs
target/release/atomos --version
```

The programs run from `target/release`, side by side, with the atomos
Desktop's tree in `target/release/desktop` and the atomos Manual its apps'
Help opens in `target/release/manual`, which every image with a desktop
session carries; nothing is installed. Each says the commit it was built
from, as a release's does. The lists of the crates each program is built
from, which an image's bill of materials names, are still laid by a second
step, `. ci/release-flags.sh; release_lay "$PWD" "$PWD/target"`; without
it the bill says each program's crates are not known. [Building
atomos](docs/building.md) explains the toolchain, the host setup,
reproducible release builds and the checks.

An atomos of your own is this repository with two files of yours -- your
release key and your system's name -- built with the same commands; until
a release's package is signed with that key, a maker who publishes
packages also replaces the two `release-key-*.pem` files. The project
gives it no support ([Building your own
atomos](docs/releases.md#building-your-own-atomos)).

## Build the Debian package

The package is built from the same checkout with the release's build flags,
and installed with apt, which resolves its dependencies:

<!-- debian-13: package -->
```sh
ci/release-package.sh --compile target/debian
sudo apt install ./target/debian/atomos_*_amd64.deb
atomos --version
```

It installs the command line as `/usr/bin/atomos`, the programs it places
into images in `/usr/lib/atomos`, and the shell completions.
A release's package is additionally built twice and compared byte for byte,
installed on a new Debian 13, and checked with lintian:
[Building atomos](docs/building.md#6-the-debian-package) describes that check.

## First steps

Create a project with one machine, check it, and build its image:

```sh
mkdir office && cd office
atomos init --mail ada@example.org --people 1 --organisation "Example Office" --title "The office's machines"
atomos validate
atomos build
```

`atomos init` creates your administrator key, lists you as the project's
first administrator with your mail address and the right `full`, makes the
project's vault and its Secure Boot keys, and shows the project's recovery
key once: 27 words you write on paper by hand and type back from it before
anything is made. `--people` says how many people work from the project's
site, which only you know and `atomos validate` asks for; `--organisation`
and `--title` are the facts the document of every release says first. The
tutorial [Your first image](manual/src/get-started/first-image.md) continues
from here: it describes a virtual machine, builds it, and boots it with
`atomos test`. Every command describes itself and its options by
`--help` -- `atomos build --help` -- and so does its page of [the manual's
command reference](manual/src/reference/commands.md), both made from the one
grammar the program reads its arguments with. atomos has no manual pages:
`--help` is its help in the terminal, and the manual its documentation.

## Documentation

| Document | Contents |
| --- | --- |
| [The atomos Manual](manual/src/index.md) | For users and administrators: tutorials, how-to guides, concepts and reference. Many pages are still planned. A hosted edition on the project's website is planned as well. |
| [The command reference](manual/src/reference/commands.md) | Every command, its arguments, options and examples, made from the grammar the program reads its arguments with -- as each command's `--help` says them. |
| [Releases](docs/releases.md) | What a release contains, the release key, and how to verify a release. |
| [What a machine needs](docs/requirements.md) | The one machine type atomos supports. |
| [What atomos downloads](docs/downloads.md) | Every network access of the build and the checks. |
| [Design documentation](docs/README.md) | The specification, the design of each part, the modules, the decisions and the measurements. |

The manual is built into HTML from `manual/`, from the repository's root:

```sh
ci/manual-diagrams.sh
cargo xtask build manual
```

The pages are written to `target/manual/html`; open `index.html` there.

## Development

A first day takes one computer: [the development
machine](docs/development-machine.md) says what it needs -- the memory a
first answer takes, and the disk, included --, the setup, a change's
workflow from an edit to stage 2, and how long each step takes there, as
measured. [CONTRIBUTING.md](CONTRIBUTING.md) is the binding contract for
every change: the code rules, the tests every change brings, the commit
format and the three stages of the pipeline. Each of its rules names the
check that enforces it.

| Document | Contents |
| --- | --- |
| [The development machine](docs/development-machine.md) | A first day on one computer: the setup, a change's workflow and each step's time |
| [CONTRIBUTING.md](CONTRIBUTING.md) | The rules, their checks and the stages |
| [Decisions](docs/decisions/README.md) | One record per decision: what was chosen, why, and the alternatives |
| [Open questions](docs/QUESTIONS.md) | What is unresolved, and the index of every settled question |
| [Decided, not built yet](docs/planning/decided.md) | Decisions taken and not yet implemented, in full |
| [Roadmap](docs/planning/roadmap.md) | Every planned item to 1.0, with its progress |
| [Findings](docs/findings.md) | What a finding is: its four kinds, its severity, its acknowledgement |
| [The catalogue of findings](docs/warnings/README.md) | Every finding atomos says, each with its page, which the manual shows and a finding said names |
| [Building atomos](docs/building.md) | The build machine, the toolchain and the package |
| [What a machine needs](docs/requirements.md) | The hardware atomos supports |
| [Test kinds](docs/test-kinds.md) | Which kinds of test each crate has |
| [The manual's style](manual/STYLE.md) | How the manual is written |
| [The API Standard](docs/api/standard.md) | The rules every atomos API follows |

The pipeline is one program of the workspace's own, run locally ([the CI](docs/ci.md)):

```sh
cargo xtask validate    # stage 1: every commit, nothing of the product compiled
cargo xtask test        # stage 2: a finished block
cargo xtask publish     # stage 3: everything, the machines booted
cargo xtask stage list  # the stages, in execution order
```

It exits 0 when everything ran and passed, 2 when everything ran and
every failure was classified by its run, 4 when a check was skipped, and
1 when a stage failed; `--strict` turns every skip into a failure. Enable
the commit-message hook once with `git config core.hooksPath .githooks`.

This README is checked too: every `atomos` command it shows is parsed by
the command line's own grammar, every link and path it names must exist,
its status table is held to the roadmap, and its build, package and install
commands are run on a new Debian 13 machine in stage 3.

## Security

atomos is pre-release software; do not rely on it to protect production
systems yet. How releases are signed and verified is described in
[Releases](docs/releases.md). Report a vulnerability privately, as the
[security policy](SECURITY.md) says.

## Licence

atomos is licensed under the Apache License, version 2.0: see
[LICENSE](LICENSE). The crates of the atomos Desktop that port GNOME are
licensed GPL-3.0-or-later, and a few shared parts a program under another
licence links are offered under the MIT licence as well, each as its
manifest says and its `ATTRIBUTION.md` explains (CONTRIBUTING §11). The
Debian package lists the licences of every crate it is built from in
`/usr/share/doc/atomos/copyright`.
