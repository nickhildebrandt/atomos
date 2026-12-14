# atomos

atomos turns a short YAML file into a single bootable Unified Kernel Image
(`.efi`) — kernel, initramfs, the complete root filesystem as squashfs, command
line and OS metadata in one file that UEFI loads directly. No GRUB, no
installation in the classical sense, no package management on the running
system.

The running system is stateless: the root filesystem is a compressed squashfs
held in RAM with a tmpfs overlay on top, so a disk failure does not stop the
machine and the image can be replaced wholesale. Whether anything outlives a
boot is the configuration's to say: data lives on btrfs pools the YAML
describes and the installer binds to real disks, and a configuration without a
pool is a stateless machine, which the build says. A filesystem somebody else
made is mounted by its UUID or its label.

> **Status: early.** A ground-up rewrite of an earlier Go proof of concept,
> which is not imported and is not the benchmark for scope or quality.

What exists today, and is proven by booting it:

| | State |
| --- | --- |
| The configuration schema, its three-level check, and the expectations every declaration implies | Written. `atomos validate <file>` |
| The output encoders — [squashfs](docs/output/squashfs.md), [initramfs](docs/output/initramfs.md), [UKI](docs/output/uki.md), and for a disk [FAT](docs/output/fat.md), [GPT](docs/output/gpt.md), [qcow2](docs/output/qcow2.md), [vmdk, vhd and raw](docs/output/disks.md), and [a virtual machine's pool](docs/output/btrfs.md) | Written, and an image built from them boots on real firmware ([measurement 0003](docs/measurements/0003-unprivileged-boot-harness.md)); a `vm` disk boots in the acceptance tests and mounts the pool the build made, a kiosk starts from its disk under Secure Boot, with a TPM, its page on the screen |
| [`atomos-init`](docs/boot/atomos-init.md), PID 1 inside the image | Written, and it brings a machine up |
| [The plan](docs/build/plan.md) and its cache keys, and [what a module is](docs/build/modules.md) | Written. A plan is derived reproducibly from a configuration, and [the modules](docs/modules/README.md) fill it |
| [Images from a registry](docs/build/registry.md): naming them, fetching them, verifying them, folding their layers -- for container images; no image starts from a base image | Written, and tested against a real registry |
| [The cache](docs/build/cache.md), [the build sandbox](docs/build/sandbox.md), the module standard library, [the record of a build](docs/build/manifest.md) | Written. `atomos build <file>`, and an image it builds boots in the acceptance tests |
| [The settings file](docs/settings.md): which socket, VLAN or bond each network is on, and the profiles NetworkManager reads from it | Written, held to `nmcli`; a router and a client boot over two wires bonded in LACP, carrying two networks, one tagged |
| [The command line](docs/cli.md): `init`, `validate`, `render`, `build`, `test`, `vault`, `settings`, `write-image`, `completions` | Written, with one way of speaking: the route of steps upfront and a summary at the end, or for `render` the answer alone ([decision 0028](docs/decisions/0028-one-way-of-speaking.md)) |
| [`atomos test`](docs/cli.md#atomos-test-file): any image a build wrote, booted beside [the prober](docs/planning/the-prober.md) on every one of its networks, and every claim it carries asked | Written; the gateway's 136 claims answered in about a minute and a quarter, an untrue one failing the run by name |

The chain is whole: a configuration becomes a plan, the plan lays a root of
Debian's own packages and runs against it — in a sandbox where somebody else's program has to run —
and what comes out boots, checked by tests that boot it. What is still open, and
why, is in [the questions](docs/QUESTIONS.md).

## Installing

Until 1.0 atomos supports one system, Debian 13 (trixie) on amd64, and a
release is a Debian package for it
([decision 0069](docs/decisions/0069-a-debian-package-for-debian-13.md)).
Check the release as [releases](docs/releases.md) says, then:

```sh
sudo apt install ./atomos_<version>_amd64.deb
```

apt installs what it depends on: Debian 13's C library, OpenSSL, zstd, xz,
zlib and jemalloc. atomos may also be built from source -- the command line
and the programs it puts into images, `atomos-init`, `atomos-testd`,
`atomos-keyring`, `atomos-dyndns` and `atomos-pools`, side by side in
`target/release` -- as [building atomos](docs/building.md) shows on Debian
13: the toolchain, the host's setup and the package. On any other system it
is not supported or tested.

## Where to start

| You want to | Read |
| --- | --- |
| Understand what is being built and why | [docs/planning/master-prompt.md](docs/planning/master-prompt.md) |
| Contribute anything at all | [CONTRIBUTING.md](CONTRIBUTING.md) — binding, and machine-checked |
| See what is still unresolved | [docs/QUESTIONS.md](docs/QUESTIONS.md) |
| Walk the documentation | [docs/README.md](docs/README.md) |

## Checks

Everything the pipeline runs, runs locally:

```sh
./ci/run-all.sh                # stage 1: every commit, nothing compiled
./ci/run-all.sh --tier feature # stage 2: a finished block
./ci/run-all.sh --tier release # stage 3: everything, the machines booted
./ci/run-all.sh lint docs    # those stages alone
./ci/run-all.sh --list       # the stages, in execution order
```

It exits 0 when everything ran and passed, **2 when something was skipped**,
and 1 when something failed. A skip is not a pass: a stage that cannot run says
so by name, and `--strict` turns every skip into a failure.

The pipeline is one script divided into stages. Each stage enforces one or more
paragraphs of the contract and names the paragraph, the file, and what to do
when it fails. There is no hosted CI configuration yet — see §10 for why that
is a decision rather than an omission.

## Licence

Apache 2.0. See [LICENSE](LICENSE).
