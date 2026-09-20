# atomos

atomos turns a short YAML file into a single bootable Unified Kernel Image
(`.efi`) — kernel, initramfs, the complete root filesystem as squashfs, command
line and OS metadata in one file that UEFI loads directly. No GRUB, no
installation in the classical sense, no package management on the running
system.

The running system is stateless: the root filesystem is a compressed squashfs
held in RAM with a tmpfs overlay on top, so a disk failure does not stop the
machine and the image can be replaced wholesale. Persistent data lives on btrfs
pools that the YAML describes and the installer binds to real disks.

> **Status: phase 0.** The repository contract and its enforcement exist; the
> Rust workspace does not yet. This is a ground-up rewrite of an earlier Go
> proof of concept, which is not imported and not the benchmark for scope or
> quality.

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
./ci/run-all.sh            # every stage, stopping at the first failure
./ci/run-all.sh lint docs  # those stages alone
./ci/run-all.sh --list     # the stages, in execution order
```

The pipeline is one script divided into stages. Each stage enforces one or more
paragraphs of the contract and names the paragraph, the file, and what to do
when it fails. There is no hosted CI configuration yet — see §10 for why that
is a decision rather than an omission.

## Licence

Apache 2.0. See [LICENSE](LICENSE).
