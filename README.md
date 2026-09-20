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
./ci/run-all.sh          # every check in CONTRIBUTING.md §10
bash ci/check-unsafe.sh  # or a single paragraph
```

Each script in `ci/` enforces one paragraph of the contract and names that
paragraph when it fails.

## Licence

Apache 2.0. See [LICENSE](LICENSE).
