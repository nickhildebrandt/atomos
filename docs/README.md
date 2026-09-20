# atomos documentation

This is the entry point. The documentation is meant to be walked, not searched:
every page links onward, and anything reachable from here is part of the
product (CONTRIBUTING.md §8).

## Start here

- [What atomos is](planning/master-prompt.md) — the master prompt: the seven
  principles, the target system, and the decision register. German; it is a
  planning artefact, not shipped documentation (§1).
- [CONTRIBUTING.md](../CONTRIBUTING.md) — the binding contract, and the check
  behind each paragraph.
- [Open questions](QUESTIONS.md) — what is unresolved right now. German, for
  the same reason.

## Sections

| Section | What lives there |
| --- | --- |
| [decisions/](decisions/) | One document per decision: what was chosen, why, and what the alternative was. Every direct dependency needs one (§4); so does every decision taken where the master prompt was silent. |
| [modules/](modules/) | One page per module: fields, prerequisites, declared ports, tests, pitfalls, a complete example. A module without a page breaks the build (§8). |
| planning/ | The master prompt and other coordination artefacts. German. |

## The shape of the system

atomos turns a short YAML file into a single Unified Kernel Image (`.efi`)
containing the kernel, the initramfs, the complete root filesystem, the command
line, and the OS metadata. UEFI boots that file directly. There is no GRUB, no
installation in the classical sense, and no package management on the running
system.

The root filesystem is a zstd-compressed squashfs held in RAM with a tmpfs
overlay on top, so the running system is stateless and the image is
replaceable. Persistent data lives on btrfs pools described in the YAML and
bound to real disks by the installer.

Everything above is elaborated in the master prompt; this page exists so that
nobody has to start there to find out where to look.
