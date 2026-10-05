# The manifest

A build writes a record of itself beside the image, named after it:
`gw.efi.manifest.json` beside `gw.efi`. Two images in one directory are two
records.

§13 is why it exists. The same configuration a week later is a different image —
packages come from Debian's archive, on Debian's schedule — so an image cannot be
rebuilt bit for bit. It has to be **explainable** instead, and this is what
explains it.

## What it says

| Field | |
| --- | --- |
| `manifest` | Which shape of record this is: raised when a field changes meaning or goes, not when one is added |
| `atomos` | The version that built it |
| `configuration` | The configuration's `name` |
| `built` | When the build finished, RFC 3339 in UTC |
| `image` | The file's size and SHA-256 — what says that this record is about that file |
| `base` | `debian:stable-slim`, the digest its manifest was served under, and the release `stable` meant |
| `archive` | What the archive packages came from was asked, whether this build got an answer, the state it was in, and — when the answer was an earlier one — when that was ([Q-079](../QUESTIONS.md)). `null` for a build that installs nothing, and for every build until the archive check is active ([Q-083](../QUESTIONS.md)) |
| `variables` | Every variable the configuration was rendered with: its name, where its value came from — a literal, a path, or the command with its arguments — and the value. An input like a package version, and the one way to tell later what a command answered on the day ([§15.7](../../CONTRIBUTING.md)) |
| `steps` | Every step of the plan in order: the module, what it did, its whole key, and whether its result came from the cache |
| `packages` | Every package `dpkg` lists as installed, by name, with its version and architecture |
| `warnings` | What the build had to tell a person about the image — the same lines it printed about what is not built yet, the archive's answer and what was not checked (§6a). Not that the cache could not keep a step's result: that is about the machine the build ran on, and the image is the same either way |

The packages are read from the image, not from the configuration: what was
asked for is a list of names, and what is installed is those and everything they
depend on, at the versions the archive had that day.

## What it does not say yet

**A checksum for each package**, which §13 asks for, and **the SBOM** it also
names. Where a package's checksum comes from is not obvious in a build that
keeps Debian's index files out of the image and, with the package cache, out of
the tree altogether — so it is a question rather than a guess
([Q-084](../QUESTIONS.md)).

## Related

- [The cache](cache.md) — the keys the steps are recorded with
- [The base image](base-image.md) — the digest
