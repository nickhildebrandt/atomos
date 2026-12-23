# 0025 — Each package checksummed, and an SPDX bill of materials

**Date:** 2026-10-07 · **Status:** superseded in part; accepted (Q-084); its
SPDX format superseded by [0046](0046-cyclonedx-only.md) · **Paragraphs:** §4,
§12, §13 · **Superseded in part by:** [0046](0046-cyclonedx-only.md)

## Context

§13 asks for every installed package in the record **with its version and
checksum**, and §12 for an SBOM for every artefact. The record listed each
package's name, version and architecture; no checksum, and no SBOM.

## Decision

**The checksum is the SHA-256 of the `.deb`, as Debian's signed `Packages`
index names it** — the only one anybody outside can check. The archive check
(Q-079, [decision 0024](0024-a-verifier-of-our-own.md)) already verifies each
suite's `InRelease`, which names every index by its hash; so each index is
fetched by that hash, held to it compressed and once unpacked, and read
([`atomos_engine::index`](../../crates/atomos-engine/src/index.rs)). What a
build needs of it — each package's name, version, architecture, checksum and
file — is kept in the step store under the index's hash, as atomos's own
derived output, so an index is fetched and unpacked once per change of the
archive and read in milliseconds after. Not apt's lists after the build
(nothing for `--fresh`, and two sources of truth), not `dpkg`'s per-file MD5
sums (checkable against nothing).

**The SBOM is SPDX 2.3, as JSON** — the ISO standard (ISO/IEC 5962), in line
with §12's orientation on ISO 27001 — made from the record, so the two cannot
disagree, and written beside it: `<image>.spdx.json`. Its namespace is named
after the image's own hash, so one image is one document; it differs between
two builds of the same image only in when it was made.

*Superseded in part, 2026-10-19: Debian's liblzma unpacks them, through the
`liblzma` crate, linked dynamically —
[decision 0039](0039-linked-against-debian.md). What follows is why xz, and
the choice as it was made.*

**`lzma-rust2` unpacks the indexes.** The security suite offers its index only
xz-compressed, so xz cannot be avoided. `lzma-rust2` is pure Rust — no second
build system for a C library — actively maintained, and in wide use (25 million
downloads, the decoder the `zip` ecosystem moved to); Apache-2.0, with no
dependency it requires. Only its decoder is built. *Alternatives:* `liblzma`,
the bindings to the C library, maintained and a C build; `lzma-rs` and `xz2`,
idle since 2023 and 2022. *To drop it:* the indexes it reads are one function's
input; a release that serves another form, or a decoder in the standard
library, takes its place there. Measured on the main suite's index, 9.6 MB
compressed: 0.43 s to unpack, against 0.25 s of CPU for the `xz` tool — paid
once per change of the archive, which is why what is read is kept.

## What it costs

Measured on the example gateway: a **cold** build fetches and reads nine indexes,
about a second, once for every new index. A **warm** build asks the archive for
its three release files over one kept connection, about a tenth of a second,
and reads what it kept of the indexes: 1.33 s before, 1.55 s now. Asking the
three at once on separate connections was measured and dropped: one of them
waited five seconds in the name lookup.

## What checks it

A small index in the archive's own form, compressed as it serves it: read when
it is exactly what its release file names, refused when the compressed or the
unpacked bytes are not, and read from the store the second time. The record
names a checksum where the index does and none where it does not. The SBOM is
held to its structure, its package URLs and its relationships, and read as
valid by `pyspdxtools`, SPDX's own tools, in the `mechanism` stage — which also
refuse a broken one. The acceptance test builds the gateway and requires every
installed package to carry its checksum and file, the SBOM beside the image to
say what the record says, and two builds to give the same document but for
when it was made.
