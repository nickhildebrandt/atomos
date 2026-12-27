# 0046 -- CycloneDX, and nothing else

**Date:** 2026-12-05 · **Status:** amended; accepted; the image's bill of
materials built 2026-12-06 · **Paragraphs:** §13 · [round
16](../planning/round-16.md#security) · **Supersedes in part:**
[0025](0025-each-package-checksummed-and-an-sbom.md) (its SPDX format) ·
**Amended by:** [0075](0075-the-vulnerability-scan.md);
[0119](0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md);
[0281](0281-what-software-s-suppliers-and-tools-say-about-it.md) (2026-12-22:
its serial covers the documents the bill references; SARIF added as a
findings format, not a bill)

## Context

[0025](0025-each-package-checksummed-and-an-sbom.md) writes an SPDX 2.3 bill
of materials beside every image. Round 16 adds `atomos scan`, whose findings
are exchanged as CycloneDX with VEX for acknowledged vulnerabilities, and an
SBOM of atomos itself and of every container image a project carries. Two
formats would be two ways to say one thing.

## Decision

- **CycloneDX is the only bill-of-materials format** atomos writes: the
  image's, atomos's own, each container image's, and the scan's report with
  its VEX statements. SPDX is dropped entirely, with no option to keep it.
- What 0025 checks stays: every package held to the checksum in the
  archive's signed index.

## Consequences

- The SPDX writer, its tests and the `pyspdxtools` oracle are gone. The
  image's bill of materials is CycloneDX 1.7, `<image>.cdx.json`, held by a
  unit test to CycloneDX's own JSON schema, vendored with its checksums --
  since 2026-12-20 in `crates/atomos-cyclonedx/data/`, read by atomos's own
  checker ([decision
  0119](0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md)) -- so
  no tool outside the build is needed to check it and no oracle is skipped
  where one is missing.
- The serial number is a UUID (RFC 9562, version 8) made from the image's
  hash: the same image is the same document, as 0025 had it for SPDX's
  namespace.
- Downstream tools that wanted SPDX convert; none of atomos's do.

## The dependency: `jsonschema`

**Replaced 2026-12-20** by `atomos-cyclonedx`, a checker of exactly the
keywords CycloneDX's schema uses, held to CycloneDX's own valid and invalid
examples ([decision
0119](0119-cyclonedx-held-to-its-schema-by-atomos-s-own-checker.md)); the
paragraph below is the record of why it was taken.

A test-only dependency of `atomos-engine` (§4): it holds the bill of materials
to CycloneDX's own schema, a draft-07 JSON Schema of four files.
- **Why this one:** `jsonschema` is the widely used Rust validator. It covers
  every draft and its formats, and is maintained.
- **Configuration:** built without its default features, so it fetches nothing:
  no HTTP, no files, no TLS. A retriever of the test's own hands it the vendored
  files and refuses any other name.
- **The alternative weighed:** `boon`. It brought more crates and a second
  `base64`, which §4's rule against two versions of one crate refuses.
- **What it took:** proptest moved to 1.12, which shares `getrandom` 0.4 with it.
- **What dropping it would cost:** one test, and a validator of our own for a
  schema of 6,000 lines. That would be the "half-fitting" code §4 warns of.

## Amendment (2026-12-26, block securityattach): the serial covers the documents the bill refers to

Decision 0281 amended "the same image gives the same document" to "the same
image and the same referenced documents give the same document" (its R7 and
R9). As built (roadmap M4.105): a bill refers from each copy the
configuration makes to the documents its supplier attached, by their
SHA-256, and its serial number is the version-8 UUID of the image's hash
where it refers to none -- unchanged -- and else of the SHA-256 of the
image's hash and each digest, in order, a line each. Another document
attached is another bill.

