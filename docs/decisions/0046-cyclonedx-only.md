# 0046 -- CycloneDX, and nothing else

**Date:** 2026-12-05 · **Status:** accepted, not built ·
**Paragraphs:** §13 · [round 16](../planning/round-16.md#security);
supersedes the format of [0025](0025-each-package-checksummed-and-an-sbom.md)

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

- The SPDX writer and its tests go when the CycloneDX writer replaces them.
- Downstream tools that wanted SPDX convert; none of atomos's do.
