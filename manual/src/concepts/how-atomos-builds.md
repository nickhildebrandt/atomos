---
type: overview
---

# How atomos builds

What happens when atomos builds an image: Debian's packages underneath, what is not free in an image and why it is there, what a build delivers and the keys it signs with, a build again from its record, the cache that spares the next build its work, how a build fetches what it takes and how an image is scanned for vulnerabilities.

| Page | What it explains |
| --- | --- |
| [Debian underneath](debian-underneath.md) | Debian's packages, and why a finished machine has no package tooling |
| [What is not free in an image](what-is-not-free.md) | the microcode, firmware and codecs atomos cannot ship as free software, which every image carries where its hardware needs them |
| [What a build delivers](what-a-build-delivers.md) | a build's route, its summary and the files it writes |
| [The keys of a build](the-keys-of-a-build.md) | the keys a build reads, signs with and makes |
| [Building from a record](building-from-a-record.md) | what a build record holds, and how an image is built again from it |
| [The build cache](the-build-cache.md) | what a build keeps, so that the next build does not do it again |
| [How a build fetches](how-a-build-fetches.md) | how a build takes packages, indexes and sources, and checks each |
| [The vulnerability scan](the-vulnerability-scan.md) | the bill of materials, and how `atomos scan` judges an image by it |
