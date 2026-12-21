---
type: overview
---

# How atomos builds

What happens when atomos builds an image: Debian's packages underneath, the one consent the hardware may need, the cache that spares the next build its work and how a build fetches what it takes.

| Page | What it explains |
| --- | --- |
| [Debian underneath](debian-underneath.md) | Debian's packages, and why a finished machine has no package tooling |
| [What is not free: one consent](what-is-not-free.md) | the firmware atomos cannot ship as free software, and the consent it asks |
| [The build cache](the-build-cache.md) | what a build keeps, so that the next build does not do it again |
| [How a build fetches](how-a-build-fetches.md) | how a build takes packages, indexes and sources, and checks each |
