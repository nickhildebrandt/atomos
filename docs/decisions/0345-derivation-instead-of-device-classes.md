# 0345 -- What an image holds is derived, never a device class

**Date:** 2026-12-24 · **Status:** accepted 2026-12-12 by the owner
(voice, Q-344), recorded 2026-12-24 (pkiprofiles); amended 2026-12-20 by
the reconciliation (R-44: Ceph dropped from its example) · **Paragraphs:**
roadmap M18.1 · [Q-344](../QUESTIONS.md#settled) · companion of
[0344](0344-one-fixed-placement-for-every-service.md)

## Context

Distributions and fleet tools sort machines into classes -- server,
laptop, IoT device -- and give each class a package set. A class says
more than the machine needs and less than it does: a "server" gets what
every server might use, and a laptop that also serves a network gets
nothing of a server's protection. A class is a guess at the context; the
project's configuration states the context itself.

## Decision

The owner, 2026-12-12 (Q-344, the half on derivation): **what an image
contains is derived from the project's context, never from a device
class**, and is always minimal.

1. **The inputs are facts the project declares**: its roles, services,
   reachability, data and the risk analysis's findings over them.
2. **The image holds what follows from those facts and nothing else**: a
   server with one containerised web application gets k3s and no
   distributed storage; an image without a local pool gets no ZFS.
3. **"Laptop", "IoT" and "server" are explanatory words**, used to tell a
   person an example, never categories the build or the configuration
   knows: no field, type or rule of atomos is keyed on a class.
4. **Protection follows the same facts**: a rule applies because a
   machine listens, keeps data or admits logins, not because of what it is
   called.

## Consequences

- The composition model ([0264](0264-one-composition-model-for-everything-an-image-ships.md))
  and the risk analysis read facts, and a new kind of machine needs no new
  class, only the facts it has.
- Every component an image carries is traceable to the fact that brought
  it in, which is what a bill of materials and a review read.
- Combined with [0344](0344-one-fixed-placement-for-every-service.md): a
  fact decides whether a service is there, and its placement where.

## Alternatives not taken

- **Device classes with overrides**: the class is still the default, and
  its excess the default too; refused by the owner.
