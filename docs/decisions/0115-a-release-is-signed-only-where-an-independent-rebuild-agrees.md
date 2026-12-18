# 0115 -- A release is signed only where an independent rebuild agrees

**Date:** 2026-12-18 · **Status:** accepted 2026-12-18: the release build
on a virtual machine of its own and the test laptop freed for hardware
tests by the owner's voice (a new Azure VM for the releases, its price
approved, and the laptop the builder's to use on its own); the independent
rebuild as a condition of the signature the builder's, within it; not yet
in the pipeline (M2.14) · **Amends:** [0059](0059-the-test-strategy.md)'s
"the test laptop makes the releases" · **Paragraphs:** §5, §9, §10 ·
[the release](../releases.md)

## Context

Stage 3 made every release on the test laptop: it built the release's
programs and package, checked them, and signed the list of sums with the
release key, whose two private halves are sealed to the laptop's TPM. The
laptop is needed for what only real hardware shows -- suspend, battery,
idle power, the GPU, the dock -- and the release build moves to a build
virtual machine of its own, `atomos-build4`, a Spot VM in the project's
Azure subscription.

A virtual machine of a shared cloud is a machine the project does not hold
alone: the subscription's administrators, the provider and the endpoint
sensor the organisation runs on it can each read and change what is
written there. If the signing host signed whatever the build VM handed it,
the signature would say no more than "build4 said so": a build VM changed
or merely corrupted would be signed, and the provenance would not catch
it, as the same machine writes it.

The project already demands reproducible releases: the same commit and
lock list give the same bytes on any machine (M2.8, M2.10), every time in
them `SOURCE_DATE_EPOCH`, no path or account of the builder in them, and
the release step compares its package with a second one from a second
checkout. That equality is checked on one machine. Checked across two
machines that do not share an operator, it is a check of the builder.

## Decision

**A release is signed only where two independent builders made the same
bytes.**

1. **Two builders, two trust domains.** `atomos-build4` builds the release
   (the programs, the package, the bill of materials, the provenance) and
   runs stage 3's checks. The router VM, a machine on the owner's own
   hardware outside the Azure subscription, rebuilds the release's
   programs and package from the same commit and lock list, in a checkout
   and target directory of its own, compiling everything anew.
2. **The signer compares, itself.** The test laptop keeps the release key,
   sealed to its TPM as before, and signs and does nothing else of the
   release: it fetches `SHA256SUMS` from each builder, compares the two
   byte for byte, checks the provenance against the commit, and signs only
   on equality. It sends back the two signatures.
3. **A mismatch stops the release.** Nothing is signed or published; both
   builders' trees are kept as evidence, and the first difference, as
   `diffoscope` reports it, is a finding to be fixed in a block of its own.
   An artefact that is not reproduced is never signed and never published,
   not even beside the reproduced ones.
4. **`CHECKS.txt` names both builders** and the commit each built, so that
   a user sees what the signature attests. Where the second builder cannot
   be outside the subscription, `CHECKS.txt` says that the rebuild guards
   against a corrupted build and not against a compromised subscription.
5. **The key never moves.** No private half of the release key is on a
   build VM, in Azure or anywhere else than the laptop's TPM.

## Consequences

- The router VM carries the rebuild: measured 2026-12-18 on its 6 cores,
  the release programs of `d6f42adc` built anew in 8 min 15 s, at most
  4.8 GB of memory in use, 705 MB of target; its fuzzing and mutation
  loops run at nice 10 and yield to it.
- Measured the same day: the package of `d6f42adc` built on the router VM
  (a checkout in its user's home) and on `atomos-build3`
  (a checkout under `/srv/work`), two trust domains and two checkout paths,
  is the same bytes, SHA-256
  `708dae02cd325ac1cb07a6ecfbe6af38616a74af1e493e8632ffc61da7b6a454`.
- A release costs one more build of its programs, on a machine that exists
  already; no new machine and no new key.
- A compromise of one builder alone yields no signature. Both builders
  together, or the laptop, still can; the laptop signs nothing it has not
  compared, and holds nothing else of the release.
- The test laptop is freed for hardware tests once the release lane runs
  on `atomos-build4` (M2.14); until then it makes the releases as before.
