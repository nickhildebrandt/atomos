# 0115 -- A release is signed only where an independent rebuild agrees

**Date:** 2026-12-18 · **Status:** amended; accepted 2026-12-18: the release
build
on a virtual machine of its own and the test laptop freed for hardware
tests by the owner's voice (a new Azure VM for the releases, its price
approved, and the laptop the builder's to use on its own); the independent
rebuild as a condition of the signature the builder's, within it; not yet
in the pipeline (M2.14) · **Amends:** [0059](0059-the-test-strategy.md)'s
"the test laptop makes the releases" · **Paragraphs:** §5, §9, §10 ·
[the release](../releases.md) · **Amended by:**
[0300](0300-the-exit-from-debian.md) (2026-12-23: the whole base rebuilt by
the second builder; signed autonomously once green and equal)

> **Superseded in part 2026-12-23** (Nick, voice, 02:29 and 06:52;
> D-20261223-0229, D-20261223-0652-2): the release key is a file whose
> security the owner looks after, and it signs every version, fix or large,
> by itself once all tests and analyses are green -- no hardware token, no
> security module, no button press. The key sealed to the test laptop's
> TPM stays a test key, for tests only and signing no release, until
> 2026-12-31 (D-20261222-2202); where this record has it sign releases
> (points 2 and 5), that is interim until the blocks releasedeploy and
> releasesigner amend it.

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06, 02:29). The rule covers every atomos version,
> the base included: the second builder rebuilds the whole base line from
> the same commit and the same pinned sources -- every component atomos
> builds from its official release, not only the release's programs and
> package -- and a patch version of the base is signed only on equality,
> like any release. **Signing is autonomous** (02:29): the release key
> signs in the trusted build environment without a person once
> the two builds agree and every test and analysis is green, for every
> version, a new series or a new major included, with no owner statement.
> The release key is a file whose security the owner looks after, with no
> hardware token, no security module and no purchase (the owner, 06:52).
> The plan (0300, point 8): the signer is a host that builds nothing; it holds
> that key, signs only through its policy gate (0300, point 8) and
> logs each signature before it leaves (roadmap M24.11); it also issues
> each release's ephemeral module certificate and signs the compared
> modules ([0054](0054-zfs-the-one-filesystem.md) as amended, M24.14).
> The test laptop as signer is superseded (it leaves on 2026-12-31). The
> plan: the two builders run on different host distributions; after 2027-02-28 the
> second builder is a rented machine off the owner's network (M24.12).

> **Amended 2026-12-25** (M0.129 fix round 1, the review's pair 10): the
> list `SHA256SUMS` this record names (point 2 and what the key covers,
> below; the builder's choice within the owner's frame of 2026-12-18,
> built 2026-12-22 by the block compareandsign) is superseded by
> `SHA512SUMS` of the owner's cryptography standard (F46, voice,
> 2026-12-13; Q-410; `policy::SignedDigest`), an owner's decision over a
> lane's. The code still writes `SHA256SUMS`; roadmap M2.12 is the row
> that brings it, and the signed list, to `SHA512SUMS`.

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

## Built

*2026-12-22 (roadmap M2.14, M2.8, M2.10):* the comparison, the signer and
the builders' job are in the repository, as `cargo xtask release`
([the CI](../ci.md#a-release-signed-only-where-an-independent-rebuild-agrees));
not yet deployed, and no release signed while the release set is no root
of the epoch generator. Settled in building it:

- **A nightly is named for its commit's day** (UTC), never for the day it
  was built: two builders on either side of midnight make the same
  release.
- **What the key covers beyond the agreed list** (the coordinator's ruling
  of 2026-12-22, within the owner's decision of 2026-12-18 that the key
  signs `SHA256SUMS` and `CHECKS.txt`). The signed `SHA256SUMS` is the
  list both builders wrote, so it covers only what both made; each
  builder's statement is written per builder, differs by design, and is
  checked by the signer -- the commit, the version, the lock list, two
  builders each a host's name, exactly the agreed artefacts, and one
  package of the programs a named stage-3 run tested, in the reference
  surroundings, and one rebuild in the changed surroundings naming no
  run -- not compared. The signer writes `CHECKS.txt` itself,
  deterministically, from the two verified statements and the agreed
  list and nothing else: the commit and version, both builders, the
  stage-3 run that tested exactly these bytes, each statement by its
  file's name (`provenance.<host>.json`) and SHA-256, and the agreed
  artefacts with their sums. It signs `CHECKS.txt` with `SHA256SUMS`,
  each with both halves; the statements are published beside them
  unsigned, covered through the sums `CHECKS.txt` names. Where anything
  in the statements disagrees or is missing, nothing is written and
  nothing signed; the lane writes `CHECKS.txt` again from the same inputs
  and takes no answer that differs. The statements are the lanes' own
  words: the seam guards against a lane's mistake, not against a lane's
  operator.
- **diffoscope runs on the release VM** (§3; the coordinator's ruling of
  2026-12-22). On a refusal, the release VM's own unit fetches the one
  named artefact of the rebuild and keeps `diffoscope`'s report beside its
  build, bounded in time, size and memory; the refused build stays out of
  its rotation until the report is there. Never on the laptop, never where
  the key is.
- **What the rebuild varies** (Q-328, roadmap M2.8): the mask its checkout
  is made under, half the cores, the home, the user's name and the paths.
  Zone and locale are not varied: `ci/release-package.sh` fixes them, and
  the mask of what it writes, itself.
