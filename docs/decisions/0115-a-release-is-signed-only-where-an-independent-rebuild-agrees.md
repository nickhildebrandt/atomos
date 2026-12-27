# 0115 -- A release is built once and signed as the build stage 3 tested

**Date:** 2026-12-18 · **Status:** superseded in part 2026-12-24 by the
owner (voice, 00:10, D-20261224-0010): a release is built once, and the
second, independent build as a condition of the signature is struck;
amended 2026-12-26 within it (the hosts' roles, the signer's own program
and the transport; below); amended 2026-12-23 by 0300; accepted 2026-12-18: the release build on a
virtual machine of its own and the test laptop freed for hardware tests by
the owner's voice (a new Azure VM for the releases, its price approved,
and the laptop the builder's to use on its own); the independent rebuild
as a condition of the signature was the builder's choice within it, never
the owner's; not yet in the pipeline (M2.14) · **Amends:**
[0059](0059-the-test-strategy.md)'s "the test laptop makes the releases" ·
**Paragraphs:** §5, §9, §10 · [the release](../releases.md) · **Amended
by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: the rule covers
every atomos version, the base included; signed autonomously once every
test and analysis is green) · **Superseded in part by:** the owner's word
of 2026-12-24 00:10 (D-20261224-0010)

> **Amended 2026-12-26** (the block releasedeploy, roadmap M2.14; within
> the owner's decisions D-20261223-0229, D-20261223-0652-2 and
> D-20261224-0010; archreview-r22 R22-12, r23 R23-3/R23-4, r30 R30-10):
>
> - **Roles, not hosts.** Where this record names `atomos-build4`, the
>   router VM or the test laptop, read the roles: the **publishing
>   builder**, which runs stage 3 and builds the one release (`cargo xtask
>   setup --for release-build`; `atomos-build4` until 2027-02-28); the
>   **signer's host**, which builds nothing, runs nothing of the CI's
>   driver and keeps the key -- no setup is for it: the owner lays the
>   rows that name `release-sign` there, its two programs, the signer and
>   the transport, built on the publishing builder and copied (the
>   coordinator, 2026-12-27); the machine is the owner's to name; and the
>   **publisher**, which serves the release (`release-publish`, named, no
>   row yet, roadmap M2.27). A role moves to another host by binding it
>   there and one line of the signer's host's configuration. The router VM's rebuild is struck
>   (2026-12-24); the test laptop signs no release (2026-12-23).
> - **§2, who starts the exchange.** The signer's host fetches and sends
>   back, as §2 said, and nothing reaches it: its transport, a small
>   program of its own (`atomos-release-transport`, its closure a golden
>   list) run as an account of its own without the key, starts every
>   connection -- every 5 minutes
>   it takes the publishing builder's request by SFTP from an outbox to
>   which sshd holds it (`internal-sftp`, no shell), and it returns the
>   answer once the signer wrote it. The lane on the builder never waits:
>   it asks, and a later run takes and checks the answer, or withdraws a
>   request unanswered within the hour. What leaves the signer is the
>   answer alone.
> - **§2 and §5, the signer and the key.** The signer is a program of its
>   own, `atomos-release-signer`, the one process that opens the key; the
>   CI's driver, the project's widest tool, never does. The key is the
>   file the owner keeps (D-20261223-0652-2), Q-410's composite of
>   ML-DSA-87 and ECDSA P-384 as its 32-byte seed, at one path on the
>   signer's host, root's alone, loaded by the service manager for the
>   signer's unit alone (`LoadCredential=`), refused where it is not root's
>   or others may read it; it is never sealed to a PCR's value. The signer
>   takes one typed request (`sign-release`; the release index's are the
>   next), and a request it took before a stop it takes up again itself. The signer signs in process,
>   `SHA256SUMS` under `atomos/release-sums/v1` and `CHECKS.txt` under
>   `atomos/release-checks/v1` (decision 0353), each as `<file>.sig`; the
>   Ed25519 and ML-DSA-87 halves sealed to the laptop's TPM stay its test
>   key until 2026-12-31. No agent's account runs on the signer's host or
>   holds a key to it, so that the signer's program is the one process there
>   that opens the key's file.
> - **The owner's key step waits for the gate's signed tier verdict**
>   (D-20261223-0229; the coordinator's ruling of 2026-12-27): the signer's
>   unit does not start until the verdict's public key is placed beside
>   the release key (`/etc/atomos/release-verdict-key.pem`), and the owner
>   makes the key and places that file only once the signer checks the
>   verdict -- signed by the gate's host over the tree's digest -- with the
>   version, the revocation list and a rate limit (the block
>   releaseverdict; docs/releases.md, "The owner's key step").
> - **What stays open:** those conditions of decision 0300 point 8 -- the
>   test host's signed tier verdict, the rate limit, the revocation list,
>   each recipe bump traced to its feed item -- have no input yet (roadmap
>   M2.14's remainder, the block releaseverdict); log before sign and the module
>   certificate are M24.11's; the check of a published release's
>   signatures by a user is atomos's own verifier's, not built yet.

> **Superseded in part 2026-12-24** (the owner, voice, 00:10, in a call
> with QA; D-20261224-0010). His words: "Ja, doppelter Bau streichen, auf
> alle Faelle. Sowas machen wir nicht mehr. Generell." ("Yes, strike the
> double build, by all means. We don't do that any more. In general.")
>
> - **What falls:** the condition this record's first title named -- a
>   second build of the release, made anew by another machine in another
>   trust domain, agreeing byte for byte with the first, before the key
>   signs -- with the router VM's rebuild, the signer's comparison of two
>   lists, the second statement, and the reading of 0300 that rebuilt the
>   whole base a second time. That second build was the builder's own
>   choice, made within the owner's decision of 2026-12-18 (which moved
>   the release build to a virtual machine of its own and freed the
>   laptop), never the owner's: this record's Status said so from the
>   first day.
> - **What the signature says now:** the files it covers are the one build
>   of the commit -- the release VM's package of the programs a named
>   stage-3 run built and tested, compiling nothing -- and the signer has
>   checked that build's statement against the commit and its list.
>   No second build is a condition of it.
> - **What falls away, said plainly:** a release build machine that was
>   changed or corrupted would now be signed whenever its own statement is
>   consistent; the signature attests what one machine built and stage 3
>   tested, and that machine is the build environment the owner keeps
>   clean (D-20261224-0010).
> - **What stays:** builds are bit for bit repeatable. atomos's
>   repeatability test is the release tier's package check
>   (`ci/package-check.sh`): a second package of the same commit, made in
>   a second checkout on the same machine and compared byte for byte (the
>   coordinator's ruling of 2026-12-24 09:30, with ruling 1 of 02:25 on a
>   same-machine repeat); beyond it no build runs for a comparison's sake
>   (06:15). A comparison of the release's bytes with a build CI made of
>   the same commit for its own tests is **not built**: `cargo xtask
>   release compare`, its tool, with `diffoscope` for a difference, takes
>   two directories of a list and a statement each, no CI build writes
>   them, and it has no job until one does (for the base, the block
>   03-baseci). It is no condition of the signature. `release build
>   --environment changed`, a rebuild in surroundings changed on purpose
>   (Q-328, roadmap M2.8), stays callable and is run by no job. The
>   signer's seam, its unit, and `CHECKS.txt`, now written from the one
>   build's statement.
> - **Built 2026-12-24** (the block onebuildrecord): `cargo xtask release
>   request <revision> <build> <exchange>` takes one build; the router VM's
>   rebuild unit and timer, the evidence unit and their two scheduled jobs
>   are removed, and with them the provenance rules that asked for a
>   statement from a second host and for one package and one rebuild;
>   the lane, which reads the repository, holds the statement's version
>   and lock list to the ones the commit makes;
>   `release build --environment changed` and `release compare` stay,
>   run by no job ([the CI](../ci.md#a-release-built-once-and-signed-as-tested)).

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
> the base included: every component atomos builds from its official
> release, not only the release's programs and package. **Signing is
> autonomous** (02:29): the release key signs in the trusted build
> environment without a person once every test and analysis is green, for
> every version, a new series or a new major included, with no owner
> statement. The release key is a file whose security the owner looks
> after, with no hardware token, no security module and no purchase (the
> owner, 06:52). The plan (0300, point 8): the signer is a host that builds
> nothing; it holds that key, signs only through its policy gate (0300,
> point 8) and logs each signature before it leaves (roadmap M24.11); it
> also issues each release's ephemeral module certificate and signs the
> release's tested modules ([0054](0054-zfs-the-one-filesystem.md) as
> amended, M24.14). The test laptop as signer is superseded (it leaves on
> 2026-12-31). *(Rewritten 2026-12-24 where the owner's word of that day
> struck it: this amendment had a second builder rebuild the whole base
> line, the signature wait until the two builds agreed, the signer sign
> the modules both had compared, the two builds run on different host
> distributions, and a rented second machine take the router VM's place
> after 2027-02-28.)*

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

*2026-12-24:* the owner struck the second build (D-20261224-0010). The
risk named above is met by the one build environment he keeps clean, not
by a second machine; the equality of two builds stays a test of
repeatability on one machine.

## Decision

**A release is built once and signed as the build stage 3 tested**
(amended 2026-12-24, D-20261224-0010; its first form demanded the same
bytes from two independent builds).

1. **One build** (amended 2026-12-24). `atomos-build4` builds the release
   (the programs, the package, the bill of materials, the provenance) and
   runs stage 3's checks: it packages the programs a green stage-3 run
   built and tested, compiling nothing. *(Until 2026-12-24 the router VM,
   a machine on the owner's own hardware outside the Azure subscription,
   rebuilt the release's programs and package from the same commit; that
   rebuild is struck.)*
2. **The signer checks, itself** (amended 2026-12-24). The test laptop
   keeps the release key, sealed to its TPM as before (a test key since
   2026-12-23, above), and signs and does nothing else of the release: it
   fetches the build's `SHA256SUMS` and statement, checks the statement
   against the commit and the list -- the commit, the reference
   surroundings, the stage-3 run, exactly the listed artefacts -- and
   signs only where that holds. It sends back the two signatures of each
   signed file.
3. **A build that does not attest its commit stops the release** (amended
   2026-12-24). Nothing is signed or published, and the refusal says why.
   *(The first form stopped a release on any difference between two
   builds; a difference between two builds of one commit is now a finding
   of the repeatability test, point 6.)*
4. **`CHECKS.txt` names the build** (amended 2026-12-24): the commit, the
   version, the build and the stage-3 run that tested it, its statement by
   its SHA-256, and every artefact, so that a user sees what the signature
   attests.
5. **The key never moves.** No private half of the release key is on a
   build VM, in Azure or anywhere else than the laptop's TPM (as superseded
   in part on 2026-12-23, above).
6. **Builds stay repeatable** (added 2026-12-24, D-20261224-0010: builds
   stay bit for bit repeatable). The repeatability test is the release
   tier's package check: a second package of the same commit, made in a
   second checkout on the same machine, the same bytes as the first (the
   coordinator, 09:30); a difference is a finding to be fixed in a block
   of its own. No other build runs for a comparison's sake (06:15). The
   comparison of the release's bytes with a build CI made of the same
   commit for its own tests is not built: `cargo xtask release compare`
   is its tool, and no job runs it until a CI build writes the list and
   statement it takes (03-baseci for the base). None of it is a condition
   of the signature.

## Consequences

- The release costs one build, the one stage 3 makes for its own tests;
  no machine builds anything for the release beyond packaging what stage
  3 tested (amended 2026-12-24).
- What the signature guards against is a lane's mistake -- a statement of
  another commit, of untested programs, of other artefacts -- not a
  release build machine that is itself changed: that machine is the build
  environment the owner keeps clean (D-20261224-0010).
- Measured 2026-12-18, when a second machine still rebuilt the release
  (history): the release programs of `d6f42adc` built anew on the router
  VM's 6 cores in 8 min 15 s, at most 4.8 GB of memory in use, 705 MB of
  target; and the package of `d6f42adc` built on the router VM (a
  checkout in its user's home) and on `atomos-build3` (a checkout under
  `/srv/work`) was the same bytes, SHA-256
  `708dae02cd325ac1cb07a6ecfbe6af38616a74af1e493e8632ffc61da7b6a454`:
  evidence that the builds are repeatable across machines and paths.
- The test laptop is freed for hardware tests once the release lane runs
  on `atomos-build4` (M2.14); until then it makes the releases as before.

## Built

*2026-12-22 (roadmap M2.14, M2.8, M2.10):* the signer, the build and the
comparison are in the repository, as `cargo xtask release`
([the CI](../ci.md#a-release-built-once-and-signed-as-tested)); not yet
deployed, and no release signed while the release set is no root of the
epoch generator. *2026-12-24:* brought to the one build (above). Settled
in building it, as amended on 2026-12-24:

- **A nightly is named for its commit's day** (UTC), never for the day it
  was built: a build on either side of midnight makes the same release.
- **What the key covers beyond the list** (the coordinator's ruling of
  2026-12-22, within the owner's decision of 2026-12-18 that the key
  signs `SHA256SUMS` and `CHECKS.txt`). The signed `SHA256SUMS` is the
  list the one build wrote; the build's statement is no line of it and is
  checked by the signer instead -- the commit, the version (a name as
  files are named), the lock list's SHA-256 (a digest), the builder a
  host's name, exactly the listed artefacts, the reference
  surroundings and the stage-3 run that tested what was packaged. The
  lane, which reads the repository where the seam reads none, holds the
  version and the lock list's SHA-256 to the ones the commit makes: the
  workspace's version at the commit, a nightly of the commit's day, and
  the SHA-256 of the commit's `Cargo.lock`. The
  signer writes `CHECKS.txt` itself, deterministically, from the verified
  statement and the list and nothing else: the commit and version, the
  build, the stage-3 run that tested exactly these bytes, the statement by
  its file's name (`provenance.<host>.json`) and SHA-256, and the
  artefacts with their sums. It signs `CHECKS.txt` with `SHA256SUMS`, each
  with both halves; the statement is published beside them unsigned,
  covered through the sum `CHECKS.txt` names. Where anything in the
  statement is wrong or missing, nothing is written and nothing signed;
  the lane writes `CHECKS.txt` again from the same inputs and takes no
  answer that differs. The statement is the lane's own words: the seam
  guards against a lane's mistake, not against a lane's operator.
- **diffoscope runs where `release compare` is run** (§3, point 6;
  the coordinator's ruling of 2026-12-22): `release compare --evidence`
  keeps its report on the first artefact two builds of one commit made
  differently, bounded in time and size, never on the laptop and never
  where the key is; a build whose refusal is kept stays out of its
  builder's rotation until the report is there. No job runs it: not
  built until a CI build writes what it compares.
- **What the rebuild varies** (Q-328, roadmap M2.8): the mask its checkout
  is made under, half the cores, the home, the user's name and the paths.
  Zone and locale are not varied: `ci/release-package.sh` fixes them, and
  the mask of what it writes, itself.
