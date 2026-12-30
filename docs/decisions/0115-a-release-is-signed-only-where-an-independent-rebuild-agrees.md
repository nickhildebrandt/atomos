# 0115 -- A release is built once and signed as the build stage 3 tested

**Date:** 2026-12-18 · **Status:** superseded in part 2026-12-24 by the
owner (voice, 00:10, D-20261224-0010): a release is built once, and the
second, independent build as a condition of the signature is struck;
amended 2026-12-30 by the owner's words D-20261227-1526-9 and
D-20261229-1147-8 (every version signed by the owner himself, by a
command at his own computer; the signing service and its request path
gone; the block ownersigns); amended 2026-12-28 by the owner's word D-20261227-1526-9 (his one key, on
ordinary web space, no machine that fetches requests); amended 2026-12-23
by 0300; accepted 2026-12-18: the release build on a
virtual machine of its own and the test laptop freed for hardware tests by
the owner's voice (a new Azure VM for the releases, its price approved,
and the laptop the builder's to use on its own); the independent rebuild
as a condition of the signature was the builder's choice within it, never
the owner's; not yet in the pipeline (M2.14) · **Amends:**
[0059](0059-the-test-strategy.md)'s "the test laptop makes the releases" ·
**Paragraphs:** §5, §9, §10 · [the release](../releases.md) · **Amended
by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: the rule covers
every atomos version, the base included; signed autonomously once every
test and analysis is green -- *superseded 2026-12-30 by
D-20261229-1147-8: signed by the owner himself*); the owner's word of 2026-12-27 15:26
(D-20261227-1526-9: his one key, ordinary web space, no machine that
fetches requests; built 2026-12-28); the owner's word of 2026-12-29
11:42 (D-20261229-1147-8: every version signed by the owner himself;
built 2026-12-30) · **Superseded in part by:** the
owner's word of 2026-12-24 00:10 (D-20261224-0010); the owner's word of
2026-12-29 11:42 (D-20261229-1147-8), which supersedes D-20261223-0229

> **Amended 2026-12-30** (block ownersigns; D-20261227-1526-9,
> D-20261229-1147-8). The owner, 2026-12-29 11:42 (D-20261229-1147-8,
> superseding D-20261223-0229 and answering the open question rl-1
> below): a new version is signed by the owner himself with the release
> key, a backup key at most; no small signing computer, nothing
> automatic. The coordinator's one text of 2026-12-29 13:20: the owner
> signs each version himself, by a command at his own machine; the
> signing service and its request path go.
>
> - **Who signs, and where:** the owner, as his own account (never root:
>   run as root the command refuses), on his own computer, by one
>   command he starts: `atomos-release-signer sign <request> <key-file>`
>   ([releases](../releases.md#signing-a-release)). It ends once it has
>   answered; nothing waits for a request and nothing starts it. Nothing
>   signs without him.
> - **The key:** the file he names, on his own computer or a medium he
>   keeps, holding the 32-byte seed of Q-410's composite
>   ([0353](0353-the-composite-signature-s-forms.md)), read by
>   atomos-secret's one reader of a key of a fixed length: opened without
>   following a link and judged on the open descriptor -- a regular file,
>   owned by the account that runs the command, no permission bit for
>   group or others, exactly 32 bytes -- and held only while it signs. It
>   never enters the repository, the CI, a build VM or a cache. "A backup
>   key at most" is read in these texts as an offline copy of that one
>   file (the registrar's reading, decisions-r3 R3-4 (3), not put to the
>   owner); the successor (D-20261227-1936-5) stays the only second key
>   and signs no update. Under either reading nothing makes or trusts a
>   second signing key.
> - **What the command checks:** the build's statement against the
>   commit and its list, as before, and that the request's claims -- the
>   table the release VM's build wrote from the records of the stage-3
>   run it packages, recorded by the statement by its SHA-256 and carried
>   by the lane into the request, of the run the statement names -- hold
>   the screen lock's claims
>   `desktop:lock/idle`, `desktop:lock/lid`, `desktop:lock/super-l` and
>   `desktop:lock/held-until-unlock` with the verdict `ok`, since the
>   screen lock is built before a release (D-20261229-1348-3 as amended by
>   D-20261230-0009; decisions-r16 R16-1; roadmap M22.11); it refuses,
>   naming the claims' SHA-256 where they are not the recorded file, the
>   other run, or each claim missing or not held, otherwise: claims
>   written by hand are never taken. It reads the request only where it
>   and the directory that holds it are the owner's account's and no
>   other's to write, and shows him the commit, the run and each artefact
>   by its SHA-256 before the key is opened. Nothing else is held by it:
>   builds, the release pointer and test images go on. Until the lock's
>   claims are answered under these ids (06-lockclient1, 07-lockclient
>   and the block that locks on idle) every request is refused. The gate
>   host's signed verdict over exactly these digests, the revocation list
>   and the version rule (03-releaseverdict) and the log leaf appended
>   before the signature leaves (03-releasesigner) are checked by the same
>   command once those blocks land; until then it checks the statement
>   and the lock's claims it records alone, as these pages say. There is no rate limit: a
>   limit guards a signer nobody watches, and with a person at the key it
>   has no object.
> - **The answer:** written beside the request as `answer/`, made whole
>   as `answer.part/` and moved into place; a part a stopped run left is
>   removed by the next run, and an `answer/` already there is refused,
>   nothing written. A refusal writes nothing and says why on the
>   terminal. The owner copies the request from the publishing builder's
>   outbox and the answer back into it; the lane checks the answer and
>   lays the signed release out, as the amendment of 2026-12-28 below has
>   it.
> - **What this amendment withdraws:** the signing computer, which no
>   machine reached; the units `ci/jobs/atomos-release-sign.{path,service}`,
>   their `tmpfiles.d` and `sysusers.d` entries, the group
>   `atomos-release` and the exchange directory
>   `/var/lib/atomos-release-sign`; the key at `/etc/atomos/release-key`,
>   root's, loaded by `LoadCredential=` for a dynamic user; the signer's
>   `signing/` state and its taking a request up again after a stop; a
>   refusal written as an answer (`answer/refused`); the schedule's job
>   `release-signer`. Where the text below and the amendments above have
>   a signer sign with nobody at it -- by itself once green, without a
>   button press -- or have a machine hold the key, that is superseded.
> - **The test key**, an Ed25519 and an ML-DSA-87 half sealed in the test
>   laptop's TPM, signed only the test laptop's images, never a release.
>   D-20261222-2202 asked its retirement before 2026-12-31; the owner's
>   later D-20261229-0241 (2026-12-29 02:38) gave its end to the
>   coordinator, whose ruling 4 of 2026-12-29 16:17 set the day,
>   2027-01-02. **Retired 2027-01-02** (D-20270102-1043-26, the
>   coordinator's register): it signed no release of atomos and signs
>   nothing from now on; its two public halves, `docs/release-key-ed25519.pem`
>   and `docs/release-key-mldsa87.pem`, left the repository, and with them
>   their fingerprints on the page of releases and the download page's
>   copies of them. Every version is signed by the owner himself with the
>   release key (D-20261229-1147-8).
> - **Built 2026-12-30** (the block ownersigns): the signer as the
>   owner's command; the units, the exchange directory, the signing state
>   and the schedule's signer job removed; the refusal of a candidate
>   without the screen lock's claims, which the release VM's build writes
>   from its tested run's records and its statement records. Waits for:
>   the lock's claims under their ids (06-lockclient1, 07-lockclient),
>   03-releaseverdict (the gate host's verdict, the revocation list, the
>   version rule) and 03-releasesigner (the log leaf before the signature
>   leaves).

> **Amended 2026-12-28** (D-20261227-1526-9; block releasedeploy2). The
> owner, 2026-12-27 15:26: releases are signed with his one key and put on
> the ordinary web space at his provider, where the website and the
> documentation lie; there is no server of atomos's behind it, no further
> key that confirms a release, and no machine that fetches requests. His
> words: "Da ist kein richtiger Server. Das ist einfach nur Webspace."
> ("There is no real server. It is simply web space.")
>
> - **Who holds the key:** the owner, on his signing computer. The key is
>   his one file, `/etc/atomos/release-key` there, root's, mode `0600`,
>   holding the 32-byte seed of Q-410's composite (ML-DSA-87 with ECDSA
>   P-384, [0353](0353-the-composite-signature-s-forms.md)). No machine
>   reaches that computer or fetches for it, and no agent's account is
>   there. The signer, `atomos-release-signer`, runs there as a unit of its
>   own (`ci/jobs/atomos-release-sign.{path,service}`): a dynamic user, no
>   network, no capability, the key loaded for it alone by
>   `LoadCredential=` and refused where it is not root's or is open to
>   another account. *(Superseded 2026-12-30 by D-20261229-1147-8: the
>   key is a file of the owner's own account on his own computer, and he
>   runs the signer himself; no signing computer, unit or credential,
>   above.)*
> - **How a release goes:** the publishing builder, `atomos-build4` until
>   it moves, builds the release once (as amended 2026-12-24). The lane
>   there (`cargo xtask __release request`) checks the build against its
>   commit, its version and lock list against the ones the commit makes and
>   the publication's precondition, and writes a request -- its kind, the
>   commit, the build's list and statement -- into its outbox. The owner
>   carries it to the signing computer and moves it into the signer's
>   exchange directory; the signer checks the statement against the commit
>   and the list itself, writes `CHECKS.txt`, and signs the list and
>   `CHECKS.txt`, each under a namespace of its own, or writes why it did
>   not. The owner carries the answer back. The lane checks it with the
>   release signer of the same commit against the public half in the
>   repository (`docs/release-key.pem`) and lays the signed release out
>   whole: the artefacts, each held to the signed list, `SHA256SUMS`,
>   `CHECKS.txt`, the statement and the two signatures. That directory is
>   copied as it is to the web space, under the release's version; nothing
>   of atomos's runs there. *(Superseded in part 2026-12-30: the owner
>   copies the request to his own computer and runs the signer there; no
>   exchange directory, above.)*
> - **What this amendment withdraws:** where the text below and the
>   amendments above have the test laptop, or a signing host the release's
>   machines reach, hold or open the key, or have the signature ask for
>   anything beyond the owner's one key, that is replaced by the form
>   above. The laptop's TPM keeps its test key, for tests and signing no
>   release, until 2026-12-31 (D-20261222-2202; *amended 2026-12-30 by
>   D-20261229-0241: in service for the test laptop's images until
>   2027-01-02, above*). Point 2's two signatures of
>   each signed file are one composite signature each, as 0353 has every
>   signature of atomos made.
> - **Open (rl-1):** releases are signed with the owner's one key; whether
>   a green version is signed by itself or by his hand is open (rl-1). The
>   request and its answer are files, whoever carries them; nothing of the
>   lane or the signer depends on the answer. *(Answered 2026-12-29 by
>   D-20261229-1147-8: by his hand, every version; above.)*
> - **The signer's program** is built from the commit on two machines that
>   share nothing -- a build VM and the owner's machine at home -- and
>   installed on the signing computer only where both are the same bytes
>   (the coordinator's ruling of 2026-12-28 on the block's review;
>   [releases](../releases.md#setting-up-the-owners-computer)).
>   *(Amended 2026-12-30: used from the owner's own account on his own
>   computer, where the two builds agree; no signing computer.)*
> - **What stays:** the one build and its repeatability test (as amended
>   2026-12-24); `release compare`, the tool that shows whether two builds
>   of one commit made the same bytes, a test of repeatability and never a
>   condition of the signature; the signer checking for itself and signing
>   nothing it was not given to check (point 2, decision 0300's point 8);
>   `CHECKS.txt` as point 4 has it.
> - **Built 2026-12-28** (the block releasedeploy2): the signer and the
>   release's records as crates of their own (`atomos-release-signer`,
>   `atomos-release-record`), the lane's request, its check of the answer
>   and its laying out of the signed release, and an end-to-end test with
>   a test key. Not built here: the log before the signature and the
>   module certificate (the block releasesigner), the gate's verdict
>   (releaseverdict, releasegate), the published tree of every version
>   (releasepublish), the user's check of a published release
>   (releasebom2) and the update of a person's atomos from the web space,
>   with its end-to-end test against a plain static web server (hoststore,
>   the coordinator's ruling of 2026-12-28). *(Its units and exchange
>   directory removed 2026-12-30, above.)*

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
> releasesigner amend it. *(Superseded 2026-12-30 by D-20261229-1147-8:
> no version is signed by itself or without a person; the owner signs
> each himself. The test key's end is D-20261229-0241's, in service
> until 2027-01-02: the amendment of 2026-12-30 above.)*

> **Amended 2026-12-27** (block stopgapwords; D-20261226-1701): "interim"
> above names no form to be kept: no release is signed until the block
> releasesigner lands, with releasedeploy, which complete the signing
> step built here (`ci/jobs/atomos-release-sign.*`): the log before the
> signature, the typed requests and the signer's own conditions.
> *(Amended 2026-12-30: those units are gone; the signing step is the
> owner's command, above.)*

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
> 2026-12-31). *(Superseded 2026-12-30 by D-20261229-1147-8: signing is
> not autonomous, and no host holds the key; the owner signs each version
> himself, by his command at his own computer, which makes the plan's
> checks before it signs -- the amendment of 2026-12-30 above.)* *(Rewritten 2026-12-24 where the owner's word of that day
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
   signed file. *(Superseded 2026-12-28 and 2026-12-30, D-20261227-1526-9,
   D-20261229-1147-8: the laptop keeps only the test key, which signs the
   test laptop's images and never a release, until 2027-01-02
   (D-20261222-2202, D-20261229-0241); the owner signs each version
   himself, by his command at his own computer, which checks the
   statement itself and fetches nothing -- the amendment of 2026-12-30
   above.)*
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
   in part on 2026-12-23, above). *(Amended 2026-12-30: no private half of
   the release key is on a build VM, in Azure, in the repository, the CI
   or a cache; it is a file of the owner's on his own computer or a
   medium he keeps.)*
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
