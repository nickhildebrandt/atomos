# 0056 -- The build sandbox, a central build facility with two caches

**Date:** 2026-12-12 · **Status:** amended; accepted 2026-12-12, by voice (Q-376,
Q-377); not built (M15.24-M15.27) -- **corrected 2026-12-24**
(recordsconform): built in part, its first half with the ZFS recipe
(roadmap M19.2: `atomos_modulekit::facility`, `atomos_engine::facility`);
M15.24 and M15.25 begun, M15.26 merged into M15.45 on 2026-12-22, M15.27
not begun · **Paragraphs:** §3, §13, §14 ("The build sandbox"), §15 ·
**Amended by:** the owner's words of 2026-12-30 (D-20261230-0015,
D-20261230-0055-4; below): no build runs in a virtual machine, on an
administrator's machine or on the Management Plane, and the build VM is
rejected again; Q-660 (W-1, the owner, voice 2026-12-17; W-3, the night of
2026-12-18), superseded for the VM by the amendment of 2026-12-30: the build
VM rejected below was reversed for people's project
builds, the facility's sandbox running inside that VM (roadmap M15.24 as
changed 2026-12-20, M15.42-M15.47), as that row bounds it; [0300](0300-the-exit-from-debian.md)
(2026-12-23: the facility is the base's build system; a release builds
everything atomos brings; 2026-12-24: one hermetic build environment on
every host, D-20261224-0027), [0371](0371-the-image-store.md)
(2026-12-27, Q-709: at the person's build nothing of a person's own
software is built, and no container image),
[0402](0402-atomos-s-own-intrusion-detection-engine-replaces-suricata.md)
(2026-12-27: no release builds Suricata, which D-20261222-2201 had a
release build; atomos's own engine replaces it),
[0306](0306-image-native-packs.md) (2026-12-29: atomos's recipes run in
the release alone, their results reaching a person's build as packs)

> **Amended 2026-12-29** (pieceformat; [decision
> 0306](0306-image-native-packs.md)): **what atomos's recipes make reaches
> a person's build as packs.** The release runs every recipe of atomos's
> and publishes each component it makes as an image-native pack, named in
> the line's one signed release index; a person's build composes from
> those packs and runs none of atomos's recipes -- "a verified hit in
> atomos's signed artefacts" below is a pack's run, fetched and verified
> by its digest. The rejected alternative "Prebuilt artefacts shipped with
> atomos" is so taken, and atomos's recipes run at no person's build, for
> everything atomos brings, OpenZFS's module included (it ships in the
> kernel's pack, [0054](0054-zfs-the-one-filesystem.md) as amended). At a
> person's build the facility keeps only what the amendment of 2026-12-27
> leaves it ([0371](0371-the-image-store.md), Q-709): what a person brings
> into the system itself by the commands and modules atomos gives, never a
> person's software built from its source and never a container image. A
> recipe's key -- its own inputs and nothing else -- is a pack's: no
> component of atomos's is keyed by a chain of steps.

> **Amended 2026-12-30** by the owner's word (in chat, 2026-12-30 00:15,
> D-20261230-0015; and 00:55, D-20261230-0055-4; the question vm-1):
> **no build runs in a virtual machine, on an administrator's machine and
> on the Management Plane alike.** For an administrator's machine (00:15):
> "Aber sonst kann man die ganz normal bei sich bauen ... Also eigentlich
> muss man Atomos auf Atomos bauen koennen und auch testen koennen und alles
> drum und dran, ja. Und im Prinzip muesste es so sein, dass das geht
> natuerlich auch ohne VM" ("But otherwise one can build them quite
> normally on one's own machine ... atomos must really be buildable on
> atomos, and testable, everything, and in principle it has to work
> without a VM, of course"); he holds the build VM of W-1 and W-3 (17 and
> 18 December) as no decision of his. For the Management Plane (00:55):
> "Ja, ohne VM, der Bau bekommt dafuer nie einen Schluessel und Signieren
> macht ein getrennter Dienst. Ja, Empfehlung, Images auch auf dem Server
> ohne VM bauen, machen wir so." ("Yes, without a VM; the build never gets
> a key for it, and signing is done by a separate service. Yes, the
> recommendation, images built on the server without a VM too: we do it
> that way.")
> - **The build VM is rejected again, for every build** (the Alternatives
>   below). Q-660's reversal of the rejection (W-1, W-3; recorded
>   2026-12-24) falls with roadmap M15.42, M15.43, M15.44 and M15.47,
>   dropped; M15.45 is the facility's two caches on the build machine
>   again, and M15.46 the sealed build environment's claims. Every build --
>   a person's project on their own computer, a job of the Management
>   Plane on its nodes, the release on the release machine -- runs in this
>   facility's one sealed build environment on the host's kernel: no
>   network, no key, nothing of one job visible to the next but the caches
>   (REQ-BUILD-779, REQ-BUILD-780). `/dev/kvm` is no build's need; it is
>   `atomos test`'s, whose machines run in virtual machines by their
>   nature (the coordinator's reading D-20261230-0015-7; REQ-BUILD-781).
> - **A build never holds a key, and signing is a separate service.** The
>   coordinator reads it as one signing interface of the build engine
>   wherever a build runs (D-20261230-0244, his reading, named so): the
>   build hands over the digests of what is to be signed and never holds a
>   key, on the Management Plane, on the release machine and on an
>   administrator's own computer, where the signer is a process of its own
>   beside the build; on the plane `atomos-signer` answers the build
>   supervisor, `atomos-builder`, alone (roadmap M9.23; REQ-BUILD-780).
>   Builds that share steps between runs get no Secure Boot db key per run
>   (D-20261230-0244). **Built for the db and PCR policy keys 2026-12-31**
>   (roadmap M15.155, the block enginesigning; REQ-BUILD-785): the engine
>   asks every signature through one interface,
>   `atomos_engine::signing::Signing`, over `atomos-signer`'s one protocol
>   -- a UKI and a kernel module each handed whole in a sealed file in
>   memory, an account's SSH key pair by its name -- and links no crate
>   that holds a key (`ci/dependency-direction.tsv`). No request carries a
>   digest: the signer signs nothing it did not build or hash itself -- the
>   signed attributes naming the Authenticode digest it worked out of the
>   image, a module it held to an unsigned ELF object and hashed, the
>   policy of what PCR 11 will hold of the image as it measured it --
>   signed by each of the machine's two PCR policy keys for its own phase
>   (decision 0065), the `ready` phase's key under a purpose of its own,
>   `pcr-policy-ready`, which the build asks naming whether the machine
>   measures its pools before `sysinit` (roadmap M4.60) (the coordinator's
>   ruling 1 (a) on the enginesigning review, which holds for every purpose
>   the signer serves, in place of the digests named above). `atomos build`
>   starts the signer, `atomos __sign`, as a process of its own program,
>   which opens the db key and both PCR policy keys where the build read
>   them, makes and keeps an account's SSH pair in the machine's keys
>   directory and answers its public half, and ends with the build.
>   `atomos build --recipes-only` and `atomos test` start it as well, with
>   `--test-run`: it opens no key of the project and signs with keys it
>   makes for the run in its own process, which nothing but the run's
>   firmware and TPM trust. **Left:** the administrator's key, the
>   project's vault and the machine's vault, with the derived keys, the
>   generated entries and the SSH host certificates, move into one key
>   process per command in the brief 01-keyprocess, which follows this
>   block (the coordinator's ruling of 2026-12-31 17:1x; decisions-r53
>   R53-2, archreview-r164 R164-3). **Until it lands, `atomos build` still
>   asks the administrator's passphrase and opens the administrator's key
>   and the project's vault in its own process.** A `WireGuard` peer's pair
>   is made in the engine until 01-wireguardpeers; the plane's half is
>   roadmap M9.23 and the release machine's the owner's command. **On the
>   plane the driver proxies the session** (the coordinator's ruling 1 (2
>   a) on the enginesigning review, told to 09-planeparts): the engine
>   keeps its live session with the signer and asks in the middle of a
>   step; `atomos-builder` carries that session from the job to
>   `atomos-signer`, whose allow-list judges each request against the
>   outputs the job declared, and every signature it makes is one line of
>   its journal.
> - Building once stands (Q-660's W-3; D-20261224-0010). Nothing of the
>   question vm-1 stays open.
>
> **Superseded** by this: Q-660's reversal of the build VM's rejection,
> the Alternatives row's amendment of 2026-12-24, and roadmap M15.24's
> change of 2026-12-20 (the facility's sandbox inside the build VM).

> **Amended 2026-12-24** by the owner's word, carried by
> [decision 0300](0300-the-exit-from-debian.md) (voice, 00:27,
> D-20261224-0027; and 00:10, D-20261224-0010): **one build environment
> for atomos itself, the same everywhere.** atomos is developed and built
> in this facility's hermetic sandbox on every supported host -- Debian,
> Ubuntu LTS, Fedora, Arch -- and on atomos itself, with only the host's
> kernel used and no virtualisation, from the very first build on, which
> starts from the finished Rust and Clang compilers. "Genau, genau so wie
> du es gesagt hast, genau so machen wir es. Genau so ist die Abgrenzung."
> ("Exactly, exactly as you said it, that is exactly how we do it. That is
> exactly the line.")
> The Debian stable environments for people's own work stay. A release is
> built once, on the release machine, never a second time on another host
> to be compared (0115 as amended 2026-12-24).

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06, 02:37): **a release of atomos builds
> everything atomos brings; at the person's place nothing of it is
> compiled**, OpenZFS's module included
> ([0054](0054-zfs-the-one-filesystem.md) as amended). The facility stays
> the one mechanism and becomes **the base's build system**:
> - Every component of atomos's base is a recipe (M24.2): its source the
>   project's official release, pinned by SHA-256 and verified by the
>   project's signing key where it signs
>   ([0024](0024-a-verifier-of-our-own.md)'s verifier), with no patch of
>   atomos's; its environment Debian stable, made by atomos's own
>   bootstrapper, which gives tools only and never a product's header or
>   library, with the finished Clang and Rust and atomos's own GCC and
>   glibc (amended 2026-12-24, D-20261224-0205, -0014; it was atomos's own
>   toolchain recipes alone, M24.5); its switches as data, each citing
>   the release's own build file; its outputs declared.
> - The recipes run in atomos's release build, once, on the release
>   machine of
>   [0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
>   (M24.4; amended 2026-12-24, D-20261224-0010).
> - Outputs are laid as data from the recipe's declared outputs: owners and
>   modes from the recipe, accounts by sysusers, no `.deb` and no package
>   path (M24.3). How they reach a machine is the study artifactformat's.
>
> **At the person's build** the facility runs only what the person brings
> into the system itself, by the commands and modules atomos gives them
> (amended 2026-12-27 by [0371](0371-the-image-store.md), the owner's
> Q-709 of 2026-12-26 21:06: a person's own software reaches atomos only
> as a finished container image, from a registry or the container tool of
> the computer that builds, and atomos never builds it from source nor
> compiles a container image of theirs; on 2026-12-23 this paragraph had
> the facility build both). A recipe of atomos's is there a verified hit
> in atomos's signed artefacts, never a build. **The two caches** stay for
> the person's own recipes; for atomos's recipes, the release's signed
> artefacts take the global cache's place.
>
> **Superseded** by this: the Context's reason that the ZFS module "cannot
> be shipped prebuilt with atomos", the Alternatives row that rejected
> prebuilt artefacts, "an environment made only of packages of the
> verified archive state" (the toolchain recipe), "packaged as .deb and
> installed through the package path", and "every C or Go program Debian
> lacks" (every component is a recipe).

## Context

Only the package module runs programs in the build sandbox (§15's fifth
exception); "a second module that wanted to run a program would be a second
exception, argued on its own". Three needs now ask for one. The ZFS module
must be compiled against the image's kernel at build time
([0054](0054-zfs-the-one-filesystem.md)), since the kernel's ABI moves with
every Debian security update and the signing key is the operator's, so it
cannot be shipped prebuilt with atomos. atomos builds container images in
the same build as the OS images (Q-377), atomos Identity's first. And
further modules will need to prepare or compile something at build time.
The apps module had a build environment of its own (`builds.rs`, removed
with F12), whose shell commands from the configuration were the reason it
went.

## Decision

**The build sandbox is a central facility: any module may hand it
preparation or compilation at build time.**

- **A build is a recipe**: a verified source (a signed tarball whose key
  atomos carries, pinned by the SHA-256 of its key packet since 2026-12-13 --
  see [decision 0024](0024-a-verifier-of-our-own.md#later) -- or a source
  package from the signed
  index), an environment made only of packages of the verified archive
  state, fixed commands with no shell line from outside, and declared
  outputs. A configuration never supplies the commands.
- **It runs in a sandbox of its own**, beside the image's, over its
  environment rather than the image's tree: no network, a fixed
  environment, no private key ever inside, and only the declared outputs
  leave it. What needs a key -- signing a module for Secure Boot -- is done
  by atomos outside, on the outputs. Outputs that go into an image are
  packaged as .deb and installed through the package path, checksummed,
  audited and in the bill of materials with their pedigree and formulation.
- **It runs beside the image's steps**: what a recipe needs is known when
  the archive's state is, so each build starts on a thread of its own as
  soon as that is settled, and the step that needs its result waits for it.
  Each has its time limit ([0051](0051-every-step-has-a-time-limit.md)), its
  record in the build log and its line in the lock list (Q-328).
- **Two caches.** A result is kept under the hash of everything it depends
  on -- the recipe, the source, its parameters (a kernel's ABI), every
  package of the environment with version and checksum, the engine's code
  that ran it -- in the **project's cache** and in a **global cache** shared
  by every project on the build machine, so that a second project that
  builds the same module against the same kernel builds nothing. The key is
  content: a hit is never a wrong result, a miss only costs time. Unsigned
  results are cached; signing happens in every build, in milliseconds.
  **Refined 2026-12-12 (the builder's):** the global cache shares at once
  only what is checked by hash against a source someone else signed -- the
  downloads. A result a build made stays in the project's cache, and enters
  the global one only once stage 3 ([0059](0059-the-test-strategy.md)) has
  built it again and found it the same, so that a faulty build of one
  project is never signed under another project's key. Whatever a build
  takes from the global cache is its own copy, never a hard link
  ([0055](0055-packages-extracted-and-installed-by-dpkg.md)).
- **Placement and optimisation are the builder's**: which work moves into
  the facility, its order and its parallelism, measured as the build engine
  is (Q-317).
- Running foreign build systems is a new exception of §15, the eleventh,
  written with its conditions when the facility is built.

## Alternatives

| | Why not |
| --- | --- |
| A sandbox per module that needs one | The same isolation, cache and record written several times; each a separate exception |
| Prebuilt artefacts shipped with atomos (as 0045 does for its own programs) | A kernel module must match the image's kernel and carry the operator's signature **Amended 2026-12-29** (pieceformat; decision 0306): taken -- the release ships everything atomos brings as packs, the module in its kernel's |
| A build VM | `/dev/kvm` on every build machine; rejected with [0055](0055-packages-extracted-and-installed-by-dpkg.md). **Amended 2026-12-24** (recordsconform): reversed for people's project builds by Q-660 (W-1, W-3): each built once, in a throwaway VM of its own, the facility's sandbox inside it and only the supervisor, the fetcher and the cache on the host (roadmap M15.24 as changed 2026-12-20, M15.42-M15.47); Q-660's row says where atomos's own build runs. **Amended 2026-12-30** (the owner's D-20261230-0015 and D-20261230-0055-4; the amendment above): rejected again, for every build, on an administrator's machine and on the Management Plane; the reversal of 2026-12-24 falls |
| Compiling on the machine (DKMS) | A compiler and a signing key in every image |

## Consequences

- One mechanism for every out-of-tree module, every C or Go program Debian
  lacks, the compiling steps of container images, and later the image
  programs' clean build (0045).
- With a warm cache a build pays nothing for it; a new kernel, compiler or
  source rebuilds exactly what depends on it.
- The global cache must be bounded and cleaned like the downloads
  (`atomos cache clean`), and its sharing across projects must never let one
  project's result answer another's different inputs -- which the content
  key guarantees.
- Reversing it means each module's build becoming an exception of its own
  again.

## Noted 2026-12-23: a project's command is no recipe

"A configuration never supplies the commands" keeps binding this
facility: its recipes' commands are atomos's, fixed in the code. A
project's own build-time command (decision 0275, point 8) is no recipe of
it; it runs in the image's build sandbox under an exception of
CONTRIBUTING §15 of its own, written with roadmap M3.147 ([decision
0326](0326-a-project-s-build-time-commands.md), point 8).
