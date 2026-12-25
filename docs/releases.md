# Releases

A release of atomos is made by stage 3 on the release VM, `atomos-build4`, a
build VM reserved for the release lane, on a day on which every stage of the
release tier passed there (no stage failed, and no known defect was met; a
stage's own skips do not hold it). It is signed on the test laptop, whose
TPM holds the release key and never lets it leave: the laptop signs a
release's `SHA256SUMS` and `CHECKS.txt` only where an independent rebuild on
the router's VM made the same bytes, and both builders' provenance names the
commit
([decision 0115](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md);
[how](ci.md#a-release-signed-only-where-an-independent-rebuild-agrees)).
No release is signed until the release set is a root of the epoch
generator (decision 0159's gap, the coordinator's of 2026-12-22). The
owner moved the releases there on 2026-12-18 (~19:10,
[Q-586](QUESTIONS.md#settled), amending Q-516); until then the laptop made
them itself. [Q-332](QUESTIONS.md#settled) had them served by the laptop's
release page on the home network, plain HTTP and nothing else: one release a
day, kept for 30 days, and the newest seven always, however old. Where the
release page stands since the move is not decided yet.

## What a release holds

| File | What it is |
| --- | --- |
| `atomos_<debian-version>_amd64.deb` | The Debian package ([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), for Debian 13 (trixie), amd64: the command line in `/usr/lib/atomos`, `/usr/bin/atomos` a link to it, and beside it the programs atomos puts into the images it builds (`atomos-init`, `atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-testd`, `atomos-update`, `atomos-feeds`, `atomos-ingress`, `atomos-trial-generator`, `atomos-connection-table`, `atomos-reflect`, `atomos-time`); its manual pages and completion scripts; the atomos Manual's HTML with its offline search, in `/usr/share/atomos/manual` and opened from `/usr/share/doc/atomos/html`, which `atomos` lays into every image with a desktop session, where each app's Help opens it; the atomos Desktop in `/usr/lib/atomos/desktop`, a tree rooted as an image is -- the compositor, the kit's apps, their desktop entries, message catalogues, icons and compiled settings schemas -- which `atomos` lays into every image with a desktop session, every file of it mode 644 so that the package depends on none of the desktop's libraries, which are the image's; the list of the crates each of those programs is built from in `/usr/lib/atomos/crates`, which `atomos` names beneath each program in every image's bill of materials; and `/usr/share/doc/atomos/copyright`, Debian's machine-readable copyright file: atomos's licence, the holders and licence texts of every crate the programs and the desktop's are built from, as each crate ships them, and of what mdBook builds into the manual's pages, its own front end, the scripts it bundles and Font Awesome's icons. `<debian-version>` is the release's version with its first hyphen a tilde, so that a nightly sorts before its release, and the revision 1: `0.1.0~nightly.20261213-1` |
| `atomos-<version>.cdx.json` | The bill of materials of the package, CycloneDX 1.7 ([decision 0046](decisions/0046-cyclonedx-only.md)): the package by its SHA-256 and package URL, and every program of the release it holds -- the command line, the programs beside it and the atomos Desktop's, as atomos's one table of programs names them -- by the SHA-256 of its bytes there and its place, with the crates it is built from within it, as every image's bill names the program. Written by the build beside the package, from the package as it is (`cargo xtask release describe`, [how](ci.md#what-a-release-says-of-itself)) |
| `INSTALL.txt` | The checks and the installation below, for that release, each command ready to type |
| `SHA256SUMS` | The SHA-256 of every artefact both builders made to the same bytes, as both wrote it |
| `CHECKS.txt` | What the signature attests, written by the signer from the two builders' statements and `SHA256SUMS` alone, the same bytes from the same inputs: the commit and the version, both builders -- the release VM, which packaged the programs a named stage-3 run tested, and the rebuild -- each builder's statement by its file's name and SHA-256, and the artefacts both made |
| `provenance.<host>.json` | Each builder's statement of how it built, two of them: an in-toto statement with SLSA's provenance, v1 -- the commit, the version, the lock list's hash, the toolchain, the surroundings, the builder and, for the release VM, the stage-3 run. Unsigned: `CHECKS.txt` names each by its SHA-256 |
| `SHA256SUMS.ed25519.sig`, `CHECKS.txt.ed25519.sig` | `SHA256SUMS` and `CHECKS.txt`, each signed with the release key's Ed25519 half |
| `SHA256SUMS.mldsa87.sig`, `CHECKS.txt.mldsa87.sig` | `SHA256SUMS` and `CHECKS.txt`, each signed with the release key's ML-DSA-87 half |

The version is the workspace's, a nightly pre-release of it named for the
day its commit was made, in UTC: `0.1.0-nightly.20261213`. The commit's
day, not the day of the build, so that two builders of the same commit on
either side of midnight make the same release.

The list the release key signs is the one both builders wrote to the same
bytes: an artefact one builder alone made, or made otherwise, is in no
signed list (decision 0115, §3). What differs between two builders by
design -- when and where each built, the run that tested it -- is said in
each builder's own statement, which the signer checks rather than
compares. The signer writes `CHECKS.txt` from the two statements and the
agreed list, and signs it with `SHA256SUMS`; the statements themselves are
published beside them unsigned, each named in `CHECKS.txt` by its SHA-256,
so the signature covers them too. Where anything in the statements
disagrees or is missing, nothing is written and nothing signed
([decision 0115, Built](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md#built);
the coordinator's ruling of 2026-12-22).

A release is for Debian 13 (trixie) on amd64: until 1.0, the one system
atomos supports (F42, decision 0069). The command line is the very program
the release tier tested, linked against Debian 13's libraries, its
allocator Debian's jemalloc. It is installed with apt, which resolves what
the package depends on:

```sh
sudo apt install ./atomos_0.1.0~nightly.20261213-1_amd64.deb
```

atomos may also be built from source, the programs in `target/release`
beside each other, as [building atomos](building.md) shows on Debian 13 --
the toolchain, the host's setup, and the package made and checked as a
release's is. On any other system it is not supported.

## The release key

A hybrid pair, as every signature atomos makes (F34): an Ed25519 key and an
ML-DSA-87 key, each signing the same list of sums, and **both signatures
must verify**. Ed25519 is the signature everybody's tools have checked for a
decade; ML-DSA-87 (FIPS 204) is one a quantum computer is not known to
break. A release is only as good as the weaker of what checks it, so a
user takes it only where both hold.

Both private halves were made on the test laptop and sealed to its TPM;
they open for one unit of the laptop alone, the one that signs a release's
list of sums, and were never on a disk in plaintext. The public halves are
[release-key-ed25519.pem](release-key-ed25519.pem) and
[release-key-mldsa87.pem](release-key-mldsa87.pem), and the release page
serves the same files. Their fingerprints, the SHA-256 of each key's DER
form:

| Half | Fingerprint |
| --- | --- |
| Ed25519 | `f4b9dbf34b0d34a37f02dc48d7118736b2aae8d56871426fa0b86bcbe4533554` |
| ML-DSA-87 | `2b988f43ee51741700d7a07f0d6426c49349d44439430b4a1f2f2ee5edca7e9c` |

Take the keys from this repository rather than from the page: the page is
plain HTTP, and the keys are what make that harmless.

## Checking a release

With OpenSSL 3.5 or newer (Debian 13 has it), in a directory holding the
release's files and the two `.pem` files:

1. Check that the public halves are the release key's:

   ```sh
   openssl pkey -pubin -in release-key-ed25519.pem -outform DER | sha256sum
   openssl pkey -pubin -in release-key-mldsa87.pem -outform DER | sha256sum
   ```

   They must print the two fingerprints above, in that order.

2. Check both signatures of the list of sums and of `CHECKS.txt`:

   ```sh
   for file in SHA256SUMS CHECKS.txt; do
       openssl pkeyutl -verify -rawin -pubin -inkey release-key-ed25519.pem \
           -in "$file" -sigfile "$file.ed25519.sig"
       openssl pkeyutl -verify -rawin -pubin -inkey release-key-mldsa87.pem \
           -in "$file" -sigfile "$file.mldsa87.sig"
   done
   ```

   Each must say `Signature Verified Successfully`. If any does not, or any
   signature is missing, it is not a release: do not use it.

3. Check every file against the list: `sha256sum -c SHA256SUMS`, every line
   `OK`; and each `provenance.<host>.json` against the SHA-256 that
   `CHECKS.txt` names for it (`sha256sum provenance.*.json`).

Each release's `INSTALL.txt` shows steps 1 and 3 and the checks of step 2
for `SHA256SUMS`, and the installation, every command marked with `$ `;
the release step runs exactly those lines on a new Debian 13 machine
before it publishes anything (below); its list of files names
`CHECKS.txt`, the statements and every signature. The checks of
`CHECKS.txt` and the statements are this page's. In a checkout of the
release's commit, `cargo xtask release verify <directory>` makes every
check of this section but the ML-DSA-87 half's signatures, which it finds
there and leaves to OpenSSL until the key is made again as a composite one
(roadmap M2.12; [how](ci.md#what-a-release-says-of-itself)).

## What is checked before a release is published

Once the base is atomos's own ([decision
0300](decisions/0300-the-exit-from-debian.md)), a patch version of the base
reaches this step by the one way every upstream source takes, each step with
one owner: [upstream sources](build/upstream-sources.md).

The release run's own stages are not run again: `CHECKS.txt` names the
stage-3 run that tested the programs, whose stages -- among them `deps`,
which holds the crates to their advisories and licences, and `secrets` --
all passed. What the release step checks is
the release itself, and it publishes nothing unless all of this holds:

- **The programs are the ones tested.** The image programs and the
  command line are the very files stage 3's effect stage built and tested:
  asked for again by the same command (`cargo xtask release programs
  --unchanged`), cargo has nothing to build.
- **They say what they are.** `atomos --version` names the release's
  version and the commit it was built from, and that commit is the one
  checked out.
- **Every library they name is there** on Debian 13.
- **They are hardened:** each a position-independent executable, its
  relocations read-only once it runs (full RELRO), its stack not executable,
  no run path, and no glibc symbol newer than Debian 13's. The stack
  protector and CET are noted where the toolchain emits them; stable Rust
  emits neither for Rust code.
- **Nothing of the machine that built them is in them:** no path of the
  checkout, of cargo's or rustup's home, of any home, and not the name of
  the account that built them.
- **The package published is the package checked** (`ci/package-check.sh
  <directory> <version>`, or the file the release tier's `package` stage
  leaves in `target/package-check/checked`): made of the tested programs,
  cargo compiling nothing; the same bytes as a second package compiled anew
  from a second checkout at another path; every entry owned by 0/0, dated
  `SOURCE_DATE_EPOCH` (the commit's time unless the release step sets
  one), of the mode it is declared with; no maintainer script; its
  dependencies the command line's own; its changelog the release's version
  and commit; its maintainer `atomos <info@ts13.de>`; installed with apt on
  a new Debian 13, used, and purged leaving nothing behind; lintian clean.
- **The bill of materials is valid CycloneDX 1.7**, by CycloneDX's own
  schema, and **the provenance names the commit** checked out. In the
  repository the build writes the bill from the package as it is, by the
  writer every image's bill is written by, whose tests hold every shape of
  document it writes to that schema, and `cargo xtask release verify`
  writes it and the guide again from a published package and finds them
  byte for byte the published ones, as it does `CHECKS.txt` from the
  statements; the release step on the laptop takes
  them up when QA switches it to the repository's commands (roadmap
  M2.6).
- **It checks out as a user checks it.** In an empty directory, with the
  public keys alone: both fingerprints, both signatures, the sums, the
  package holding exactly what it declares, and every program in it the
  same bytes as the tested one.
- **It installs as a user installs it** (`ci/release-install.sh`): a new
  Debian 13 machine, booted from Debian's own cloud image, given the
  download and the two keys, runs every command `INSTALL.txt` shows, as
  written, and then `atomos --version` and `atomos validate` on an example.
- **No fuzz crash is open** on the long fuzzing runs.

Only then is it moved onto the page, in one step; the page is written again,
with what was checked beside each release, and releases past their time are
cleared.
