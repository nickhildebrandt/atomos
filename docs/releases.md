# Releases

A release of atomos is made by stage 3 on the release VM, `atomos-build4`, a
build VM reserved for the release lane, on a day on which every stage of the
release tier passed there (no stage failed, and no known defect was met; a
stage's own skips do not hold it). A release is built once: the release VM
packages the programs stage 3 built and tested, compiling nothing of the
package, and no second build is a condition of the signature (the owner,
2026-12-24, D-20261224-0010). It is signed with the release key, a file
whose security the owner looks after (Nick, 2026-12-23 06:52,
D-20261223-0652-2): the signer signs a release's `SHA256SUMS` and
`CHECKS.txt` only where the build's provenance names the commit and the
stage-3 run that tested it, and names exactly the listed artefacts
([decision
0115](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md);
[how](ci.md#a-release-built-once-and-signed-as-tested)). No release is
signed until the release set is a root of the epoch generator (decision
0159's gap, the coordinator's of 2026-12-22). The owner moved the releases
there on 2026-12-18 (~19:10, [Q-586](QUESTIONS.md#settled), amending Q-516);
until then the laptop made them itself. [Q-332](QUESTIONS.md#settled) had
them served by the laptop's release page on the home network, plain HTTP and
nothing else: one release a day, kept for 30 days, and the newest seven
always, however old. Where the release page stands since the move is not
decided yet.

## What a release holds

| File | What it is |
| --- | --- |
| `atomos_<debian-version>_amd64.deb` | The Debian package ([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), for Debian 13 (trixie), amd64: the command line in `/usr/lib/atomos`, `/usr/bin/atomos` a link to it, and beside it the programs atomos puts into the images it builds (`atomos-init`, `atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-testd`, `atomos-test-setup` (laid only in a test image's layer, as `atomos test`'s stand-in for atomos Setup), `atomos-update`, `atomos-feeds`, `atomos-ingress`, `atomos-trial-generator`, `atomos-connection-table`, `atomos-reflect`, `atomos-resolver-tls`, `atomos-time`, `atomos-power`); its completion scripts; the atomos Manual's HTML with its offline search, in `/usr/share/atomos/manual` and opened from `/usr/share/doc/atomos/html`, which `atomos` lays into every image with a desktop session, where each app's Help opens it; the atomos Desktop in `/usr/lib/atomos/desktop`, a tree rooted as an image is -- the compositor, the kit's apps, their desktop entries, message catalogues, icons and compiled settings schemas -- which `atomos` lays into every image with a desktop session, every file of it mode 644 so that the package depends on none of the desktop's libraries, which are the image's; the list of the crates each of those programs is built from in `/usr/lib/atomos/crates`, which `atomos` names beneath each program in every image's bill of materials; and `/usr/share/doc/atomos/copyright`, Debian's machine-readable copyright file: atomos's licence, the holders and licence texts of every crate the programs and the desktop's are built from, as each crate ships them, and of what mdBook builds into the manual's pages, its own front end, the scripts it bundles and Font Awesome's icons. `<debian-version>` is the release's version with its first hyphen a tilde, so that a nightly sorts before its release, and the revision 1: `0.1.0~nightly.20261213-1` |
| `<program>-<version>-source.tar` | The complete corresponding source of each program the release carries under GPL-2.0-only -- the atomos Shell, `aosh-<version>-source.tar` -- with the one command that builds it from that file alone, offline (below) |
| `atomos-<version>.cdx.json` | The bill of materials of the package, CycloneDX 1.7 ([decision 0046](decisions/0046-cyclonedx-only.md)) |
| `INSTALL.txt` | The checks and the installation below, for that release, each command ready to type |
| `SHA256SUMS` | The SHA-256 of every artefact of the release's one build, as the build wrote it |
| `CHECKS.txt` | What the signature attests, written by the signer from the build's statement and `SHA256SUMS` alone, the same bytes from the same inputs: the commit and the version, the build -- the release VM, which packaged the programs a named stage-3 run tested -- and that run, its statement by its file's name and SHA-256, and the artefacts |
| `provenance.<host>.json` | The build's statement of how it built: an in-toto statement with SLSA's provenance, v1 -- the commit, the version, the lock list's hash, the toolchain, the surroundings, the builder and the stage-3 run. Unsigned: `CHECKS.txt` names it by its SHA-256 |
| `SHA256SUMS.ed25519.sig`, `CHECKS.txt.ed25519.sig` | `SHA256SUMS` and `CHECKS.txt`, each signed with the release key's Ed25519 half |
| `SHA256SUMS.mldsa87.sig`, `CHECKS.txt.mldsa87.sig` | `SHA256SUMS` and `CHECKS.txt`, each signed with the release key's ML-DSA-87 half |

The version is the workspace's, a nightly pre-release of it named for the
day its commit was made, in UTC: `0.1.0-nightly.20261213`. The commit's
day, not the day of the build, so that a build of the same commit on
either side of midnight makes the same release.

A program the release carries under the GPL, version 2 -- the atomos Shell,
fish adopted under GPL-2.0-only -- has its complete corresponding source
beside it, a file of the same release, as the licence's section 3 allows:
"offering equivalent access to copy the source code from the same place
counts as distribution of the source code" (the coordinator's ruling of
2026-12-31). A commit's name in a repository elsewhere would not be the same
place, and the release's own files are the place the source goes: the Debian
package above leaves the release with 06-onerelease (D-20261225-0926-6), and
no other package will carry the program. The release's build writes
`<program>-<version>-source.tar` beside the package, so that `SHA256SUMS`
lists it and the signature covers it as every artefact: every crate of the
workspace the program's build compiles, whole, each manifest without the
development dependencies only its tests link; every crate of crates.io, as
`cargo vendor` lays them; the workspace's manifest of those crates, its
lock, toolchain and configuration; a crate of no code, `release-features`,
that turns on in each crate the program links the features the release's one
cargo invocation turned on, so that the program is built as it shipped
rather than as it would be built alone (decision 0159); and `BUILDING`, the
one command that builds the program from that directory alone, offline, with
the profile the release set names, and what section 3's exception leaves
out: the compiler, the C library, the kernel and the system libraries a
build script finds through pkg-config. The build proves each such file
before it lists it: unpacked in a directory of its own, it must hold every
crate the program's build compiles, name the set's profile and the release's
features, and build the program offline with homes of nothing, or no release
is made; and the signer signs no release whose set carries such a program
and whose `SHA256SUMS` lists no source of it (`atomos_ci::release::source`).
A release without such a program has no such file. The source is one of the
files `sha256sum -c SHA256SUMS` checks below: fetch it with the others.

The list the release key signs is the one the release's build wrote, of
the programs stage 3 tested. What is no artefact -- when and where it was
built, the run that tested it -- is said in the build's statement, which
the signer checks against the list and the commit. The signer writes
`CHECKS.txt` from the statement and the list, and signs it with
`SHA256SUMS`; the statement itself is published beside them unsigned,
named in `CHECKS.txt` by its SHA-256, so the signature covers it too.
Where anything in the statement is wrong or missing, nothing is written
and nothing signed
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

Both private halves are a file the owner keeps (Nick, 2026-12-23 06:52,
D-20261223-0652-2), no hardware token and no security module: systemd
opens them as encrypted credentials for one unit alone, the one that signs
a release's list of sums. The public halves are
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

<!-- The one text of the checks: the download page and the manual's page
"Verify a release" are made from this section (REQ-RELEASE-118), and a
release's INSTALL.txt is to be, once its writer is in the repository
(roadmap M0.345). -->

With OpenSSL 3.5 or newer (Debian 13 has it), in a directory holding the
release's files and the release key's two public halves,
`release-key-ed25519.pem` and `release-key-mldsa87.pem`:

1. Check that the public halves are the release key's:

   ```sh
   openssl pkey -pubin -in release-key-ed25519.pem -outform DER | sha256sum
   openssl pkey -pubin -in release-key-mldsa87.pem -outform DER | sha256sum
   ```

   They must print the release key's two fingerprints, the Ed25519 half's
   first.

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

3. Check every file against the list of sums, and each
   `provenance.<host>.json` against the SHA-256 that `CHECKS.txt` names for
   it:

   ```sh
   sha256sum -c SHA256SUMS
   sha256sum provenance.*.json
   ```

   Every line of the first must end in `OK`, and each sum of the second must
   be the one `CHECKS.txt` names.

Each release's `INSTALL.txt` shows these commands and the installation,
every one marked with `$ `; the release step runs exactly those lines on a
new Debian 13 machine before it publishes anything.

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
  asked for again by the same command (`cargo xtask build programs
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
  schema, and **the provenance names the commit** checked out.
- **It checks out as a user checks it.** In an empty directory, with the
  public keys alone: both fingerprints, both signatures, the sums, the
  package holding exactly what it declares, and every program in it the
  same bytes as the tested one.
- **It installs as a user installs it** (`ci/release-install.sh`): a new
  Debian 13 machine, booted from Debian's own cloud image, given the
  download and the two keys, runs every command `INSTALL.txt` shows, as
  written, and then `atomos --version` and `atomos validate` on an example.
- **No fuzz crash is open** on the long fuzzing runs.
- **No known red stands** ([decision
  0438](decisions/0438-landing-until-1-0.md)): `cargo xtask __release
  request` signs nothing while the commit's `ci/quarantine.tsv` holds a
  landed red of security, and from 1.0 while it holds a row of either
  kind.
- **From 1.0 on every landing ran every stage, held by machine** (decision
  0438, point 8; roadmap M0.616, due before the release candidate of
  1.0): the start-set job refuses to serve a narrowed landing on a tree of
  1.0 or later, and the release of 1.0 is not made before that job stands
  -- the owner's wish that the end of the landing until 1.0 is never
  forgotten.

Beside these, and holding nothing back, the release step names what the
commit cites of a standard that may have moved on (CONTRIBUTING §7a rule
2): `cargo xtask __release request` reads the commit's table of cited
standards (`docs/specification/sources.md`, "Cited standards") and names
every row replaced, with the roadmap row that moves its citations, every
row of an older edition followed until a roadmap row moves it, and every
other row last checked at its publisher more than 60 days before,
which may have been replaced since. A row named is checked again, or its
move carried; whether a lapse of a standard of security should hold a
release is the owner's, not decided.

Only then is it moved onto the page, in one step; the page is written again,
with what was checked beside each release, and releases past their time are
cleared.

## Building your own atomos

You may build an atomos of your own -- with a changed kernel, another base
part or a changed program -- on your own machine. It is this repository
with two files of yours, built with the commands the project uses
([decision 0429](decisions/0429-an-own-atomos-is-the-same-tree-with-its-maker-s-two-files.md)):

- [release-key.pem](release-key.pem): the public half of your release
  key, one PEM block `PUBLIC KEY` of the composite key
  ([decision 0353](decisions/0353-the-composite-signature-s-forms.md)).
  Your programs trust this key and no other: they take the releases you
  sign and none of atomos's, and atomos's programs take none of yours.
- [system-name](system-name): the name your system goes by, on one line,
  of the characters `os-release(5)` allows in `ID=` -- `a` to `z`, `0` to
  `9`, `.`, `_` and `-`. A name with any other character stops the build,
  which names the file and the character. Your system says its name in
  `os-release`, at its console and in the firmware's boot menu, and its
  pretty name is atomos's name with yours beside it: `atomos (kestrel)
  0.1.0`.

Until the Debian package of a release is checked against the composite
key in `release-key.pem` (the block 03-releasebom2 moves it there), it is
signed with another pair, [release-key-ed25519.pem](release-key-ed25519.pem)
and [release-key-mldsa87.pem](release-key-mldsa87.pem), which the release
page, each release's `INSTALL.txt` and the installation check name. If
you publish packages, replace those two files with your own pair too;
otherwise your release page names atomos's keys.

Nothing atomos brings is compiled on a machine that runs it: your
release run compiles everything your release holds, and the machine that
runs it is your release machine. A changed kernel trusts your module
certificate, which your signer makes for each kernel release before the
build; a build never gets a key, and your signer signs its modules
(decision 0300 point 7). Files the tests compare against that write
atomos's name are blessed anew with `ATOMOS_BLESS=1`.

When you release your own atomos, it carries a name of its own, and the
name atomos only beside it: only the project's own releases are called
atomos alone. The licence grants no right to the name (Apache-2.0,
section 6).

**The project gives no support for an own atomos.** Its defects are its
maker's; the project's address is for atomos's own, and an own atomos's
`os-release` names no address of the project's (`HOME_URL`,
`BUG_REPORT_URL`).

A management plane takes only images of its own atomos version. A
managed project's images are built in its plane; where the plane cannot
build, an administrator builds the project's signed version with the
plane's own atomos version and hands it to the plane, which checks its
signature and rolls it out in its own order.
