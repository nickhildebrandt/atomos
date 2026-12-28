# Releases

A release of atomos is made by stage 3 on the publishing builder -- today
the release VM, `atomos-build4`, a build VM reserved for the release lane --
on a day on which every stage of the release tier passed there (no stage
failed, and no known defect was met; a stage's own skips do not hold it). A
release is built once: the release VM packages the programs stage 3 built
and tested, compiling nothing, and no second build is a condition of the
signature (the owner, 2026-12-24, D-20261224-0010). It is signed with the
owner's one release key, a file whose security he looks after (Nick,
2026-12-23 06:52, D-20261223-0652-2), on his signing computer, which no
machine reaches and none fetches for: he carries each request there and
its answer back, and puts the signed release on the ordinary web space at
his provider, where the website and the documentation lie, with no server
of atomos's behind it (Nick, 2026-12-27 15:26, D-20261227-1526-9). The
signer signs a release's `SHA256SUMS` and `CHECKS.txt` only where the
build's provenance names the commit and the stage-3 run that tested it,
and names exactly the listed artefacts
([decision 0115](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as amended 2026-12-28;
[how](ci.md#a-release-built-once-and-signed-as-tested)).
No release is signed until the release set is a root of the epoch
generator (decision 0159's gap, the coordinator's of 2026-12-22), and
none before the owner has made the key and its public half is in the
repository (below). The owner moved the releases to the release VM on
2026-12-18 (~19:10, [Q-586](QUESTIONS.md#settled), amending Q-516); until
then the laptop made them itself. [Q-332](QUESTIONS.md#settled) had them
served by the laptop's release page on the home network; that page is not
built, and the web space takes its place (D-20261227-1526-9). How the web
space holds every version is the block 06-releasepublish's (roadmap
M2.14).

## What a release holds

| File | What it is |
| --- | --- |
| `atomos_<debian-version>_amd64.deb` | The Debian package ([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), for Debian 13 (trixie), amd64: the command line in `/usr/lib/atomos`, `/usr/bin/atomos` a link to it, and beside it the programs atomos puts into the images it builds (`atomos-init`, `atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-testd`, `atomos-test-setup` (laid only in a test image's layer, as `atomos test`'s stand-in for atomos Setup), `atomos-update`, `atomos-feeds`, `atomos-ingress`, `atomos-trial-generator`, `atomos-connection-table`, `atomos-reflect`, `atomos-resolver-tls`, `atomos-time`, `atomos-power`); its completion scripts; the atomos Manual's HTML with its offline search, in `/usr/share/atomos/manual` and opened from `/usr/share/doc/atomos/html`, which `atomos` lays into every image with a desktop session, where each app's Help opens it; the atomos Desktop in `/usr/lib/atomos/desktop`, a tree rooted as an image is -- the compositor, the kit's apps, their desktop entries, message catalogues, icons and compiled settings schemas -- which `atomos` lays into every image with a desktop session, every file of it mode 644 so that the package depends on none of the desktop's libraries, which are the image's; the list of the crates each of those programs is built from in `/usr/lib/atomos/crates`, which `atomos` names beneath each program in every image's bill of materials; and `/usr/share/doc/atomos/copyright`, Debian's machine-readable copyright file: atomos's licence, the holders and licence texts of every crate the programs and the desktop's are built from, as each crate ships them, and of what mdBook builds into the manual's pages, its own front end, the scripts it bundles and Font Awesome's icons. `<debian-version>` is the release's version with its first hyphen a tilde, so that a nightly sorts before its release, and the revision 1: `0.1.0~nightly.20261213-1` |
| `atomos-<version>.cdx.json` | The bill of materials of the package, CycloneDX 1.7 ([decision 0046](decisions/0046-cyclonedx-only.md)) |
| `INSTALL.txt` | The checks and the installation below, for that release, each command ready to type |
| `SHA256SUMS` | The SHA-256 of every artefact of the release's one build, as the build wrote it |
| `CHECKS.txt` | What the signature attests, written by the signer from the build's statement and `SHA256SUMS` alone, the same bytes from the same inputs: the commit and the version, the build -- the release VM, which packaged the programs a named stage-3 run tested -- and that run, its statement by its file's name and SHA-256, and the artefacts |
| `provenance.<host>.json` | The build's statement of how it built: an in-toto statement with SLSA's provenance, v1 -- the commit, the version, the lock list's hash, the toolchain, the surroundings, the builder and the stage-3 run. Unsigned: `CHECKS.txt` names it by its SHA-256 |
| `SHA256SUMS.sig`, `CHECKS.txt.sig` | `SHA256SUMS` and `CHECKS.txt`, each signed with the release key: Q-410's composite of ML-DSA-87 and ECDSA P-384 ([decision 0353](decisions/0353-the-composite-signature-s-forms.md)), the list under the namespace `atomos/release-sums/v1` and `CHECKS.txt` under `atomos/release-checks/v1` |

The version is the workspace's, a nightly pre-release of it named for the
day its commit was made, in UTC: `0.1.0-nightly.20261213`. The commit's
day, not the day of the build, so that a build of the same commit on
either side of midnight makes the same release.

The list the release key signs is the one the release's build wrote, of
the programs stage 3 tested. What is no artefact -- when and where it was
built, the run that tested it -- is said in the build's statement, which
the signer checks against the list and the commit. The signer writes
`CHECKS.txt` from the statement and the list, and signs it with
`SHA256SUMS`; the statement itself is published beside them unsigned,
named in `CHECKS.txt` by its SHA-256, so the signature covers it too.
Where anything in the statement is wrong or missing, nothing is signed:
the signer answers why, and the lane lays nothing out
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

A composite key, as every signature atomos makes ([Q-410](QUESTIONS.md#settled);
[decision 0353](decisions/0353-the-composite-signature-s-forms.md)):
ML-DSA-87 (FIPS 204), which a quantum computer is not known to break, and
ECDSA P-384, which every tool has checked for decades, made from one
32-byte seed; **both halves of a signature must verify**.

The key is **the owner's one file** (D-20261223-0652-2,
D-20261227-1526-9): no hardware token, no security module, and no second
key that confirms a release. On his signing computer it lies at
`/etc/atomos/release-key`, root's alone (mode `0600`); the signer's unit
has the service manager load it into that unit's own credentials
directory (`LoadCredential=`), for the signer alone, which refuses it
where its file is a link, not root's or open to any other account, never
copies, prints or logs it, and holds it only while it signs one request.
The repository, the CI, the build VMs and their caches never see it, and
no machine reaches the signing computer.

What the owner keeps in mind:

- **A backup copy, kept offline**, on a medium no networked machine
  holds, in a place only the owner reaches. The seed is the whole key: a
  copy of the 32 bytes is a copy of the key.
- **Who can read it:** root on the signing computer, and the owner. No
  other account there, no agent's, and no backup of that computer that
  leaves the owner's hands.
- **If it leaks:** the key's successor answers it. A successor to the
  release key is made with it, kept offline in a safe, and never signs an
  update; it alone may revoke the first key and put a new one in its place
  (Nick, 2026-12-27 19:36, D-20261227-1936-5; built by the block
  05-releasekeysuccessor). The new key's public half goes into the
  repository (`docs/release-key.pem`) and its fingerprint on this page,
  and every release signed since the leak could have been signed by
  another.
- **If it is lost** and no backup is left: the same change of key by its
  successor, without a leak to answer for.

The public half is `docs/release-key.pem`, one PEM block `PUBLIC KEY`
(decision 0353), and the web space serves the same file. Until the owner
has made the key, the repository holds none, and no release is signed.
Its fingerprint, the SHA-512 of the key's DER form (decision 0353), is
written here when it is made.

The key sealed to the test laptop's TPM, of an Ed25519 and an ML-DSA-87
half ([release-key-ed25519.pem](release-key-ed25519.pem),
[release-key-mldsa87.pem](release-key-mldsa87.pem)), is a test key, for
tests only and signing no release, until 2026-12-31 (D-20261222-2202).
The download page and each release's `INSTALL.txt` still name it until
the block 03-releasebom2 moves them to the composite key; its
fingerprints, the SHA-256 of each half's DER form:

| Half | Fingerprint |
| --- | --- |
| Ed25519 | `f4b9dbf34b0d34a37f02dc48d7118736b2aae8d56871426fa0b86bcbe4533554` |
| ML-DSA-87 | `2b988f43ee51741700d7a07f0d6426c49349d44439430b4a1f2f2ee5edca7e9c` |

Take a key from this repository rather than from a page that serves it:
the key is what makes the page's transport harmless.

## Setting up the signing computer

The owner's steps, typed at its console; the computer and the key's file
are his. No agent's account is made there, nothing is built there and
nothing of the CI's driver runs there: its one program, the signer, is
built elsewhere and carried, and what is installed is installed by
`install` and systemd's own tools.

**The signer is built twice, on two machines that share nothing** -- a
build VM and the owner's own machine at home, each with its own clone of
the repository, its own toolchain as `rust-toolchain.toml` names it and its
own download of the crates `Cargo.lock` pins -- and installed only where
both builds are the same bytes (the coordinator's ruling of 2026-12-28 on
decision 0115 as amended that day). The signer is the one program that
holds the key: a builder that is not what it should be could ship one
that signs any request, or lets the seed out through its signatures. A
sum noted on the machine that built the program proves only that its copy
arrived whole; two machines that share nothing agree only on what the
commit makes, as a release's own builds are repeatable
([building atomos](building.md), Q-328). On each of the two, in a
checkout of the commit to be trusted (`<checkout>`), built with the
release's flags, which write every path of the machine as a neutral one:

```sh
cd <checkout>
git rev-parse HEAD
(
    set -e
    . ci/release-flags.sh
    configured="$(release_build_config "$PWD")"
    mapfile -t release_config <<<"$configured"
    cargo build --locked --release "${release_config[@]}" \
        --package atomos-release-signer
)
sha256sum target/release/atomos-release-signer
```

Both say the same commit, and the two sums are compared by the owner. Where
they differ, nothing is installed: the build is not repeatable, which is a
defect to be found and mended first. Where they agree, the program built
on his own machine and the commit's jobs are copied onto the medium he
carries (`<medium>`):

```sh
cp target/release/atomos-release-signer <medium>/
cp -r ci/jobs <medium>/jobs
```

On the signing computer, once: OpenSSL's library, which the signer links;
the program, its sum compared with the two that agreed; its two units, its
group and its exchange directory; and the owner made a member of the
group, so that he can move requests in and take answers out:

```sh
sudo apt install libssl3t64
sha256sum <medium>/atomos-release-signer
sudo install -D -m 0755 -o root -g root -t /usr/local/libexec/atomos \
    <medium>/atomos-release-signer
sudo install -m 0644 -o root -g root -t /etc/systemd/system \
    <medium>/jobs/atomos-release-sign.path <medium>/jobs/atomos-release-sign.service
sudo install -D -m 0644 -o root -g root <medium>/jobs/sysusers.d/atomos-release.conf \
    /etc/sysusers.d/atomos-release.conf
sudo install -D -m 0644 -o root -g root <medium>/jobs/tmpfiles.d/atomos-release-sign.conf \
    /etc/tmpfiles.d/atomos-release-sign.conf
sudo systemd-sysusers /etc/sysusers.d/atomos-release.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/atomos-release-sign.conf
sudo systemctl daemon-reload
sudo usermod -a -G atomos-release <owner>
```

The membership counts from the owner's next login.

### Making the key

Once, on the signing computer. The file is made root's alone before a
byte is in it, then filled with 32 random bytes:

```sh
sudo install -d -m 0755 -o root -g root /etc/atomos
sudo install -m 0600 -o root -g root /dev/null /etc/atomos/release-key
sudo dd if=/dev/urandom of=/etc/atomos/release-key bs=32 count=1 \
    iflag=fullblock status=none
```

-- and its copy, at once, onto the offline medium. Its public half, said
by the signer as a dynamic user of its own, the key loaded for it as its
unit loads it:

```sh
sudo systemd-run --pipe --wait --quiet -p DynamicUser=yes \
    -p LoadCredential=atomos-release-key:/etc/atomos/release-key \
    /usr/local/libexec/atomos/atomos-release-signer public /etc/atomos/release-key \
    > release-key.pem
grep -v -- '-----' release-key.pem | base64 -d | sha512sum
```

The file is committed as `docs/release-key.pem` and the fingerprint the
last line prints is written on this page. Then the signer's path unit is
started, which starts the signer whenever a request is moved in:

```sh
sudo systemctl enable --now atomos-release-sign.path
```

Moving the signing computer is these steps on the new one and the key's
file moved by the owner; moving the publishing builder changes nothing
here.

## Signing a release

Every step the owner's own, with whatever he carries the files on
(`<medium>`); no machine moves them. A step that hands a directory over
copies it whole under its name with `.part` and then moves it to its
name (`mv -T`, which refuses to move it into a directory of that name
still there), so that no reader ever sees half of it.

1. **The request.** After a green stage 3 the release lane on the
   publishing builder (`cargo xtask __release request <commit> <build>
   <outbox>`, the outbox `~/.local/state/atomos-release/outbox` of the
   lane's account) checks the build against its commit and writes the
   request into the outbox as `request/`: its kind, the commit, the
   build's `SHA256SUMS` and `provenance.json`. Until its answer is laid
   out, every run of the lane says that the request waits, and ends with
   4. The owner copies it onto the medium:

   ```sh
   cp -r ~/.local/state/atomos-release/outbox/request <medium>/request
   ```

2. **The signature.** On the signing computer, as the owner, the request
   moved into the signer's exchange directory, given its group's write
   so that the signer can take it and remove it:

   ```sh
   cp -r <medium>/request /var/lib/atomos-release-sign/request.part &&
       chmod -R g+rwX /var/lib/atomos-release-sign/request.part &&
       mv -T /var/lib/atomos-release-sign/request.part \
           /var/lib/atomos-release-sign/request
   ```

   The path unit starts the signer, which checks the build's statement
   against the commit and the list itself, writes `CHECKS.txt`, signs the
   list and `CHECKS.txt`, and moves its answer in as `answer/` -- or a
   refusal, `answer/refused`, saying why -- in place of the answer of the
   request before, which it removes as it takes the new one. A signer stopped half way takes
   the request up again itself when it next starts; the journal says what
   it did (`journalctl -u atomos-release-sign.service`).

3. **The answer.** Carried back the same way, into the outbox:

   ```sh
   cp -r /var/lib/atomos-release-sign/answer <medium>/answer
   ```

   and on the publishing builder, as the lane's account:

   ```sh
   cp -r <medium>/answer ~/.local/state/atomos-release/outbox/answer.part &&
       mv -T ~/.local/state/atomos-release/outbox/answer.part \
           ~/.local/state/atomos-release/outbox/answer
   ```

   The next run of the lane has the signer of the commit check it against
   `docs/release-key.pem` -- every file the one written from the same
   build, each signature verified -- and lays the signed release out whole
   in the outbox as `release/`, every artefact held to the signed list as
   it is laid, every file readable by all, and ends with 0. An answer that
   is no signature of the release stays the commit's answer, and every run
   says so, until the owner removes the outbox's `answer/`. Where a newer
   build came while he carried it, the lane run for the newer commit asks
   nothing new while the answer stands, and says so: the lane run for the
   answer's commit (`cargo xtask __release request <its commit> <its build>
   <outbox>`) lays it out, after which the newer request is made.

4. **The web space.** The owner copies the outbox's `release/` as it is
   to the web space, under the release's version -- the directory
   `<version>/`, the version the first line of `CHECKS.txt` names
   (`atomos 0.1.0-nightly.20261213, commit ...`) -- beside the earlier
   releases, each under its own; the block 06-releasepublish lays the web
   space's tree of every version.

   ```sh
   head -n 1 ~/.local/state/atomos-release/outbox/release/CHECKS.txt
   ```

## Checking a release

<!-- The one text of the checks: the download page and the manual's page
"Verify a release" are made from this section (REQ-RELEASE-118), and a
release's INSTALL.txt is to be, once its writer is in the repository
(roadmap M0.345). -->

In a directory holding the release's files:

1. Check every file against the list of sums, and each
   `provenance.<host>.json` against the SHA-256 that `CHECKS.txt` names for
   it:

   ```sh
   sha256sum -c SHA256SUMS
   sha256sum provenance.*.json
   ```

   Every line of the first must end in `OK`, and each sum of the second must
   be the one `CHECKS.txt` names.

2. The signatures of the list of sums and of `CHECKS.txt` are the
   composite's, which OpenSSL's command does not check: the one check of a
   release's two signatures with the public half is atomos's own verifier's,
   the signer's, which the lane runs on every answer before it lays the
   release out. The user's own command for it, `release verify`, is the
   block 03-releasebom2's (roadmap M2.14).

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
  public key alone: the key's fingerprint, both signatures, the sums, the
  package holding exactly what it declares, and every program in it the
  same bytes as the tested one.
- **It installs as a user installs it** (`ci/release-install.sh`): a new
  Debian 13 machine, booted from Debian's own cloud image, given the
  download and the public key, runs every command `INSTALL.txt` shows, as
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

Only then does the owner copy it to the web space (above). These checks
still take the test key's two halves, as the download page does, until
the blocks 03-releasebom2 and 06-releasepublish move them to the
composite key and the web space's tree of every version (roadmap M2.14).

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
