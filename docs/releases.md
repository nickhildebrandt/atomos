# Releases

No release is published yet; this page says how one is made, and how to check
and install it.

A release of atomos is made by stage 3 on the publishing builder -- today
the release VM, `atomos-build4`, a build VM reserved for the release lane --
on a day on which every stage of the release tier passed there (no stage
failed, and no known defect was met; a stage's own skips do not hold it). A
release is built once: the release VM packages the programs stage 3 built
and tested, compiling nothing, and no second build is a condition of the
signature (the owner, 2026-12-24, D-20261224-0010). It is signed by the
owner himself, with his one release key, a file whose security he looks
after (Nick, 2026-12-23 06:52, D-20261223-0652-2), by one command he
starts at his own computer, which no machine reaches and none fetches for
(Nick, 2026-12-29 11:42, D-20261229-1147-8): he copies each request there
and its answer back, and puts the signed release on the ordinary web
space at his provider, where the website and the documentation lie, with
no server of atomos's behind it (Nick, 2026-12-27 15:26,
D-20261227-1526-9). Nothing signs without him. His command signs a
release's `SHA256SUMS` and `CHECKS.txt` only where the build's provenance
names the commit and the stage-3 run that tested it, and names exactly
the listed artefacts, and only where that run held the screen lock's
claims, since the screen lock is built before a release
(D-20261229-1348-3 as amended by D-20261230-0009)
([decision 0115](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as amended 2026-12-30;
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
| `atomos_<debian-version>_amd64.deb` | The Debian package ([decision 0069](decisions/0069-a-debian-package-for-debian-13.md)), for Debian 13 (trixie), amd64: the command line in `/usr/lib/atomos`, `/usr/bin/atomos` a link to it, and beside it the programs atomos puts into the images it builds (`atomos-init`, `atomos-keyring`, `atomos-dyndns`, `atomos-pools`, `atomos-testd`, `atomos-test-setup` (laid only in a test image's layer, as `atomos test`'s stand-in for atomos Setup), `atomos-update`, `atomos-feeds`, `atomos-ingress`, `atomos-trial-generator`, `atomos-layers-generator`, `atomos-connection-table`, `atomos-reflect`, `atomos-resolver-tls`, `atomos-time`, `atomos-power`); its completion scripts; the atomos Manual's HTML with its offline search, in `/usr/share/atomos/manual` and opened from `/usr/share/doc/atomos/html`, which `atomos` lays into every image with a desktop session, where each app's Help opens it; the atomos Desktop in `/usr/lib/atomos/desktop`, a tree rooted as an image is -- the compositor, the kit's apps, their desktop entries, message catalogues, icons and compiled settings schemas -- which `atomos` lays into every image with a desktop session, every file of it mode 644 so that the package depends on none of the desktop's libraries, which are the image's; the list of the crates each of those programs is built from in `/usr/lib/atomos/crates`, which `atomos` names beneath each program in every image's bill of materials; and `/usr/share/doc/atomos/copyright`, Debian's machine-readable copyright file: atomos's licence, the holders and licence texts of every crate the programs and the desktop's are built from, as each crate ships them, and of what mdBook builds into the manual's pages, its own front end, the scripts it bundles and Font Awesome's icons. `<debian-version>` is the release's version with its first hyphen a tilde, so that a nightly sorts before its release, and the revision 1: `0.1.0~nightly.20261213-1` |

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
the owner's command checks against the list and the commit. It writes
`CHECKS.txt` from the statement and the list, and signs it with
`SHA256SUMS`; the statement itself is published beside them unsigned,
named in `CHECKS.txt` by its SHA-256, so the signature covers it too.
Where anything in the statement is wrong or missing, nothing is signed
and nothing written: the command says why on the owner's terminal, and
the lane lays nothing out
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
key that confirms a release. It lies where he keeps it -- on his own
computer, or on a medium he keeps there (`<medium>/release-key`) --, his
own account's, mode `0600`. His command reads it as that account, never
as root (run as root it refuses), through atomos-secret's one reader of a
key of a fixed length: opened without following a link and judged on the
descriptor it opened -- a regular file, owned by the account that runs
the command, no permission bit for group or others, exactly 32 bytes. It
never copies, prints or logs the key, and holds it only while it signs
one request. The repository, the CI, the build VMs and their caches never
see it, and no machine reaches the owner's computer.

What the owner keeps in mind:

- **A backup copy, kept offline**, on a medium no networked machine
  holds, in a place only the owner reaches. The seed is the whole key: a
  copy of the 32 bytes is a copy of the key. This copy is the "backup key
  at most" of D-20261229-1147-8 as these pages read it (the registrar's
  reading, decisions-r3 R3-4 (3), not put to the owner): no second
  signing key is made or trusted.
- **Who can read it:** the owner's own account alone -- no other account
  of his computer, no agent's, and no backup of that computer that leaves
  his hands.
- **If it leaks:** the key's successor answers it. A successor to the
  release key is made with it, kept offline in a safe, and never signs an
  update; it alone may revoke the first key and put a new one in its place
  (Nick, 2026-12-27 19:36, D-20261227-1936-5; built by the block
  05-releasekeysuccessor). It is the only second key. The new key's
  public half goes into the repository (`docs/release-key.pem`) and its
  fingerprint on this page, and every release signed since the leak could
  have been signed by another.
- **If it is lost** and no backup is left: the same change of key by its
  successor, without a leak to answer for.

The public half is `docs/release-key.pem`, one PEM block `PUBLIC KEY`
(decision 0353), and the web space serves the same file. Until the owner
has made the key, the repository holds none, and no release is signed.
Its fingerprint, the SHA-512 of the key's DER form (decision 0353), is
written here when it is made.

The key sealed to the test laptop's TPM, of an Ed25519 and an ML-DSA-87
half ([release-key-ed25519.pem](release-key-ed25519.pem),
[release-key-mldsa87.pem](release-key-mldsa87.pem)), is a test key: it
signs only the test laptop's images, never a release. D-20261222-2202
asked its retirement before 2026-12-31; the owner's later D-20261229-0241
(2026-12-29 02:38) gave its end to the coordinator, whose ruling 4 of
2026-12-29 16:17 keeps it in service until 2027-01-02, to be retired in
writing that day, after the last image and after the owner is told. The
download page and each release's `INSTALL.txt` still name it until the
block 03-releasebom2 moves them to the composite key; its fingerprints,
the SHA-256 of each half's DER form:

| Half | Fingerprint |
| --- | --- |
| Ed25519 | `f4b9dbf34b0d34a37f02dc48d7118736b2aae8d56871426fa0b86bcbe4533554` |
| ML-DSA-87 | `2b988f43ee51741700d7a07f0d6426c49349d44439430b4a1f2f2ee5edca7e9c` |

Take a key from this repository rather than from a page that serves it:
the key is what makes the page's transport harmless.

## Setting up the owner's computer

The owner's steps, typed at his own computer as his own account; the
computer and the key's file are his. No agent's account is used there,
and nothing of the CI's driver runs there: its one program is the
signer, which he builds there and compares with a second build. Nothing
asks for root: no unit, no group, no exchange directory, no `sudo`. The
computer is set up once to build atomos, as [building atomos](building.md)
has it on Debian 13.

**The signer is built twice, on two machines that share nothing** -- a
build VM and the owner's own computer, each with its own clone of the
repository, its own toolchain as `rust-toolchain.toml` names it and its
own download of the crates `Cargo.lock` pins -- and used only where both
builds are the same bytes (the coordinator's ruling of 2026-12-28 on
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

Both say the same commit, and the two sums are compared by the owner.
Where they differ, the program is not used: the build is not repeatable,
which is a defect to be found and mended first. Where they agree, the
program built on his own computer, `<checkout>/target/release/atomos-release-signer`,
is the one he runs below as `atomos-release-signer`, by that path or
copied where he keeps his programs.

**Recommended practice: the medium holding the key is not attached while
cargo builds.** A dependency's build script runs as the account that
builds -- the owner's -- and the key's file is that account's: whatever a
build runs could read it while it is there. He builds and compares with
the key's medium away, and attaches it only to make the key or to sign.

The medium's file system keeps an owner and permission bits for each file
(ext4, for example): the command takes the key only from a file of the
account that runs it that no other account may read, and a file system
without them (FAT, exFAT) shows every file as the mounting account's with
the bits its mount options give, which says nothing of who may read it.

### Making the key

Once, on his own computer, as his own account. The file is made his
alone (`0600`) before a byte is in it, then filled with 32 random bytes:

```sh
install -m 0600 /dev/null <medium>/release-key
dd if=/dev/urandom of=<medium>/release-key bs=32 count=1 \
    iflag=fullblock status=none
```

-- and its copy, at once, onto the offline medium. Its public half, said
by the signer, and its fingerprint:

```sh
atomos-release-signer public <medium>/release-key > release-key.pem
grep -v -- '-----' release-key.pem | base64 -d | sha512sum
```

The file is committed as `docs/release-key.pem` and the fingerprint the
last line prints is written on this page.

Moving to another computer is the setting up above on the new one and
the key's file moved by the owner; moving the publishing builder changes
nothing here.

## Signing a release

Every step the owner's own; no machine moves the files. A step that
hands a directory over copies it whole under its name with `.part` and
then moves it to its name (`mv -T`, which refuses to move it into a
directory of that name still there), so that no reader ever sees half of
it. `<carrier>` is whatever he copies files with between the publishing
builder and his computer; `<place>` a directory of his own on his
computer.

1. **The request.** After a green stage 3 the release lane on the
   publishing builder (`cargo xtask __release request <commit> <build>
   <outbox>`, the outbox `~/.local/state/atomos-release/outbox` of the
   lane's account) checks the build against its commit and writes the
   request into the outbox as `request/`: its kind, the commit, and the
   build's `SHA256SUMS`, `provenance.json` and `claims` -- the claims the
   stage-3 run that tested the build answered, which the release VM's
   build read from that run's records and wrote beside its list, a table
   whose first row is `run<TAB><run>`, the run's name, then one
   `<claim id><TAB><verdict>` a row, and whose SHA-256 the statement
   records. Until the screen lock's claims are answered by the run under
   the ids below, the command below refuses every request. Until its
   answer is laid out, every run of the lane says that the request waits,
   and ends with 4. The owner copies it to his computer:

   ```sh
   cp -r ~/.local/state/atomos-release/outbox/request <carrier>/request
   ```

   and there:

   ```sh
   cp -r <carrier>/request <place>/request
   ```

   `<place>` is a directory of his own account's that no other account
   may write, and so is the request copied into it (a mask of `022` or
   `077`): the command reads nothing another account wrote or may write,
   and refuses, naming the path, where any of it is another's or open to
   another's writing -- never a drop place another account fills.

2. **The signature.** At his own computer, as his own account, the
   medium holding the key attached for this step alone:

   ```sh
   atomos-release-signer sign <place>/request <medium>/release-key
   ```

   The command checks the build's statement against the commit and the
   list itself, that the request's `claims` are the file the statement
   records -- by its SHA-256, so that claims written by hand are refused --
   of the run the statement names as having tested the build, and that
   they hold the screen lock's claims `desktop:lock/idle`, `desktop:lock/lid`,
   `desktop:lock/super-l` and `desktop:lock/held-until-unlock`, each with
   the verdict `ok` (D-20261229-1348-3 as amended by D-20261230-0009;
   decisions-r16 R16-1; roadmap M22.11). It shows on the terminal what it
   signs -- the commit and its version, the run, and each artefact by its
   SHA-256 -- before it opens the key. Where all of it holds, it writes
   `CHECKS.txt`, signs the list and `CHECKS.txt`, and writes the answer
   beside the request as `<place>/answer`, made whole as
   `<place>/answer.part` and moved into place. Where anything does not
   hold, it refuses: it says why on the terminal -- claims not recorded by
   their SHA-256, claims of another run by that run's name, each of the
   lock's claims missing or not held by its id -- and writes nothing. Where
   `<place>/answer` is already there, it refuses too and writes nothing:
   copy that answer back, or remove it to sign again. A run that was
   stopped leaves no answer -- the part it left is removed by the next
   run -- and is simply run again. Until the blocks 03-releaseverdict and
   03-releasesigner land, it checks the statement and the lock's claims it
   records alone; then the gate host's signed verdict over exactly these digests,
   the revocation list, the version rule and the log leaf appended before
   the signature leaves are checked by the same command. It ends with:

   | Status | Meaning |
   | --- | --- |
   | 0 | signed: the answer is in `<place>/answer` |
   | 1 | refused, and why |
   | 2 | failed: the answer could not be written; nothing handed over |
   | 3 | a usage error |

3. **The answer.** Copied back the same way, into the outbox:

   ```sh
   cp -r <place>/answer <carrier>/answer
   ```

   and on the publishing builder, as the lane's account:

   ```sh
   cp -r <carrier>/answer ~/.local/state/atomos-release/outbox/answer.part &&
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

The lane checks every answer with atomos's own verifier, the signer's,
before it lays the release out; the user's own command for it, `release
verify`, is the block 03-releasebom2's (roadmap M2.14). A first download
is checked with OpenSSL 3.5 or later alone (Q-410): each half of the
composite verified over its message representative M', as the oracle
test `openssl_s_commands_verify_each_half_over_the_representative` in
`crates/atomos-cryptography/src/signature.rs` runs them. In a directory
holding the release's files and the public half, `release-key.pem`
(`docs/release-key.pem`, the same file the web space serves), with
`openssl` and GNU coreutils:

1. **The key and its fingerprint.** The PEM block's DER, 2710 bytes --
   OpenSSL's ASN.1 reader takes the block off its armour, which its
   base64 decoder does not -- and its SHA-512, which must be the
   fingerprint this page shows:

   ```sh
   openssl version
   openssl asn1parse -in release-key.pem -noout -out key.der
   openssl dgst -sha512 -r key.der
   ```

2. **The key's two halves.** After the DER's header of 21 bytes the
   composite key is ML-DSA-87's 2592 bytes and then the P-384 point's 97
   (RFC 10073 section 4.1); each is given its own `SubjectPublicKeyInfo`
   by its fixed DER prefix (RFC 10073's Appendix C):

   ```sh
   { printf %s 30820A32300B060960864801650304031303820A2100 | basenc --base16 -d
     tail -c +22 key.der | head -c 2592; } > ml-dsa.der
   { printf %s 3076301006072A8648CE3D020106052B81040022036200 | basenc --base16 -d
     tail -c 97 key.der; } > p384.der
   ```

3. **The signature's two halves.** ML-DSA-87's 4627 bytes, then the
   ECDSA signature in DER:

   ```sh
   head -c 4627 SHA256SUMS.sig > ml-dsa.sig
   tail -c +4628 SHA256SUMS.sig > p384.sig
   ```

4. **M'.** The prefix, the composite's label, the context's length as one
   byte (22, octal `026`) and the context `atomos/release-sums/v1`, then
   the SHA-512 of the signed file:

   ```sh
   { printf %s CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512
     printf '\026%s' atomos/release-sums/v1
     openssl dgst -sha512 -binary SHA256SUMS; } > m.bin
   ```

5. **Each half verified over M'**, ML-DSA-87 under the composite's label
   as its context, ECDSA P-384 with SHA-384:

   ```sh
   openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey ml-dsa.der \
       -in m.bin -sigfile ml-dsa.sig \
       -pkeyopt context-string:COMPSIG-MLDSA87-ECDSA-P384-SHA512
   openssl dgst -sha384 -keyform DER -verify p384.der -signature p384.sig m.bin
   ```

   The first must say `Signature Verified Successfully`, the second
   `Verified OK`: **both halves must verify**, or the release is not
   taken.

`CHECKS.txt.sig` is checked the same way with `CHECKS.txt` in place of
`SHA256SUMS` in steps 3 to 5 and the context `atomos/release-checks/v1`,
24 bytes long (octal `030`): `printf '\030%s' atomos/release-checks/v1`.
Then every file against the list, `sha256sum -c SHA256SUMS`, every line
`OK`; and the `provenance.<host>.json` against the SHA-256 that
`CHECKS.txt` names for it (`sha256sum provenance.*.json`).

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

Only then does the owner copy it to the web space (above). No limit is
set on how often a release may be signed: a rate limit guards a signer
nobody watches, and with the owner at the key, signing each version by
his own command, it has no object (D-20261229-1147-8). These checks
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
