# Releases

A release of atomos is made by stage 3 on the publishing builder -- today
the release VM, `atomos-build4`, a build VM reserved for the release lane --
on a day on which every stage of the
release tier passed there (no stage failed, and no known defect was met; a
stage's own skips do not hold it). A release is built once: the release VM
packages the programs stage 3 built and tested, compiling nothing, and
no second build is a condition of the signature (the owner, 2026-12-24,
D-20261224-0010). It is signed with the release key, a file whose
security the owner looks after (Nick, 2026-12-23 06:52,
D-20261223-0652-2): the signer signs a release's
`SHA256SUMS` and `CHECKS.txt` only where the build's provenance names the
commit and the stage-3 run that tested it, and names exactly the listed
artefacts
([decision 0115](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md);
[how](ci.md#a-release-built-once-and-signed-as-tested)).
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
| `SHA256SUMS` | The SHA-256 of every artefact of the release's one build, as the build wrote it |
| `CHECKS.txt` | What the signature attests, written by the signer from the build's statement and `SHA256SUMS` alone, the same bytes from the same inputs: the commit and the version, the build -- the release VM, which packaged the programs a named stage-3 run tested -- and that run, its statement by its file's name and SHA-256, and the artefacts |
| `provenance.<host>.json` | The build's statement of how it built: an in-toto statement with SLSA's provenance, v1 -- the commit, the version, the lock list's hash, the toolchain, the surroundings, the builder and the stage-3 run. Unsigned: `CHECKS.txt` names it by its SHA-256 |
| `SHA256SUMS.sig`, `CHECKS.txt.sig` | `SHA256SUMS` and `CHECKS.txt`, each signed with the release key: Q-410's composite of ML-DSA-87 and ECDSA P-384 ([decision 0353](decisions/0353-the-composite-signature-s-forms.md)), the list under `atomos/release-sums/v1` and `CHECKS.txt` under `atomos/release-checks/v1`, so that a signature of one is no signature of the other |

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

## The release hosts

Three roles make a release, each bound to a host, so that a role moves to
another host by binding it there and nothing else
([decision 0115](decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as amended 2026-12-26; [how](ci.md#a-release-built-once-and-signed-as-tested)):

| Role | Bound by | Today | Does | Holds |
| --- | --- | --- | --- | --- |
| Publishing builder | `cargo xtask setup --for release-build` | `atomos-build4` (until 2027-02-28) | stage 3; the one build of the release; asks for its signature and checks the answer; builds the signer's host's two programs | what the release tier needs; an outbox the signer's host reaches by SFTP alone; the signer's program, to verify |
| Signer's host | the owner's steps below, from the rows of `release-sign` in `ci/tools.tsv`; no setup is for it | the owner's to name | fetches the request, signs, returns the answer; builds nothing and runs nothing of the CI's driver | the release key's file; the tier verdict's public key; the transport's SSH key; the signer's and the transport's programs, copied from the publishing builder |
| Publisher | `cargo xtask setup --for release-publish`, no row yet | not decided | serves the release's files (roadmap M2.27) | -- |

**Nothing reaches the signer's host.** It starts every connection, as an
account of its own that holds no key of the release's, and speaks SFTP
alone to the publishing builder, whose sshd holds that account to its
outbox. **No agent's account runs on the signer's host or holds a key to
it**: today every agent lane runs as the one workstation account that also
holds the build VMs' administration keys, the router VM's and the laptop's
keys, the mirror's push key and the cloud token, so that account, and any
account of a build VM, is never an account of the signer's host, and the
signer's program is the one process there that opens the key's file.

## The release key

A composite key, as every signature atomos makes ([Q-410](QUESTIONS.md#settled);
decision 0353): ML-DSA-87 (FIPS 204), which a quantum computer is not known
to break, and ECDSA P-384, which every tool has checked for decades, made
from one 32-byte seed; **both halves of a signature must verify**.

The key is **a file the owner keeps** (the owner, 2026-12-23 06:52,
D-20261223-0652-2): no hardware token and no security module. On the
signer's host it lies at `/etc/atomos/release-key`, root's alone (mode
`0600`); the signer's unit has the service manager load it into that
unit's own credentials directory, for the signer alone, which refuses it
where it is not root's or anyone but root may read or write it, never
copies, prints or logs it, and holds it only while it signs one request. The repository,
CI, the build VMs and their caches never see it. It signs every version,
fix or large, by itself once all tests and analyses are green, without a
second approval (D-20261223-0229).

What the owner keeps in mind:

- **A backup copy, kept offline**, on a medium no networked machine
  holds, in a place only the owner reaches. The seed is the whole key: a
  copy of the 32 bytes is a copy of the key.
- **Who can read it:** root on the signer's host, and the owner. No other
  account there, no agent, and no backup of the host that leaves the
  owner's hands.
- **If it leaks:** the key is replaced -- a new seed, a new public half in
  the repository (`docs/release-key.pem`) and its fingerprint on this page
  -- and every release signed since the leak could have been signed by
  another. A machine that trusts the old key keeps trusting it until its
  trust root changes: that change is roadmap M2.25's offline root, which
  says which keys count (held on the owner's answer J3). Until it is
  built, a leak is answered by a new key and the word said on this page.
- **If it is lost** and no backup is left: the same change of key, without
  a leak to answer for.

The public half is `docs/release-key.pem`, and the release page serves the
same file. Until the owner has made the key, the repository holds none,
and no release is signed. Its fingerprint, the SHA-512 of the key's DER
form (decision 0353), is written here when it is made.

The key sealed to the test laptop's TPM, of an Ed25519 and an ML-DSA-87
half ([release-key-ed25519.pem](release-key-ed25519.pem),
[release-key-mldsa87.pem](release-key-mldsa87.pem)), is a test key, for
tests only and signing no release, until 2026-12-31 (D-20261222-2202).
The download page still offers it until the page moves to the composite
key; its fingerprints, the SHA-256 of each half's DER form:

| Half | Fingerprint |
| --- | --- |
| Ed25519 | `f4b9dbf34b0d34a37f02dc48d7118736b2aae8d56871426fa0b86bcbe4533554` |
| ML-DSA-87 | `2b988f43ee51741700d7a07f0d6426c49349d44439430b4a1f2f2ee5edca7e9c` |

## Setting up the release hosts

What the coordinator runs, with the owner present for every step that
touches the key; the key's file and the hosts are the owner's. On the
signer's host the owner types every command at its console, the
coordinator reading them out: no agent's account is made there. **Nothing
is built on the signer's host and nothing of the CI's driver runs there**
(the coordinator, 2026-12-27): its two programs are built on the
publishing builder and copied, and what is installed is installed by
`install` and systemd's own tools, never by a program of atomos's run
with `sudo`.

On the publishing builder, once:

1. `cargo xtask setup --for release-build`: the release tier's tools, the
   transport's account, its outbox, sshd's rule for it, and the signer's
   and the transport's programs, built from the checkout and installed
   into `/usr/local/libexec/atomos` -- the signer to verify an answer, and
   both to be copied to the signer's host.
2. The signer's host's public SSH key, the content of
   `/etc/atomos/release-transport-key.pub` there, written to
   `/etc/atomos/release-transport.keys`, root's, mode `0644`: the one key
   the transport's account takes.
3. The release lane's account made a member of the outbox's group:
   `sudo usermod -a -G atomos-release <the lane's account>`.

On the signer's host, once, from the publishing builder's checkout of
the commit to be trusted (`<checkout>`) and its programs:

1. The packages of `release-sign` (sftp, and OpenSSL's library the
   signer links), then the programs and the jobs, copied, their sums
   compared with the same command's output on the builder:

   ```sh
   sudo apt install openssh-client libssl3t64
   scp <owner>@<builder>:/usr/local/libexec/atomos/atomos-release-signer .
   scp <owner>@<builder>:/usr/local/libexec/atomos/atomos-release-transport .
   scp -r <owner>@<builder>:<checkout>/ci/jobs jobs
   sha256sum atomos-release-signer atomos-release-transport
   sudo install -D -m 0755 -o root -g root -t /usr/local/libexec/atomos \
       atomos-release-signer atomos-release-transport
   sudo install -m 0644 -o root -g root -t /etc/systemd/system \
       jobs/atomos-release-fetch.service jobs/atomos-release-fetch.timer \
       jobs/atomos-release-sign.path jobs/atomos-release-sign.service \
       jobs/atomos-release-return.path jobs/atomos-release-return.service
   sudo install -D -m 0644 jobs/sysusers.d/atomos-release.conf \
       /etc/sysusers.d/atomos-release.conf
   sudo install -D -m 0644 jobs/tmpfiles.d/atomos-release-sign.conf \
       /etc/tmpfiles.d/atomos-release-sign.conf
   sudo systemd-sysusers /etc/sysusers.d/atomos-release.conf
   sudo systemd-tmpfiles --create /etc/tmpfiles.d/atomos-release-sign.conf
   sudo systemctl daemon-reload
   ```

2. The transport's SSH key, and the builder it reaches:

   ```sh
   sudo install -d -m 0755 -o root -g root /etc/atomos
   sudo ssh-keygen -q -t ed25519 -N '' -C atomos-release-transport \
       -f /etc/atomos/release-transport-key
   echo 'ATOMOS_RELEASE_BUILDER=atomos-release-transport@<builder>' |
       sudo tee /etc/atomos/release-builder
   ssh-keyscan -t ed25519 <builder> | sudo tee /etc/atomos/release-known-hosts
   ```

   the last line's key checked against the one read on the builder itself
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`).

### The owner's key step

**It waits for the gate's signed tier verdict** (D-20261223-0229; the
coordinator's ruling of 2026-12-27; the block releaseverdict, roadmap
M2.14): the release key signs a version by itself once all its tests and
analyses are green, and until the signer can check a verdict that says
so, signed by the gate's host over the tree's digest with the version, the
revocation list and a rate limit, nothing stops a lane on the publishing
builder from having a statement of its own signed. So the signer's unit
does not start without the verdict's public key
(`/etc/atomos/release-verdict-key.pem`): the manager starts no unit whose
credential is not there, and the signer refuses without it. The step is
taken once that block is green on stage 3, by the owner, on the signer's
host:

1. The key:

   ```sh
   sudo install -m 0600 -o root -g root /dev/null /etc/atomos/release-key
   sudo dd if=/dev/urandom of=/etc/atomos/release-key bs=32 count=1 \
       iflag=fullblock status=none
   ```

   -- the file made root's alone before a byte is in it -- and its copy,
   at once, onto the offline medium. Its public half, said by the signer
   as a dynamic user of its own, the key loaded for it as its unit loads
   it:

   ```sh
   sudo systemd-run --pipe --wait --quiet -p DynamicUser=yes \
       -p LoadCredential=atomos-release-key:/etc/atomos/release-key \
       /usr/local/libexec/atomos/atomos-release-signer public /etc/atomos/release-key \
       > release-key.pem
   ```

   committed as `docs/release-key.pem`, its fingerprint written above.
2. The tier verdict's public key, as the block releaseverdict says it is
   made, placed root's, mode `0644`, at `/etc/atomos/release-verdict-key.pem`.
3. The units started:

   ```sh
   sudo systemctl enable --now atomos-release-fetch.timer \
       atomos-release-sign.path atomos-release-return.path
   ```

Moving the publishing builder to another host is its three steps there
and the one line of `/etc/atomos/release-builder` on the signer's host;
moving the signer's host is its steps there and the key's file moved by
the owner.

## Checking a release

Each signature is the composite's, which OpenSSL's command does not check:
the check of a published release's two signatures with the public half is
atomos's own verifier's, the signer's, which the lane runs on every answer.
What a user checks, in a directory holding the release's files:

1. Check every file against the list: `sha256sum -c SHA256SUMS`, every line
   `OK`; and the `provenance.<host>.json` against the SHA-256 that
   `CHECKS.txt` names for it (`sha256sum provenance.*.json`).
2. In a checkout of the release's commit, `cargo xtask release verify
   <directory>`: every sum; the statement attesting the list and the
   commit the bill names; `SHA256SUMS`, `CHECKS.txt` and the statement the
   files the signer writes of that build; both signatures verified with
   `docs/release-key.pem` by the signer's verifier; and the bill and the
   guide the ones atomos writes for the package
   ([how](ci.md#what-a-release-says-of-itself)).

Each release's `INSTALL.txt` lists the release's files, the signatures
among them, shows the commands of step 1 and the installation, every one
marked with `$ `, and names step 2; the release step runs exactly the
marked lines on a new Debian 13 machine before it publishes anything
(below).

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
  byte for byte the published ones (roadmap M0.345).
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
