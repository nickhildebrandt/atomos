# Debian's packages, fetched by atomos

How a package gets from Debian's archive to the program that installs it: who
checks it, who decides which ones, how they arrive, where they are kept and how
they are handed over.

The owner decided on 2026-12-12 that atomos gets a package front end of its
own -- parallel, cached, installing only what is needed, with no apt in the
image -- while the maintainer scripts keep running through Debian's own dpkg,
untranslated; that images are built from a lock list raised every day
rather than resolved against the mirror as it is; and that the build sandbox
becomes a facility with a cache per project and one across projects. It came
in three stages, all built:

| Stage | What | State |
| --- | --- | --- |
| 1 | **The fetch side**: verified by atomos, fetched at once, kept by content, handed to dpkg | Built, this page |
| 2 | The lock list kept with the project, raised daily, and every build taken from it | Built, [section 2](#2-which-packages-resolved-once-into-a-lock-list) |
| 3 | **The extractor**: atomos's own resolver and order, and the root laid from Debian's packages with no base image; apt runs nowhere; dpkg runs the scripts | Built (M15.21, M15.28), [section 5](#5-the-root-and-the-order-dpkg-installs-in) |
| 4 | **No tooling in the image**: apt, dpkg, debconf and Perl taken out after the last step (Q-402) | Built (M15.29), [section 6](#6-the-package-tooling-taken-out) |

"The extractor" is the whole of atomos's side: it fetches, verifies,
caches and orders; dpkg installs.

dpkg installs under the [sandbox](sandbox.md#two-processes-and-a-range-of-ids)'s
range of subordinate ids; nothing here touches it.

## 1. What atomos checks, and in which order

Nothing is used before it is checked, and nothing is checked against a key
that arrived with it (§13):

1. **The release files.** `InRelease` of the image's release, its updates and
   its security suite, each verified by atomos's own OpenPGP reading
   ([decision 0024](../decisions/0024-a-verifier-of-our-own.md)) against
   Debian's archive keyring, `debian-archive-keyring.pgp` as the release's
   `debian-archive-keyring` package ships it, which atomos carries beside the
   package module's code (Q-079): no tree is there yet to take it from. One past its `Valid-Until`, or dated in the
   future, is refused like a forged one.
2. **The indexes.** Each `Packages` index the verified release file names,
   fetched in its xz form by its hash, held to that hash compressed and
   unpacked, and only then read (`index.rs`,
   [decision 0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)).
3. **The packages.** Each `.deb` held to the size and SHA-256 that verified
   index names, before it is kept and before any program sees it -- whether it
   was fetched now or found in the cache.

This is the chain that existed before stage 1 (`upstream.rs`, `openpgp/`,
`index.rs`); stage 1 reuses it and adds no second one.

What the chain verified is read whole, as Debian Policy and Debian's
repository format write it, by atomos's one reader of Debian's formats
([decision 0273](../decisions/0273-debian-s-formats-read-once.md)), and
what does not read stops the build, naming where:

- **a release file** that is not one paragraph, whose `Date` or
  `Valid-Until` is not one line, or a line of whose `SHA256` is not a hash,
  a size and a path -- such a line is never passed over, since the index
  it names would then be one nothing holds to a hash;
- **an index** with a package that lacks a fact the build keeps (name,
  version, architecture, file, SHA-256), or whose name, version, `Source`,
  `Pre-Depends`, `Depends`, `Provides`, `Built-Using` or
  `Static-Built-Using` does not read -- a relationship that does not read is
  never taken to name nothing;
- **dpkg's status** in a tree a step made, which the record, the lock list,
  the audit, the notices and the tooling's removal read: a paragraph dpkg
  does not write is a database something wrote after dpkg.

Where Policy and dpkg differ, the reader is Policy's: stricter than dpkg in
a package's name (no upper-case letters, no `_`) and a version's
characters, which dpkg reads with a warning. An upstream version that does
not start with a digit, which Policy says only it *should*, is read.

## 2. Which packages: resolved once, into a lock list

A **lock list** is every package an image installs, each as
`(name, version, architecture, SHA-256, file)` -- the file being its path in
the archive's pool -- together with the state of the archive it was resolved
against: the release files and each index by hash, which is what the record
already carries ([the manifest](manifest.md), Q-328).

**The closure is resolved by atomos's own resolver**
([`atomos_engine::resolve`](../../crates/atomos-engine/src/resolve.rs)),
from the indexes this build verified, with Debian's semantics: each
package's one candidate, the newest version the suites name for `amd64` or
`all`; a relationship satisfied by a package the tree holds or one chosen
already, at a version its constraint allows, a virtual package by one that
provides it (Debian policy 7.5); of the alternatives of one that nothing
satisfies, the first that can be installed, a virtual package's provider of
the highest `Priority` and then by name. Relationships are taken in one
fixed order, so the same indexes and the same names give the same packages
on every machine. `Conflicts` and `Breaks` are dpkg's to refuse.

It is held to that by property tests (every relationship of what it chooses
satisfied, the order dpkg needs, the same answer for the same input in any
order) and fuzzed (`fuzz/targets/resolve.rs`). A **differential test**
installs the same root through plain dpkg, one package at a time in the
same order, and holds the two trees to each other
(`crates/atomos-engine/tests/offline.rs`).

Each package step resolves its share: what the step's install takes, given
the image as earlier steps left it -- dpkg's own database read from the
tree -- each an entry above. The build's
record holds the whole list of one image, and `atomos build --from-record`
builds from exactly it ([built from a record](../../manual/src/concepts/building-from-a-record.md)).

### The project's lock list

Every project keeps one lock list for all of its machines,
`atomos.project.lock`, beside `atomos.project.yaml` in its repository, so
that a build is reproducible from the repository alone. It is written by
atomos, a line a fact, in one order, so that a change to it is a diff of
the lines that changed:

```text
configuration <image> <sha256> <moment>
keys <image> <sha256> <moment>
vault <image> <sha256> <moment>
atomos <commit> <moment>
archive <the archive's state, as the record names it>
release debian/dists/trixie/InRelease <its Date> <moment>
index main/binary-amd64/Packages <sha256> <size>
index main/binary-hurd-amd64/Packages absent
release debian-security/dists/trixie-security/InRelease <its Date> <moment>
index ...
download <name> <address> <sha256> <size> <moment> <image>...
package <name> <version> <architecture> <sha256> <size> <path> <image>...
account <image> <name> <id>
```

- **Each image's configuration** by the SHA-256 of what the image is built
  from: its machine as it is assembled -- its own file, the project's blocks
  it is on, each variable's value where it reads it ([decision
  0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md))
  and a peer's data that reaches it, a tunnel's key or a neighbour's address
  -- in its one written form (`Config::canonical_form`: every field as
  serde's derive gives it, in CBOR's deterministic encoding, RFC 8949 section
  4.2.1, as atomos writes its own evidence; nothing of where a value is
  written, nothing the build binds from the keys), so that a line of another machine's file, or one it does not
  read, moves nothing of it; each file beside it its steps read; the restore
  orders beside its keys; and what it declares of whom its machine trusts and
  how it brakes (M9.76). No key material: the keys and the vault are inputs of
  their own. A build by default takes the configuration as it is and locks it;
  `--locked` refuses one the lock list does not hold, before anything is
  fetched, naming both digests and how to lock it (roadmap M9.78).
- **Each image's signing keys** by the SHA-256 of their public halves: the
  Secure Boot db certificate, the PCR policy key's public half, the public
  half of each pair of key material the image carries, and the SSH host
  authority and certificate bound into it. **Its vault**, where it carries
  one, by the SHA-256 of the encrypted file, which is sealed anew only when
  a secret in it changed. Nothing secret is digested, so nothing secret can
  be guessed from the lock list; a secret rotated moves the vault's moment,
  and with it the version. `atomos lock update --keys` takes the keys
  `atomos build --keys` does, so that a build with the same `--keys` is
  taken `--locked`; each is held as the configuration is.
- **atomos** by the commit it was built from, as `atomos --version` says it,
  or `unknown` where it knows none ([decision
  0068](../decisions/0068-every-program-names-its-commit.md)): another commit
  is another input, held as the configuration is.
- **The archive's state** is the one the record names (Q-328): each index
  by hash and size, and the date of the image's own suite. A release file's
  date is kept but is no part of the state for the other suites -- the
  security suite is signed again every day, naming the same indexes -- so a
  lock list whose suites only were signed again is unchanged, and a build
  of its state records the release files as it names them, whatever date
  the archive's carries when it is asked.
- **Each declared account's id**, by image and name, as a build gave it
  (Q-125 as amended 2026-12-24, REQ-PERM-185): a later build that would
  give it another -- its `uid` changed, or an account the image already
  has holding it -- is refused, naming both and the `uid` that keeps the
  first, so that no version moves the number its files on a pool or a
  mounted filesystem carry. An account no longer declared goes.
- **Each package** the union of the machines installs, with the images
  that install it: its path below the root of Debian's archives --
  `debian/pool/...` or `debian-security/pool/...` -- says whether it came
  from the security archive. The root's packages are packages like any
  other.
- **No host.** A release file and a package are named by their path below
  the archives' root, never by an address: which mirror serves them is a
  fact of the build machine, not of the project, and the same lock list is
  the same state whichever mirror a machine reached it through
  ([the archive's mirror](#the-archives-mirror), decision 0357).
- **Each download** a module's step takes from a publisher that signs
  nothing, by the name the module gives it, with the images whose steps
  download it ([below](#a-download-pinned-in-the-lock-list)).

**Each input has a moment, and an image's version is the newest moment of
its inputs** ([Q-325](../QUESTIONS.md), amended 2026-12-27; roadmap M9.78):
its configuration's, keys', vault's and atomos's, each release file's of the
archive's state and each download's its steps take, `20261209t0130z` in digits and small letters, which
the build writes into the image's `os-release` and so into its signed UKI
(M9.76). A moment moves only with what its input is, by one rule
(`Lock::advanced`): an input the lock list held before as it is keeps its
moment -- a suite Debian signed again naming every index as before is the
same input, whatever its new `Date` says, and so the same version -- and one
that changed, or is new, takes the later of its own moment and the first
second of the minute after the newest moment the lock list held before.

An input's own moment is where it says when it was made: a release file's
`Date`, and atomos's commit time, to the second, as `ATOMOS_COMMIT_DATE`
carries it (D-20261224-1426, [decision
0068](../decisions/0068-every-program-names-its-commit.md)). A
configuration, keys, a vault, a download and an atomos that knows no commit
say no such thing, and take the newest moment of those that do
(`Lock::dated`). **No moment is read from a clock** (D-20261223-0641-3): the
same inputs built on the same lock list are the same lock list, the same
version and the same bytes, on any machine and on any day.

| What changed, alone | Its moment | The version |
|---|---|---|
| Nothing; or a suite signed again, naming every index as before | kept | kept |
| An index of a suite -- a security update | the later of the suite's `Date` and the minute after the newest held | later |
| The configuration: a file, a variable's value, a file its steps read, a restore order, its declaration | the minute after the newest held | later |
| The keys' public halves | the minute after the newest held | later |
| The vault, sealed anew by a secret changed | the minute after the newest held | later |
| atomos's commit | the later of its commit's time and the minute after the newest held | later |
| A download's file | the minute after the newest held | later |

So a firewall rule mended, an administrator added, a secret rotated or an
atomos with a fix gives every image it changes a later version at once,
whatever Debian signs; a security update Debian signed before the newest
input the lock list held still moves the version on, rather than hiding
under that input's later moment; an image whose inputs are as they were
keeps its version; and no input changed moves one back. Two changes made
apart on one lock list -- on two branches of a project -- are each given the
same minute: `atomos publish` refuses the second image of that version,
naming the input that differs, and the second is built again on the lock
list the first left. The version is a function of the lock list alone:
equal lock lists are equal versions, and the build's record names every
input with its moment (`inputs`, [the record](manifest.md)).

**The version is not the build's epoch, nor when it was built.** The epoch,
`SOURCE_DATE_EPOCH` for every program a step runs, is the date of the
release's own suite's release file, which the archive's state holds
([Q-277](../QUESTIONS.md)) -- the base's date (D-20261224-1426): a
configuration changed alone keeps it, so every step it does not change comes
from the cache. When an image was built is its record's `built`, which nothing
of the image carries. Once atomos builds on its own base index rather than on
Debian's suites (stage B5, D-20261224-1426), the base is an input like a
release file today -- one line, by what it names, with its date as its own
moment -- and the rule above does not change.

`read` takes a lock list only as atomos writes it: a line out of its order, an
input without its moment, a state its release files do not make, or a byte of
somebody's own is refused naming the line, so that a lock list changed by hand
is never built from by mistake -- and so is one an earlier atomos wrote in
another form, by `atomos lock update` too: nothing before 1.0 is translated
([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)). Moved
away, the list is written anew by `atomos lock update`. The fuzz target
`read_lock` feeds it.

**Every build of a machine takes it.** The configuration, keys, vault and
atomos are locked as they are now, each changed one at its moment (above).
The archive is asked as it is now, and where its state is the lock list's,
everything comes from the archive; where the archive moved on, the release
files, the indexes and each package come from the mirror first and from
snapshot.debian.org at the lock list's state after it -- each still verified
as in section 1 -- and the build says
[`lock-behind-archive`](../warnings/lock-behind-archive.md). A state
published a moment ago may not be at snapshot.debian.org yet -- its files
are served when an import is done, all at once (measured: sixteen minutes
after one began). The build waits (`snapshot::Patience`) only where
snapshot.debian.org's own state shows an import due or under way: no import
since a release file signed less than six hours ago, its import period
(`snapshot::IMPORT_PERIOD`); or a 404 or 410 for a file of a release file's
directory from the newest import it lists of that archive, begun less than
six hours ago, which serves not even that release file
(`Snapshot::pending`). Otherwise -- an import listed after it, its release
file served, or an import begun a whole period ago and serving nothing --
the file is lacking, not late, and the build is refused at once with that
answer. A wait is asked again after 15 s, each pause twice the last, 30
minutes in all, each said with its reason and the moment the wait ends by
at the latest in the running step's line (an
INFO line of the log, laid out with `--verbose`; a wait is no finding, so
no catalogue warning), and refused after the bound with the last answer and how long it waited. A
package of the import is not waited for: its release file was served first.
The phases that can wait -- the release files' and the indexes' -- hold
the whole 30 minutes besides their own limits wherever the build's record
or lock list names a state, so that the wait, not a phase's limit, decides
when a build gives up on snapshot.debian.org; a build that names none never
waits, and keeps their own limits.
Where a lock list's release file comes from the archive rather than from
an import, no import served it first; a package that neither the archive's
pool nor the import has is then refused at once rather than waited for --
a small risk, since the archive keeps a package in its pool while any
suite names it.
Two modes:

- **By default** a package step's answer is taken as it is; what the image
  installs is pinned for it, what it no longer installs taken off, the file
  written back where it changed, and what changed said.
- **`--locked`** (CI and what is published) takes the lock list and nothing
  beyond it: a step that asks for a file the lock list does not pin for the
  image is refused before it is fetched, and so is an image that holds
  anything else or less. A project with no lock list is refused before
  anything is read, and so is a configuration, keys, a vault or an atomos
  it does not hold, before anything is fetched. The same holds for a
  [download](#a-download-pinned-in-the-lock-list).

**`atomos lock update` raises it** within the one release this atomos
builds on, never to the next: every machine of the project is built
against the archive as it is now, the first setting the state every other
is built on, into the cache rather than beside the project. It says which
images' configuration, keys or vault changed, whether atomos is of another
commit or none is held now, which
suites moved, which packages were upgraded, added, removed or moved between
images, and whether any change came from the security archive -- each
changed input at its moment by the rule above, taken from the file as it was
before; it writes the file and
exits 0 when anything changed, and exits 3, writing nothing, when nothing
did. A daily job (stage 2 of the decision: checked daily, rebuilt and
rolled out only when something is new) builds and rolls out on 0 alone,
and the diff it commits is the review. A machine key signing that commit
is a later block.

**The cache key** takes the archive's state, which a build of a lock list
takes from the lock list: an identical lock list is identical inputs, and a
step whose packages are the same is found in the cache whatever the mirror
holds now ([the cache](cache.md)).

### A download pinned in the lock list

Some files an image needs are not Debian packages, and their publisher signs
nothing: DB-IP's free country database, posted once a month at an address
that names the month. Nothing vouches for such a file but the hash of the
copy atomos first fetched, so that hash is what the lock list keeps.

A module asks for one in its step, `Step::laying(Wanted { name,
template, most, sha256, .. }, path, mode)`: a name of lower-case letters, digits and
hyphens, an `https://` address in which `{month}` stands for the month in
UTC as `YYYY-MM`, the most bytes it takes, and -- for a release the module
names by an address of its own, reviewed as it is -- the SHA-256 the
module pins itself (k3s's binary, [decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md)).
The plan refuses a name, address, bound or SHA-256 that is amiss -- a
SHA-256 beside an address that names the month among them -- and one name
wanted at two addresses or bounds: one name is one file for the project.
A release also names its version and its publisher's package URL without
a version (`version: Some("v1.37.4+k3s1")`, `purl:
Some("pkg:github/k3s-io/k3s")`), and what it carries that no reader of the
build opens (`carried`), and -- of a Go program -- the Go module it is
built as (`module: Some("github.com/k3s-io/k3s")`), which the bill names at
the release where the program's own build information says `(devel)`; the
plan refuses a version beside no SHA-256 of the module's or beside an
address that names the month, and a package URL or a Go module that
stands beside no version; the build stops where the program's build
information names another main module, or none.

**A download laid into the image as it is** -- k3s's program, DB-IP's
packed list -- is planned by `Step::laying(wanted, path, mode)` and laid by
the one call that lays one, `Build::lay(step, name)`, which hands its bytes
back to a module that makes more of them. The build names it in its record
(`downloaded`) from the plan, so that a step taken from the cache is named
as one that ran, holds the finished tree to it -- the bytes at its place
are the bytes pinned, or the build stops -- and reads a program's own Go
build information (`.go.buildinfo`) through the one reader of ELF. The
image's bill of materials names it as a component: its version (a
monthly file's month), its publisher's package URL at that version or
`pkg:generic/<name>@<version>?checksum=sha256:...&download_url=...`, the
SHA-256 and its place; a Go program's Go as `pkg:golang/stdlib` and every
module it links as `pkg:golang/<module>@<version>` within it, a
replacement in the place of the module it replaces (`atomos:replaces`);
what it carries unread as `atomos:carried`. Every ELF file of the finished
tree belongs to exactly one of a package (dpkg's list of its files), a
program atomos laid, a copy of the configuration's and such a download, or
the build stops naming it: a program no record names would be in no bill.

The step's input `download.<name>` holds what keys it:

- **Unresolved**, `unresolved <template> <most>`, in a plan that fetches
  nothing -- `atomos validate` -- so that a plan's inputs do not depend on
  the clock: the template, never the month filled in.
- **Pinned**, `<address> <sha256> <size>`, in a build: the file, not the
  month, keys the step, so a step is found in the cache for as long as its
  file stays pinned.

A build pins every download after it plans and before it keys a step, in a
stage of its own (`Pin downloads: <names>`):

- **A pin the lock list holds** at an address the template makes is taken
  as it is, and nothing is fetched: a project whose lock list pins its
  downloads (`atomos lock update`) builds them from its blob store and needs
  no publisher's server, nor its month still posted.
- **By default**, where it holds none, atomos fetches this month's address
  and, where that answers 404 Not Found, the month before's -- the publisher
  has not posted this month's yet -- and nothing further back. Any other
  answer fails the build, naming the download, the module and the address;
  so does a file larger than the module takes. A fetch is bounded as the
  fetcher bounds every file of no known hash
  (`atomos_oci::fetch::Settings::longest`): a host that sends nothing for
  30 seconds, before its answer or within its body, stood still and is asked
  again; a body slower than 128 KiB a second over the length the host names
  is given up; and once the fetch's time -- one request lost and asked
  again, and the module's most bytes at 128 KiB a second -- has passed, it
  asks no more. Each is said with the address, the bytes that came and how
  long. The stage's limit is that time for each download -- for one that names
  the month, one request lost and one answered more, the 404 its month
  before is asked after -- so the build says the fetcher's reason, never
  the stage's limit. What arrives is kept in the
  [blob store](cache.md) by its SHA-256 and pinned for the image, and the
  lock list says it was added, as it says a package.
- **`--locked`** fetches nothing it does not pin for the image: a step whose
  download the lock list does not pin for it, or pins at an address its
  module no longer asks for, is refused naming the step, the lock list's
  file and the command that pins it; and so is a download pinned for the image that no step of
  it downloads any more.
- **`atomos lock update`** fetches every download afresh, as a build with no
  pin does, and says which were repinned, added, removed or moved between
  images.
- **A release its module pins** is held to that SHA-256 at every one of
  these: a file fetched that is another fails the build, naming both
  hashes, and a pin of the lock list that is another is no pin of it -- a
  build that keeps the lock list fetches the file again, and one held to
  it is refused, naming the hash it pins. So a lock list kept anew never
  pins, at a reviewed release's address, a file nobody reviewed.
- **A download a module declares reviewed** (`Reviewed::Sha256`, decision
  0275 as amended 2026-12-28) is held to its review the same way where it
  is fetched; a pin of the lock list that names another hash is refused,
  naming both hashes and the module, before anything is fetched -- by every
  build, one that keeps the lock list as much as one held to it. A download
  declared unreviewed takes the lock list's pin.

As the step runs, the module has the bytes only by laying them,
`Build::lay(step, name)` -- only a download, or a file of one, as its
planned step lays it, whatever step a module hands the build. They come
from the blob store, or are fetched again from the pinned address where the
store holds them no more, and either way are held to the pinned size and
SHA-256 before the module sees a byte: a publisher that posted a different
file under the same address fails the build, never changes the image.

**A file of a release's archive.** Where a publisher releases the file a
module wants only inside an archive -- Noto's faces, each in its project's
release ZIP ([faces](../desktop/faces.md)), and etcd's program, which a seat
of the sites' agreement group runs -- the download is the archive,
pinned as above, and the module names the file in it, `Entry { name, size,
sha256 }`, says at the plan where it lays it,
`Step::laying_entry(wanted, entry, path, mode)`, and lays it by the one call
that lays a file of a download, `Build::lay_entry(step, name, &entry)`: the
record's `downloaded` and the image's bill name the file laid -- its place,
its own SHA-256, its name in the archive as the subpath of the archive's
package URL -- never the archive. The archive is
read from the blob store's file, fetched into the store first where it is
not there -- streamed and kept, never read whole into memory: its size and
SHA-256 are held to the pin before any entry of it is read; its central
directory is read by atomos's own reader of ZIP (decision 0135); the one
entry whose name is the file's, compared whole and never used as a path,
is taken; its size, as the directory says it, is held to the size pinned
before its data is read, and its data is streamed out no further than that,
then held to the file's own SHA-256. The step's input `entry.<download>`
holds the file's name, size and SHA-256, so that its key covers them as it
covers the archive's pin. An archive is a build's cost alone, fetched once
for each version pinned and kept in the build's store; what reaches the
image is the file. Pinning an archive anew -- a build that keeps the lock
list and finds no pin of it, `atomos lock update` -- fetches it as every
download is fetched there, whole, before it is kept.

### One object of a Git repository

Where a project publishes the file a module wants in its repository alone,
as no asset of a release -- noto-emoji's colour emoji in their vector form
([faces](../desktop/faces.md)) -- the download is that one file, one object
of the repository (D-20261230-2239). The module pins it whole,
`Wanted { git: Some(GitObject { tag, commit, path, object }), .. }`: the
repository's `https://` address, an approved host's, as the template; the
release's tag and the commit the tag names; the file's path at that commit;
the object's Git name; and, as for a release ([decision
0148](../decisions/0148-k3s-the-cluster-of-a-site.md)), its size as the most
it takes and its SHA-256. Git's SHA-1 names find the object; atomos's
SHA-256 protects it (the cryptography standard of 2026-12-13). The lock list
pins it as every download, at the repository's address, and the step's
input `download.<name>` is that pin.

The build asks the host by Git's protocol version 2 over HTTPS, through the
build's one fetcher: the advertisement, `GET
<repository>/info/refs?service=git-upload-pack` with `Git-Protocol:
version=2`, is refused unless it says `version 2` and offers `ls-refs` and a
`fetch` that names `filter` and `shallow`; each object is then asked alone,
`POST <repository>/git-upload-pack` with `command=fetch`, one `want`,
`filter tree:0` -- the host sends the object wanted by its name and nothing
it reaches -- and, for a commit, `deepen 1`. The answer's `shallow-info` is
read past, its pack read by its side band (1 the pack, 2 the host's progress,
ignored, 3 the host's refusal, said), and the pack is held to exactly one
object of the kind and name asked for: a delta, a second object, a byte
past the object, a checksum that differs or an object larger than the most
the module takes is refused, naming why (`atomos-git-object`, the one
reader of the protocol's answers and of such a pack).

- **Pinning** -- a build that keeps the lock list and finds no pin of it,
  `atomos lock update` -- walks to the file: the tag asked by `ls-refs`, held
  to the commit the module pins; that commit, then each tree on the path,
  each fetched alone and held to its Git name recomputed from its bytes; the
  path's last entry a file whose object is the one the module pins. The
  walk is said (`git-object-walked`), and the object is fetched and held as
  a build holds it.
- **Building** fetches the object by its name alone, streamed into the blob
  store's arriving file as it is inflated -- never more than its size --,
  then read back and held to the size and SHA-256 pinned before anything
  reads it; it is kept in the store by its SHA-256, and a later build is
  given it from there without asking the host. A fetch cut off, or of
  another file, keeps nothing, and its arriving file is removed.

## 3. Fetched ahead, by one scheduler

Every package a build installs is fetched by the invocation's one fetch
scheduler (`atomos_oci::fetch::Fetcher`, PF-3), which every source goes
through; the manual explains it for a reader
([how a build fetches](../../manual/src/concepts/how-a-build-fetches.md)).

1. **Asked for ahead.** Once the indexes are read and the catalogue made,
   the build works out the first step the cache will not serve
   (`run::first_to_run`), and walks the plan from there as the resolver
   will (`supply::ahead`): the root each installing step lays and the
   packages each adds. Every package of every step that will run is asked
   for at once, each with the index of the step that needs it; a lock
   list's admission filters them as it filters the step's own. Nothing is
   asked for a step the cache serves.
2. **Waited for by the step.** A step's hand-over (`Pool::hand_over`) asks
   for its own packages again -- a no-op for those already queued -- and
   waits for each (`have`), which moves it to the front of its queue.
3. **Per host, sixteen connections from the start** (`fetch::controller`),
   fewer only on evidence: a `429`, or a `503` with `Retry-After` or
   within 30 s of another, halves the number, and so do lost transfers
   beyond one in eight of eight or more; one reduction an epoch, a
   transfer begun before the last change being no evidence, each ending
   judged as it arrives, before any probe. Endings are counted for 30 s at
   least; a count that ends healthy begins afresh, and doubles the number
   where eight transfers or more ended in it (a number never used is not
   probed, RFC 7661), one with too many losses goes on. The quiet doubles
   with each probe refused or lost in a row, up to 8 minutes, and a probe
   borne clears it. snapshot.debian.org is held to two.
4. **Large files in four ranges**, sixteen mebibytes and more, joined
   into a file of their own; the first range alone first, so that a server
   without ranges is asked once -- the other three as soon as its answer
   is the range asked, while its body still arrives.
5. **Streamed, verified, resumed.** Into `.<sha256>.<start>.partial` beside
   the place, locked against a second build; asked again from its last
   byte when cut; hashed as it is on disk after its last byte, and renamed
   into place only when its size and SHA-256 hold and its lock is still
   held. The lock, `.<sha256>.lock`, the cache's own
   (`atomos_cache::arriving`), is held from the first byte to the rename,
   so a second build sharing the cache waits for the file or goes on from
   where the first stopped; the cache's collection takes away what a killed
   build left only holding that lock itself. A package this build asked
   for ahead that cannot be had stops this build's transfers -- those no
   other build of the invocation wants -- and no other build's: a build
   that is going to fail says so before it fetches what it will not use
   (§13, both paths).
6. **Untrusted answers.** A range is used only where its `Content-Range`
   names exactly the bytes asked (`fetch::range::judged`, without
   overflow); any other answer to a range marks the host as one without
   ranges, whose files are fetched whole from then on. At most five
   redirects, never from HTTPS to plain HTTP; a `Retry-After` is followed
   for up to a minute. A file that comes out other than its hash says is
   asked of the next place, from its first byte, as a `404` or `410` hands
   it on: a package of Debian's comes from Debian's own network after the
   mirror served something else (decision 0357, which answers M15.36's
   question). Where no place gives it as it should be, the build fails,
   naming each.
7. **On a slow line, by the fetcher's word** (packagefloor, M15.139,
   [measurement 0452](../measurements/0452-the-packages-on-a-slow-line.md)).
   The slowest *line* waited out is 128 KiB a second
   (`client::SLOWEST`), and each body is held to its share of it: the floor
   over the transfers that share the line as it is asked, to every host --
   those in flight and those queued that start at once, so the first of a
   burst counts the whole burst (`Settings::shared`) -- by the one bound
   the HTTPS client sets on its body (`atomos_https::Bound`); a body that
   stands still is given up after 30 seconds as before. A body slower than
   its share is asked again from its last byte, and the file's last attempt
   says the address, the bytes that came and their rate, as every body
   that ends early does. A body its host cut short after a read's chunk
   (256 KiB) or more that came at its share or faster, where the next
   request goes on from them, is asked again at once and spends no
   attempt -- as is one more transfers joined after it began, which its
   bound ended while it kept pace with its share then; a cut under a chunk
   spends one, so a server that resets every
   answer after its first segment is given up after four paced attempts: on shaped lines of 6 Mbit/s
   and below deb.debian.org ended slow answers 0.1 to 24.6 MB in, and at 1
   Mbit/s four of them in one range gave the kernel up while each brought
   its bytes; each such attempt carries its time's worth of the file at
   the floor, so they end with it. Held each to the
   whole floor, sixteen transfers on a steady 2 Mbit/s line gave the
   desktop's packages up while the line brought 229 KiB a second.
   **A stage's clock leaves its waits for files out.** A step's limit is
   its own work, and its packages' unpacking at a measured rate
   (`watchdog::allowance`); while it waits in `have`, its clock stands
   (`fetch::Waits`), but for a silence past the longest the fetcher goes
   without a byte and still fetches (`Settings::silence`, 42 min 30 s for
   a package: every attempt's hops and redirects unanswered, its body
   standing still, the longest pause, and one round waiting for a
   connection). So bytes that still come are no hang, a wait whose bytes
   stopped ends by the fetcher's word, naming what it waited for, and a
   build on a line too slow even for the fetcher ends by that word too --
   never by the stage's limit. The stage's report, should it come first,
   names the address, the bytes and their rate as well. A build whose
   packages arrived ahead waits for nothing, and its scripts are held as
   tightly as before: no fetching allowance pads a step's limit any more.
   The same bound holds a build waiting for another's writing
   (`Error::Held`).

The order of the old path -- each package of eight mebibytes or more alone
over a fresh connection, then the rest four at once, step by step -- is
gone with it: its reason, a kept connection that shared the line keeping
only a share of it ([measurement 0085](../measurements/0085-packages-fetched-at-once.md)),
does not hold for ranges over fresh connections, and the step-by-step
rounds left the line idle while steps ran
([measurement 0101](../measurements/0101-one-fetch-scheduler.md)).

### The archive's mirror

Which mirror a build fetches Debian's archives from is the build machine's
(roadmap M15.58, Q-571, Q-635; decision 0357), and the manual explains it
for a reader ([from the nearest
mirror](../../manual/src/concepts/how-a-build-fetches.md#from-the-nearest-mirror)).
In short:

- **Named or raced.** `ATOMOS_MIRROR` names a machine's own mirror of
  `debian`, standing alone (`mirror::race::read`, fuzzed by
  `read_mirror_setting`); `debian-security` named is refused
  (D-20261221-0750), and a named mirror whose newest release file is more
  than a week old is warned of at every build (`mirror-behind`). Where it names none for `debian`, the
  build races Debian's network against `ftp.<country>.debian.org` of the
  time zone's country (`mirror::race::race`): the first answer that
  verifies and is as new as the network's wins and is taken by the build
  as verified, the others are stopped (`Fetcher::stop`), and the winner is
  kept in the build cache for a week, or an hour where the network could
  not hold it (`Cache::remember_mirror`). `debian-security` is never
  raced.
- **Held to Debian, not to the mirror.** A release file is taken only of
  the suite its path names (`upstream::Error::OtherSuite`) and only as new
  as the newest this machine took of it and the lock list's
  (`upstream::Error::Older`); every index is fetched by its hash, every
  package held to its hash; a mirror's answer that does not hold is passed
  over for Debian's network (`mirror::Mirrors::fetched`) and said, warning
  `mirror-passed-over`.
- **Paths, not addresses.** The state, the lock list, the record and the
  pool name files below the archives' root (`mirror::is_path`); a bill of
  materials names a package's distribution at Debian's network
  (`mirror::address`), the same whichever mirror served it.

## 4. Kept by what they are, for every project

**The pool** is `packages/pool` in the build cache -- `$XDG_CACHE_HOME/atomos`,
or `~/.cache/atomos`, or `--cache` ([the cache](cache.md#where-it-is)) -- and
holds each `.deb` once, as `<sha256>.deb`:

- **Global.** Every build and every project on the machine shares it: two
  projects that install the same `libc6` keep one file. The name is the hash
  the signed index gives, so the same bytes are found under the same name
  whichever archive, suite or project asked for them.
- **Verified, not trusted.** A file found there is held to its size and hash
  before it is handed over; one that does not hold is fetched again.
- **Kept while a record uses it** ([the cache](cache.md#it-does-not-grow-without-bound)):
  every file a build hands to a step is in that build's root, so a package
  that left every image goes at the next collection, and one a kept record
  names stays; a file handed over is used. A file being written has a name
  starting with a dot, which nothing counts or hands over, and is renamed
  into place whole.

**The index of a project into the pool is its lock list.** It names every
package by `(name, version, architecture)` and gives each the hash the pool
keeps it under; a second index beside it, in the cache, would be a second
answer to the same question, which can disagree with the first. What the
build machine keeps per project is therefore nothing but that list; what it
keeps across projects is the pool, each index as it was fetched (`blobs/`,
by the hash of its xz form the release file names) and the tables read of
them (`steps/`, by each index's hash).

A cache from before stage 1 holds `packages/archives`, which nothing reads or
counts any more; it can be deleted.

## 5. The root, and the order dpkg installs in

**No image starts from a base image** (Q-375, Q-400). The first step of
every image lays a **root**: every package the indexes name `Essential: yes`
or `Priority: required`, and what they need -- the set debootstrap's
`minbase` and mmdebstrap's `required` install, from which Docker's own
`debian` images are made. The same root, at the lock list's state, is the
environment a step that builds from source runs in ([the
facility](../modules/zfs.md)).

dpkg installs it, and every package after it, as debootstrap does:

1. **The essential packages' files are laid** into the empty tree by the
   extractor, so that dpkg, the shell and the C library are there to run.
   Each path goes through the links laid before it, as the kernel walks
   them, and a directory on the way that no package has named yet is made;
   one made below a link that names nothing yet is said, with the package,
   the path and the link
   ([`directory-made-for-a-link`](../warnings/directory-made-for-a-link.md)).
   A path that goes round the links, or names itself by a `.` or `..`, is
   refused with the package.
2. **One `dpkg --install --force-depends`** of the essential packages, in
   the order of their pre-dependencies: their scripts run, and dpkg's
   database names them.
3. **One `dpkg --install` per batch** after them: a package goes in a batch
   after every package it `Pre-Depends` on, and in no batch before one it
   `Depends` on, as dpkg needs.

Why dpkg installs every package rather than a faster unpacker of atomos's
own, and what each phase costs, is
[measurement 0091](../measurements/0091-a-root-from-debians-packages.md): an
unpacker of our own was neither identical nor clearly faster, and the
syncs dpkg makes cost nothing in the sandbox's overlay.

**What the packages are handed over in** is a directory of the build's own
beside its tree, bound at `/var/cache/atomos/packages`: each package a copy
of its own, under its file's name in the archive -- a clone sharing the pool
file's blocks where the filesystem can (Btrfs, XFS, and ZFS where its block
cloning is on, which an atomos machine turns off while OpenZFS's #19739 is
open: [block cloning off](../modules/storage.md#block-cloning-off)), which
costs nothing, and written out where it cannot. Never a second name for the pool's
file: the programs in the sandbox own what they see, and through a link one
build's maintainer script could change what another build is handed. A test
plays exactly that attack (`handed_over_from_the_pool`,
`crates/atomos-engine/tests/sandbox.rs`). Because the directory is the
build's own, nothing is shared between builds that run at once and nothing
queues.

**No service starts while dpkg runs** (M15.30): before every run the
package module writes its own `/usr/sbin/policy-rc.d`, `exit 101`, which
`invoke-rc.d` and `deb-systemd-invoke` ask before they start, stop or
restart anything, and it takes it away after: no step's result, and so no
image, holds it, and an expectation of every image says so
(`system:services/no_start_policy`).

What the maintainer scripts enabled does not stay enabled: **a plain package
brings programs; a service runs only through a module** (Q-398), declared
in the image's preset: an `enable` line for each unit a module runs, and
`disable *` last. After every install the package module applies it to the
units the packages ship, as `systemctl preset` does -- each link a script
made to start a unit no line enables goes, a service, a socket, a timer or a
path unit alike -- and a module that runs a unit decides and enables it
([the apt module](../modules/apt.md#a-plain-package-brings-programs)). At its
end the build reads the preset against the units the packages ship to be
enabled and says, once per unit a package of the `packages` list brought and
no module of the configuration decides, that it left the unit disabled -- a
[notice](../warnings/package-unit-disabled.md), not a warning, naming the
module that runs it. It is read from the tree, so a step from the cache says
it too; `atomos validate` does not say it, as what a package ships is known
only from the package, which validate never reads.

### A Debian environment: the root as a function of its inputs

The same root, laid outside an image, is a **Debian environment**
(`atomos_engine::environment`; the owner's order of 2026-12-24,
D-20261224-0205): the build environment the base's GNU part is built in
(Debian stable), and the
start of a person's development environment. It is one function of three
inputs -- **a variant, the packages named, and the lock list's state of the
archive** -- and gives the root and the key it is kept under:

| Variant | Starts from | As mmdebstrap's |
| --- | --- | --- |
| `essential` | every package `Essential: yes` names, and what it needs | `--variant=essential` |
| `required` | the same, and every package `Priority: required` names, and what they need: every image's root | `--variant=required` (debootstrap's `minbase`) |

The names are installed into it with what they need, as a step installs
them. mmdebstrap's `buildd` is the essential variant with `apt` and
`build-essential` named.

- **One way.** The release verified, the indexes read, the packages chosen,
  fetched and held to their hashes, laid by the extractor and installed by
  dpkg -- every one of them the code an image's root is laid by -- and kept
  through the one place every result of the store passes
  (`atomos_engine::facility::recipe`). Nothing of it is a second path. A
  recipe of the build facility (OpenZFS, the XDP ingress program) takes its
  environment the same way (`Facility::kept_environment`), at the state the
  image's build verified; an image's own root is still laid by the package
  step in the image, until the images leave it (M24.3).
- **Kept by what it holds.** Its key is the laying module's epoch, the
  variant, the date of the archive's state -- what every program run in it
  stamps as `SOURCE_DATE_EPOCH`, `/etc/shadow`'s days among them (Q-277) --
  and every package of it by name, version, architecture and SHA-256: not
  the archive's whole state, so that an update of a package the
  environment does not hold lays nothing again while the lock list's state
  stays. A second environment
  with the same packages is taken from the store, the one every recipe's
  result is kept in (D-20261224-0138-5); a root that holds a package its
  list does not name is refused before it is kept.
- **Nothing half.** It is kept aside and renamed into place, so that a run
  cut off leaves nothing under the key, and its key is held while it is
  laid, so that two builds at once lay it once.
- **Against mmdebstrap** -- the same order, no apt, no sync, a store --
  faster cold and warm, the same packages laid: medians of nine rounds,
  cold 6.1 s against 7.1 s for the essential set and 10.4 s against
  12.6 s for buildd's; warm 0.73 s and 0.76 s against 7.2 s and 11.8 s,
  the root kept against mmdebstrap's kept packages, which it lays again
  ([measurement 0330](../measurements/0330-a-debian-environment-against-mmdebstrap.md)).

## 6. The package tooling taken out

**A finished image carries no package tooling** (Q-402, [decision
0064](../decisions/0064-the-package-free-image.md)): apt, dpkg and its
database, debconf, ucf, adduser and the Perl they bring are build-time
things. After the inventory -- `manifest::installed`, the last reader of
dpkg's database -- and before the tree is packed, the build's own stage
*Remove package tooling* (`atomos_engine::tooling`) takes them out, by
Debian's semantics and from dpkg's own records, read before dpkg goes:

1. **dpkg has nothing left to do, or the build stops.** Every package is
   installed (or held), none has a trigger pending or awaited, nothing is
   activated and unrecorded (`triggers/Unincorp`), nothing is in dpkg's
   journal (`updates/`). Afterwards nobody could finish it.
2. **What goes is decided from the packages' relations**, as dpkg's status
   file says them: apt, `sqv`, `gpgv`, `debian-archive-keyring`, dpkg,
   debconf, ucf and adduser, with every package of Priority `optional` that
   only what goes depends on (`libapt-pkg7.0`); and Perl -- `perl-base` and
   the modules of the archive's `perl` section that depend on it, debconf's
   -- where no package that stays needs full Perl, the package `perl`, and
   no program that stays runs it (7, below). A
   package that stays and depends on debconf, ucf or adduser needs them for
   its maintainer scripts, which have all run.
3. **What a package that stays needs, stays.** Perl, where something needs
   full Perl (`git`, `dpkg-dev`); the whole of the tooling, where a package
   that stays depends on dpkg, apt, `sqv`, `gpgv` or the keyring, or a step
   asks for one by name -- dpkg's database then stays true to the image,
   rather than naming packages whose files are gone. Decided by Debian's
   hard dependencies alone, and not said: what a package of the image needs
   is a part of the image (the owner, 2026-12-13). The build record keeps
   which package stayed and what kept it ([`tooling`](manifest.md#what-it-says)).
4. **Each package goes by its own list** (`info/<package>.list`), every link
   above a path followed, as merged `/usr` has them: its files and links,
   and its directories where nothing is left in them. A path a package that
   stays ships too stays; a path another package's diversion moved goes from
   where it was moved to; a file another name of which stays keeps that
   name. **Each package's `copyright` stays**, beside the licences of
   everything else. With dpkg go `/var/lib/dpkg`, `/etc/dpkg`, its two logs
   (links to nothing, which the package module makes), deb-systemd-helper's
   record and `/usr/share/lintian`, which only lintian reads (reportbug's
   `/usr/share/bug` dpkg never unpacks, [apt](../modules/apt.md#what-dpkg-leaves-out));
   with apt `/var/lib/apt`, `/etc/apt`,
   `/var/cache/apt` and `/var/log/apt`; with debconf `/var/cache/debconf`;
   with ucf `/var/lib/ucf`.
5. **What only a script or a trigger could set right is refused**, naming
   it: a diversion a package that goes holds, an alternative chosen among
   its files, a trigger of a package that stays whose work the image keeps.
   Two triggers are set off by every image: `ldconfig`, whose cache the
   image's own `ldconfig` makes again over the tree once the tooling is out
   ([the image's caches](image-caches.md)), and man-db's index of
   `/usr/share/man`, whose work no image keeps: the package module empties
   it after every install.
6. **The image's list is written** from the record, at
   `/usr/lib/atomos/packages`: a paragraph a package it carries --
   `Package:`, `Version:`, `Architecture:` -- as dpkg's database writes the
   same three fields. Every claim that asked dpkg on the running machine
   asks the list ([packages](../modules/packages.md#tests)), and
   `packages:tooling_absent` holds every image to having no tool of the
   tooling its list does not name.
7. **A program that stays keeps its interpreter.** Debian lets a package
   rely on what is Essential without declaring it, so its relations do not
   name every user of `perl-base`: the first line of a program does. A
   program that stays whose `#!` names an interpreter a package that goes
   ships -- by its path, or by the name `env` would find nowhere else --
   keeps that package, as a dependency would, and the record's `tooling`
   says which program kept it. In practice `openssl`'s `c_rehash`, the
   kernel's hooks of `linux-base` and `init-system-helpers`' scripts keep
   `perl-base` in every image that has them, which is every image: Perl
   goes only where nothing that stays runs it.
8. **A program a unit runs keeps what it needs.** A unit's command --
   `ExecStart=` and its siblings, in atomos's units and in the packages' --
   needs its program, through every link to it, and a script needs every
   file it sources by its path (`. /path`, `source /path`): the package
   that ships either stays, as a dependency would, and the record names the
   unit. ssl-cert's `make-ssl-cert` sources debconf's `confmodule` at its
   first line; a unit that ran it would keep debconf, and with it the
   tooling whole (5 above). No unit of atomos's runs it: no machine makes a
   snakeoil pair at all ([apt](../modules/apt.md), the cryptography standard
   of 2026-12-13).

Every path these steps read -- a list's, a unit's, a script's, an
interpreter's -- is read through the image's links as the kernel walks it
on the machine (`Rootfs::resolve`). One that goes round them, past the forty
links Linux follows, refuses the step with the links named; one below a
directory the image does not have names nothing.

The record still names every package dpkg installed, the tooling among
them: it is the build's lock list, and `--from-record` lays the same root
from it; its `tooling` names what was taken out and what stayed. The bill of
materials describes the finished image: the tooling taken out is no
component of it, but what formed it, its `formulation` ([the
manifest](manifest.md#the-bill-of-materials), roadmap M4.102). On `examples/ci` the step takes
out eight packages and keeps Perl; what it saves is in
[measurement 0093](../measurements/0093-the-package-free-image.md).

## What is open

- **A machine key signing the daily raise** -- the decision's later block:
  until then a person reviews the diff `atomos lock update` leaves.
- **A build from a record of an image that downloads**: the record names
  each step's key but not yet the pins of its downloads, so the plan it is
  held to keys a downloading step unresolved, and such a build is refused
  naming the step before anything is fetched.

## Related

- [The sandbox](sandbox.md) -- where the programs run, and what is bound into it
- [The cache](cache.md) -- what it keeps, and where it is
- [The manifest](manifest.md) -- the record, the lock list of one build
- [`atomos lock update`](../../manual/src/concepts/debian-underneath.md#raising-the-lock-list) -- raising the lock list
- [The package module](../modules/apt.md) -- how it lays the root and installs
- [Measurement 0091](../measurements/0091-a-root-from-debians-packages.md) -- the root from Debian's packages, and why dpkg installs
