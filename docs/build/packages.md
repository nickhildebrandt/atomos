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
builds from exactly it ([built from a record](../cli.md#built-from-a-record)).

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
release http://deb.debian.org/debian/dists/trixie/InRelease <its Date> <moment>
index main/binary-amd64/Packages <sha256> <size>
index main/binary-hurd-amd64/Packages absent
release http://deb.debian.org/debian-security/dists/trixie-security/InRelease <its Date> <moment>
index ...
download <name> <address> <sha256> <size> <moment> <image>...
package <name> <version> <architecture> <sha256> <size> <address> <image>...
```

- **Each image's configuration** by the SHA-256 of what its build reads of
  it: the project's file and every machine's as that build's own reading
  rendered them -- each once, so that a variable's command runs once -- by
  their names; each file beside it its steps read; the restore orders
  beside its keys; and what it declares of whom its machine trusts and how
  it brakes (M9.76). No key material: the keys and the vault are inputs of
  their own. A build by default takes the configuration as it is and locks
  it; `--locked` refuses one the lock list does not hold, before anything is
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
- **Each package** the union of the machines installs, with the images
  that install it: its address in the archive, not only its pool path, says
  whether it came from the security archive. The root's packages are
  packages like any other.
- **Each download** a module's step takes from a publisher that signs
  nothing, by the name the module gives it, with the images whose steps
  download it ([below](#a-download-pinned-in-the-lock-list)).

**Each input has a moment, and an image's version is the newest moment of
its inputs** ([Q-325](../QUESTIONS.md), amended 2026-12-24; roadmap M9.78):
its configuration's, keys', vault's and atomos's, each release file's of the
archive's state and each download's its steps take, `YYYYMMDDTHHMMZ`, which
the build writes into the image's `os-release` and so into its signed UKI
(M9.76). A moment moves only with what its input is, by one rule
(`Lock::advanced`): an input the lock list held before as it is keeps its
moment -- a suite Debian signed again naming every index as before is the
same input, whatever its new `Date` says, and so the same version -- and one
that changed, or is new, takes the later of its own moment and the first
second of the minute after the newest moment the lock list held before. Its
own moment is a release file's `Date`, the moment a configuration, keys, a
vault or a download was locked, and atomos's commit time, to the second, as
`ATOMOS_COMMIT_DATE` carries it (D-20261224-1426, [decision
0068](../decisions/0068-every-program-names-its-commit.md)), or the moment
it was locked where atomos knows no commit. So a firewall rule mended, an
administrator added, a secret rotated or an atomos with a fix gives every
image it changes a newer version at once, whatever Debian signs; a security
update Debian signed before a configuration was locked, and the lock list
takes after it, still moves the version on, rather than hiding under the
configuration's later moment; an image whose inputs are as they were keeps
its version; and no input changed moves one back. An input taken away -- a
download or a suite an image no longer takes -- goes with its moment, and so
could; but only an input of the image's own or an atomos that changed takes
one away, and it moves the version on with its own moment. The version is a
function of the lock list alone: equal lock lists are equal versions, and
the build's record names every input with its moment (`inputs`, [the
record](manifest.md)).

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

`read` takes a lock list only as atomos writes it: a line out of its order,
an input without its moment,
a state its release files do not make, or a byte of somebody's own is
refused naming the line, so that a lock list changed by hand is never
built from by mistake -- and so is one an earlier atomos wrote in another
form, by `atomos lock update` too: nothing before 1.0 is translated
([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)). Moved
away, the list is written anew by `atomos lock update`. The
fuzz target `read_lock` feeds it.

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
minutes in all, each said with its reason in the running step's line (an
INFO line of the log, laid out with `--verbose`; a wait is no finding, so no
catalogue warning), and refused after the bound with the last answer and how
long it waited. A package of the import is not waited for: its release file
was served first. Where a lock list's release file comes from the archive
rather than from an import, no import served it first; a package that
neither the archive's pool nor the import has is then refused at once rather
than waited for -- a small risk, since the archive keeps a package in its
pool while any suite names it. Two modes:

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

A module asks for one in its step, `Step::downloading(Wanted { name,
template, most })`: a name of lower-case letters, digits and hyphens, an
`https://` address in which `{month}` stands for the month in UTC as
`YYYY-MM`, and the most bytes it takes. The plan refuses a name, address or
bound that is amiss, and one name wanted at two addresses or bounds: one
name is one file for the project. The step's input `download.<name>` holds
what keys it:

- **Unresolved**, `unresolved <template> <most>`, in a plan that fetches
  nothing -- `atomos validate` -- so that a plan's inputs do not depend on
  the clock: the template, never the month filled in.
- **Pinned**, `<address> <sha256> <size>`, in a build: the file, not the
  month, keys the step, so a step is found in the cache for as long as its
  file stays pinned.

A build pins every download after it plans and before it keys a step, in a
stage of its own (`Pin downloads: <names>`):

- **A pin the lock list holds** at an address the template makes is taken
  as it is, and nothing is fetched.
- **By default**, where it holds none, atomos fetches this month's address
  and, where that answers 404 Not Found, the month before's -- the publisher
  has not posted this month's yet -- and nothing further back. Any other
  answer fails the build, naming the download, the module and the address;
  so does a file larger than the module takes. What arrives is kept in the
  [blob store](cache.md) by its SHA-256 and pinned for the image, and the
  lock list says it was added, as it says a package.
- **`--locked`** fetches nothing it does not pin for the image: a step whose
  download the lock list does not pin for it, or pins at an address its
  module no longer asks for, is refused naming the step and the command
  that pins it; and so is a download pinned for the image that no step of
  it downloads any more.
- **`atomos lock update`** fetches every download afresh, as a build with no
  pin does, and says which were repinned, added, removed or moved between
  images.

As the step runs, the module takes the bytes from the build,
`Build::downloaded(name)` -- only a download its step names. They come
from the blob store, or are fetched again from the pinned address where the
store holds them no more, and either way are held to the pinned size and
SHA-256 before the module sees a byte: a publisher that posted a different
file under the same address fails the build, never changes the image.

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
   for up to a minute. A file that comes out wrong from a place is a
   failure of the build, not a reason to try the next place: only `404`
   and `410` hand a file on (whether a mismatch should too is M15.36).

The order of the old path -- each package of eight mebibytes or more alone
over a fresh connection, then the rest four at once, step by step -- is
gone with it: its reason, a kept connection that shared the line keeping
only a share of it ([measurement 0085](../measurements/0085-packages-fetched-at-once.md)),
does not hold for ranges over fresh connections, and the step-by-step
rounds left the line idle while steps ran
([measurement 0101](../measurements/0101-one-fetch-scheduler.md)).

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
file's blocks where the filesystem can (ZFS, Btrfs, XFS), which costs
nothing, and written out where it cannot. Never a second name for the pool's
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
brings programs; a service runs only through a module** (Q-398). After every
install the package module takes back each link a script made to start a unit --
a service, a socket, a timer, a path unit -- but systemd's own, and a module
that runs a unit enables it itself
([the apt module](../modules/apt.md#a-plain-package-brings-programs)). At its
end the build reads deb-systemd-helper's record from the finished tree and
says, once per unit a package of the `packages` list brought and no module
of the configuration decides, that it left the unit disabled -- a
[notice](../warnings/package-unit-disabled.md), not a warning, naming the
module that runs it. It is read from the tree, so a step from the cache says
it too; `atomos validate` does not say it, as what a script enables is known
only from the script, which validate never reads.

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
   record and `/usr/share/bug` and `/usr/share/lintian`, which only
   reportbug and lintian read; with apt `/var/lib/apt`, `/etc/apt`,
   `/var/cache/apt` and `/var/log/apt`; with debconf `/var/cache/debconf`;
   with ucf `/var/lib/ucf`.
5. **What only a script or a trigger could set right is refused**, naming
   it: a diversion a package that goes holds, an alternative chosen among
   its files, a trigger of a package that stays whose work the image keeps.
   Two triggers are set off by every image and their work is kept by none:
   `ldconfig`, whose cache systemd's `ldconfig.service` builds again at
   every boot -- the writable `/etc` starts without the stamp that would
   keep it from running -- and man-db's index of `/usr/share/man`, which the
   package module empties after every install.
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
- **The rescue shell's package** (`busybox-static`, Q-094) is still kept in
  the step store under its hash rather than in the pool.
- **A build from a record of an image that downloads**: the record names
  each step's key but not yet the pins of its downloads, so the plan it is
  held to keys a downloading step unresolved, and such a build is refused
  naming the step before anything is fetched.

## Related

- [The sandbox](sandbox.md) -- where the programs run, and what is bound into it
- [The cache](cache.md) -- what it keeps, and where it is
- [The manifest](manifest.md) -- the record, the lock list of one build
- [`atomos lock update`](../cli.md#atomos-lock-update-project) -- raising the lock list
- [The package module](../modules/apt.md) -- how it lays the root and installs
- [Measurement 0091](../measurements/0091-a-root-from-debians-packages.md) -- the root from Debian's packages, and why dpkg installs
