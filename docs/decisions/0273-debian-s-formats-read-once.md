# 0273 -- Debian's own formats, read once: `atomos-debian`

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the debianformats block, from
the architecture review's second round, finding F3; for the coordinator's
acceptance); amended 2026-12-25 (below: `ar` moved, one list of a
member's compressions) · **Amends:** [decision 0200](0200-the-ci-in-rust.md) (what
the CI's driver links) · **Paragraphs:** §4, §5, §5d rule 28, §7 ·
**Amended by:** the owner's decisions of 2026-12-24 (D-20261224-0205,
-0207; transitionrecords: the crate kept for the bootstrapper)

> **Amended 2026-12-24** (transitionrecords; the owner, voice, 02:05 and
> 02:07, D-20261224-0205, D-20261224-0207). `atomos-debian` is not code
> the exit from Debian makes unneeded. The one bootstrapper in Rust that
> lays the Debian stable build environment and the start of the
> development environments reads Debian's formats through it for good --
> the release file, the indexes, versions and relations, dpkg's status in
> a laid root and a package's members -- so the crate stays after stage
> B5 ([0300](0300-the-exit-from-debian.md) point 13 as amended). Only what
> of it serves images alone leaves with the images' package path (M24.29).

## Context

Debian's own formats were read in many places, each by a reader of its
own, and the readers did not agree:

- **dpkg's status file** had five readers in the engine (the audit of a
  tree, the build's record, the integrity check, the notices of what was
  disabled, the tooling's finished check) and one in the CI's preflight.
  The audit, the record and the notices took a package as installed where
  its status ended in ` installed`; the integrity check and the resolver
  took the six states in which dpkg's files are on disk; the CI took only
  `install ok installed`, so a package on hold read as missing. Each read
  an unreadable status file leniently, as no packages.
- **Relationships** (`Depends`, `Pre-Depends`, `Provides`) were parsed by
  the resolver, and the build's consent split `Depends` at its commas,
  which kept a version constraint as part of a package's name. An
  alternative the resolver could not read named nothing, silently.
- **A release file's `SHA256` list** skipped a line it could not read.
- **A package's members**: the reader of a `.deb` took any member whose
  name began `data.tar`, wherever it stood, where deb(5) lays the members
  out in one order.
- **A package's name**: the configuration and the apt module each held
  Policy's rule, the second through the first.
- **The order of versions** was the engine's, which the scan linked the
  whole engine for.

Every one of these is a format Debian defines in Policy or in dpkg's own
manual pages, and §5d rule 28 asks for one reader of a format.

## Decision

`atomos-debian`, a crate depending on nothing of this project and on
`thiserror` alone, pure -- no input, no output, no clock -- holds one
reader of each of Debian's own formats:

- `paragraph`: a control file's paragraphs (Debian Policy 5.1), each field
  with its first line and its continuation lines, read as simple, folded
  or multiline as the caller's field is; a paragraph written a field at a
  time, each held to read back as itself (`Writer`).
- `name`: a package's name (Policy 5.6.1). `allowed` is Policy's rule,
  at least two characters, which the configuration and the apt module
  hold a name to; `readable` is Policy's characters at any length -- dpkg
  reads a name of one character -- which the readers of the archive's and
  dpkg's files take. In the characters it is stricter than dpkg, whose
  `pkg_name_is_illegal` takes upper-case letters and `_` as well.
- `version`: the order of versions (Policy 5.6.12), dpkg's own, held to
  `dpkg --compare-versions` by an oracle; and a version read in its three
  parts, refused where Policy does not allow it -- a character it does
  not list, an empty part, an epoch past dpkg's -- and read where Policy
  says only that it *should* not be: an upstream version that does not
  start with a digit, which dpkg reads with a warning, so that one such
  package does not refuse the archive's whole index.
- `relation` and `provides`: a field of relationships (Policy 7.1), each
  alternative with its architecture and version constraint, the obsolete
  `<` and `>` read as dpkg reads them; and the virtual packages a package
  provides (7.5), each at most with `=` a version.
- `source`: the source package a binary package was built from, as its
  `Source` field names it (Policy 5.6.1): a name, and its version in
  parentheses where that is not the package's own; the package itself
  where the field is absent.
- `packages`: the archive's `Packages` index, each package's name,
  version, architecture, file, SHA-256, size, source and whether it is
  essential.
- `release`: a suite's release file, once its signature is checked: one
  paragraph, its `Date`, `Valid-Until` and every line of its `SHA256`,
  a line that does not read refused.
- `status`: dpkg's status file (dpkg(1)): each package's want, flag and
  state, with one definition of when a package's files are on disk
  (`State::files_on_disk`) and one of when it is installed and settled
  (`Status::settled`: wanted installed or held, in no error, configured),
  its source, its relationships and what it provides.
- `deb`: a binary package's members as deb(5) lays them out, given the
  members of the `ar` archive around them: `debian-binary` first and its
  format, then `control.tar` and `data.tar` in the forms dpkg writes,
  dpkg's own members (a name beginning `_`) passed over.

**Where the readers disagreed, Policy decides**, and the stricter reading
is now everywhere:

- Every reader of what a tree holds takes a package as there where its
  files are on disk (`files_on_disk`: every state but `not-installed` and
  `config-files`, which leave at most the configuration); the CI's
  preflight and the tooling's check take a package as installed where it
  is settled, so a package on hold counts and one about to be removed
  does not.
- An unreadable status file is an error everywhere, named, never "no
  packages".
- A relationship that does not read refuses the index or the status
  file, never names nothing; consent reads the parsed relationships, and
  the build's record reads `Built-Using` and `Static-Built-Using` as the
  relationships Policy 7.8 says they are, where it passed over a part it
  could not read.
- A `Source` that is no source package's name and version refuses the
  index or the record, where the record and consent each split it at its
  parenthesis and took a name Policy forbids.
- A `SHA256` line that does not read refuses the release file.
- A package whose members are not laid out as deb(5) says is refused.

**Not here**: the OpenPGP verifier stays the engine's (decision 0024) --
this crate reads text that was verified. The `ar` archive stays in the
engine until it moves to `atomos-archive` with tar and ZIP (decision 0135,
the codecowners block), and the decoders of a member with it. The
resolver and its graph stay the engine's (M3.111, M15.61).

> **2026-12-24** (archivesplit, roadmap M12.90): the readers of tar and ZIP
> are `atomos-archive-read`'s now, a crate apart from the writers
> (decision 0135 as amended that day), and the readers of further formats
> go there too (the coordinator's filesintake, 2026-12-24, for the
> Archive Manager's tier 2, `ar` among them: roadmap M12.30).

The engine, the modules, the configuration, the scan and the CI's driver
use it from this decision on. The scan still links the engine, for the
moment a record writes and the store's name for its entries; the manual
builder links it for the resolver, the fetch scheduler and the extractor,
and reads no format of Debian's itself. The CI's driver links this crate,
a pure leaf as `atomos-conformance` and `atomos-error` are, and keeps
what decision 0200 asks of it: it links nothing of the product's
programs and builds while they do not. Decision 0200's table of what the
driver links is amended here with the three leaves it links beyond its
first list: `atomos-frametrace` (decision 0225), `atomos-epoch` (decision
0252) and this crate.

One copy of Debian's archive keyring is kept, in `atomos-modules/data/`,
which the apt module compiles in; the engine's copy, read only by tests,
is gone.

## Alternatives

- **The readers in the engine, the others linking it**: the scan and the
  CI would link the whole build to read a version or a status file, and
  the CI's driver could not build while the product does not (decision
  0200).
- **A crate of Debian's from crates.io** (`deb822-lossless`,
  `debian-control`, `debversion`): each reads some of these formats, none
  all of them under one set of errors, and the lossless ones keep a tree of
  every byte for an editor's sake, which no reader here needs. The order
  of versions is held to dpkg itself, and a dependency adds nothing to
  that oracle.
- **A reader per format, each in the crate that reads it most**: that is
  what was there, and the readers had drifted apart.

## Consequences

Every reader of Debian's formats is one function, held by its unit tests,
four property tests (a paragraph written reads as its fields,
relationships written read as themselves, a version Policy writes reads in
its three parts, the order of versions is a total order), the dpkg oracle
and a fuzz target per format: `read_control_paragraphs`, `read_relations`,
`read_versions`, `read_dpkg_status`, `read_release_file`,
`read_packages_index` and `read_deb_members`. A stricter reading anywhere
is stricter everywhere: a status file, an index or a release file that
once read leniently is now refused, naming why.

## Amendment of 2026-12-25 (codecowners): `ar` moved, one list of compressions

- **The `ar` archive** moved from the engine to `atomos-archive-read`,
  the readers' crate of tar and ZIP (decision 0135, amended 2026-12-24 and
  the same day), as "Not here" foresaw; the engine's `deb`
  reads a package's members by it and lays them out by this crate's
  `deb::read`. The decoders of a member stay the engine's until the
  boundeddecoder block's one bounded decoder takes them (it is handed,
  not landed, on this day); they did not move with `ar`, which is a
  container and decodes nothing.
- **One list of a member's compressions** (archreview-r64, point (a)): the
  engine unpacked a `data.tar` in xz, gzip or none and spelled the forms
  it refused in its own words, beside this crate's list, which allows
  zstd, and for data bzip2 and lzma, as dpkg does. `deb::DATA` is public
  now, the one list (`deb::CONTROL` stays the crate's own: no reader
  outside it asks a control member's forms); the engine matches every
  entry of it -- the compiler holds that none is forgotten -- and refuses
  what it does not unpack by its entry (`Error::Compression`, which names
  the member). A test goes over `DATA` and holds each entry to be
  unpacked or refused by that entry.
