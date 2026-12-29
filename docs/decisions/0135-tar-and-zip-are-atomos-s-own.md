# 0135 -- tar and ZIP are atomos's own

**Date:** 2026-12-20 · **Status:** amended 2026-12-29 (one bound of a
name, both sides); amended 2026-12-28 (a member of a
kind with no data its header alone, a size readers part ways over
refused); amended 2026-12-27 (§7, the one checked name of an archive's
member); amended 2026-12-25 (a member described once); amended
2026-12-24 (the bounded decoder; the readers a crate of their own); accepted (the owner, 2026-12-20:
tar and
ZIP written by atomos itself, replacing the `tar` and `zip` crates; deflate
through Debian's zlib by `flate2`, as [decision 0039](0039-linked-against-debian.md)
has it) · **Amends:** [0114](0114-the-archive-manager-reads-archives-in-rust.md)'s
crates, [0007](0007-initial-dependencies.md)'s `tar` · **Paragraphs:** §4,
§5, §7 · **Measured:**
[0124](../measurements/0124-the-archive-formats-against-tar-and-zip.md) ·
**Question:** Q-537 (decided: the owner's Q6 of 2026-12-20) · **Amended
by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: zlib and libbz2
their Rust ports and libzstd atomos's build, not Debian's, in M24.18), and
the coordinator's ruling of 2026-12-22 22:22, built 2026-12-24: the readers
a crate of their own (below; roadmap M12.90); block contentstrict (2026-12-25: §1, a
member described once, M24.83); the codecowners block (2026-12-25,
below: the common `ar` format read by `atomos-archive-read`, and the
CRC-32 `atomos-crc`'s); block membernames (2026-12-27: §7, the one
checked name of an archive's member, M12.117; the coordinator's ruling
S2 of 2026-12-27 20:03); block tarbodyless (2026-12-28: §1, a
member of a kind with no data its header alone, M4.269); and the capturenames
block (2026-12-29, below: the bound of a name both sides hold to, §2, §5 and
§6; roadmap M4.287)

> **Amended 2026-12-24** (roadmap M4.171, block boundeddecoder): the
> compression around an archive, and a ZIP entry's deflate, bzip2 and
> Zstandard, are no longer each caller's: `atomos-archive-decoder`, a leaf
> beside the encoders' and separate from it (0114 as amended), decodes every
> compressed stream within a bound of what it expands to and of its memory,
> refused at the byte past it -- §4's `Entry::data` inflates through it,
> held to the entry's size.

> **Amended 2026-12-24** (the coordinator, 2026-12-22 22:22, on
> archivereader's finding #2; roadmap M12.90, block archivesplit): **the
> readers are `atomos-archive-read`, a crate of their own; `atomos-archive`
> keeps the writers and what a reader and a writer share.** The one tar
> and the one ZIP of atomos are now two crates, still one of each format:
> - `atomos-archive-read`: tar's `Reader`, `Member` and `Data`, a header's
>   fields read, pax's records and the sparse maps read; ZIP's `read`,
>   `Archive` and `Entry` with its `data`, `raw`, `contents` and `bytes`,
>   `Checked`, and the names decoded; `Limits`, the one set of bounds
>   (item 6); each side's refusals its own error type.
> - `atomos-archive`: the two writers; tar's `Kind` and the header's
>   layout (`tar::layout`), ZIP's `Method`, `Encryption`, `System`, `Kind`,
>   `Civil`, `Stored` and the format's numbers (`zip::layout`); a leaf, as
>   before. The readers depend on it for these; no item of either crate is
>   re-exported by the other (CONTRIBUTING §5d rule 11).
>
> Why: the Archive Manager's engine writes tar and ZIP and must parse no
> archive ([decision 0114](0114-the-archive-manager-reads-archives-in-rust.md)
> as amended 2026-12-20; its reader is a confined helper, decision 0139).
> With one crate, the writers it needs brought the readers within its
> reach: its code named none, but nothing made that so. A re-export of the
> writers from a second crate breaks rule 11; a cargo feature that gates
> the readers is unified away in every workspace build (clippy runs with
> `--all-features`). Two crates are the construction left: the engine
> depends on `atomos-archive` alone, and its row of
> `ci/dependency-direction.tsv` does not name the readers' crate, so an
> edge to it fails the deps stage (REQ-SEC-25). The code moved without a
> change of behaviour; the readers' tests, fixtures, oracle and fuzz
> targets moved with it, the corpora kept, and the writers' tests stayed
> with the writers, reading back through the reader as a development
> dependency, which is in no build. The bounded decoder's link (above)
> moved with `Entry::data`: the readers' crate depends on
> `atomos-archive-decoder`, and the writers' crate is a leaf again. Every
> caller names the crate it uses: a reader both (a member's kind is
> `atomos-archive`'s), a writer the writers' alone. The formats the Archive
> Manager reads next -- ISO 9660, UDF, 7z, RAR, cpio and the rest (roadmap
> M12.29, M12.30, M12.27) -- are readers of `atomos-archive-read` too.

## Context

atomos read and wrote tar in three places and ZIP in two. `atomos-oci` had
its own streaming tar reader, which the layer reader, the package reader
and the rescue shell went through; `atomos-modules` wrote a package's two
tar archives with a ustar writer of its own; the Archive Manager's model
took the `tar` crate (0.4.46) for both, and the `zip` crate (9.10.0) for
ZIP; and the vulnerability scan read OSV's ZIP archive with a reader of its
own. Five implementations of two formats, each with its own idea of what a
hostile archive is, against the rule of one way (CONTRIBUTING §1) and the
owner's rule of 2026-12-20 that every reader of an archive is held to one
set of bounds (roadmap M4.80). The `zip` crate brought fourteen crates to
the lock, among them `wasm-bindgen`'s five, a SHA-1, an AES and a key
derivation atomos never asks for and has to keep out of the cryptography
rule's way (`ci/cryptography-crates.tsv`); the dependency tables of
2026-12-20 rated it the hardest dependency to keep (pain 4) and the `tar`
crate's three days to write.

## Decision

**`atomos-archive`, a leaf crate of the workspace, depending on nothing of
the project, is the one tar and the one ZIP of atomos.** Every reader and
writer of either goes through it: the layer reader, the package reader and
writer, the rescue shell, the engine's integrity check, the Archive
Manager's model and the vulnerability scan. `tar` and `zip` leave both
lock files. *(Amended 2026-12-24, D-20261224-1352: the boot image carries
no rescue shell any more.)*

1. **tar.** `Reader` reads a stream member by member: ustar, pax (extended
   headers, their `path`, `linkpath`, `uid`, `gid`, `uname`, `gname`,
   `size` and `mtime` over the header's own; `hdrcharset`), GNU's long
   names and links, GNU's base-256 numbers and negative times, v7's
   directories, and sparse files in GNU's old form -- its map continued in
   the blocks after the header -- and pax's 0.0, 0.1 and 1.0, read as the
   file they were, holes as zeros. A global pax header is handed over as a
   member of its own, its records unapplied, as Go's `archive/tar` and
   libarchive hand it; `atomos-oci` refuses it in a layer. Every header's
   checksum, every number's digits, every record's length and every sparse
   map's order is checked before it is believed; a stream that ends inside
   a member is an error. The headers before a member -- pax's, GNU's long
   name and link, however many -- are held to the metadata bound together,
   each pax record counted as what holding it costs too, and pax 1.0's map
   is read a block at a time, each byte once; a pax map, 0.1's and 1.0's,
   is held to the metadata bound with what holding its numbers costs (16
   bytes each), not by its digits alone.
   **Amended 2026-12-25** (block contentstrict, roadmap M24.83,
   REQ-SIGN-202), of "however many" above: a member is described by one pax
   header, one long name and one long link at most, its name or its link's
   target by a pax record or a GNU header but not both, and a global header
   by none of them -- anything else is refused (`Error::Repeated`,
   `Error::Both`, `Error::BeforeGlobal`), where this reader merged two pax
   headers, took a pax record over a GNU header, and spent a header before
   a global header on the global header. GNU tar 1.35 takes the last of two
   and a pax record over a GNU header, and carries what comes before a
   global header over it to the member after it; bsdtar 3.7.4 fails on a
   second pax header, takes the first of a pax path and a long name, and
   lays no link of a long link's target given twice, beside a pax linkpath
   or before a global header. Each laid other files from those bytes than
   the ones this reader read; an archive that extractors read differently
   is none to trust (`atomos-archive-read`'s `tests/tar.rs`, its oracle of
   both).
   **Amended 2026-12-28** (block tarbodyless, roadmap M4.269,
   REQ-SIGN-220, REQ-SIGN-221; archreview-r93 R93-13): a hard link, a
   symbolic link, a device, a FIFO and a directory are their header alone
   -- the next header is the block after it -- handed with no data and
   their size nought, and a link's target is handed, and written, for a
   link alone; this reader passed any size such a header stated over as
   data. POSIX's ustar has writers store no data for them; a reader that
   passes a size over takes for the next member what another takes for
   data, and the other way round (CVE-2025-62518's class). So the size is
   read as every reader reads it, or refused where they part ways, as
   above. A directory's size is nought to GNU tar, Go's `archive/tar`
   (`isHeaderOnlyType`), Python's `tarfile` and libarchive alike. Any other
   size not nought such a member states is refused, in one sentence
   naming the member, its kind and the size (`Error::SizedWithoutData`).
   This departs from the brief that asked for every such size to be read
   as nought, as POSIX and GNU tar's newest have it; the coordinator ruled
   the refusal on 2026-12-28 (option (a) of the block's review). On that
   day the 33 source archives the base line's recipes fetch were unpacked
   by the builds' own `unpack` and read whole by this reader, and LLVM's
   release the toolchain names was read whole too: none was refused.
   The reasons: GNU tar 1.35, listing an archive, passes a
   symbolic link's, a device's, a FIFO's and an old archive's directory's
   size field over as data (`skim_member`), where its extraction, its
   newest (`read_header` since 2026-06-20, `member_is_dir` since
   2026-07-23, in no release), Go, Python and bsdtar 3.7.4 read the next
   header; libarchive reads a hard link's as data in an archive it takes
   for pax -- the pinned GNU tar and bsdtar list both apart
   (`tests/tar.rs`'s oracle) -- and GNU tar applies a pax `size` record
   after the header's field. A member of a kind with data whose name ends
   in a slash, a directory to libarchive (and a regular or contiguous
   file's to GNU tar) and a member with data to Go and Python, is refused
   too (`Error::Slashed`), and a regular or contiguous one not written
   (`atomos-archive`'s `Error::Slashed`) -- but GNU's dump directory
   (`D`, which `tar -g` writes), a directory with its list of names as data
   to every reader; and so is a pax sparse map on a
   member that is no regular file, which GNU tar reads as a sparse file's
   whatever the member's kind and Go refuses. A device's major and minor
   numbers are handed, and written, for a device alone, as a link's target
   for a link alone. `atomos-engine`'s `content`
   leaves its own refusal of data on a member that is no file to the
   reader.
2. **The tar writer** writes ustar; where ustar cannot hold a member -- a
   name past its prefix and name, a link past a hundred bytes, an owner, a
   size or a time past its digits, an owner's name past thirty-one bytes --
   `Format::Pax` puts a pax header before it, named `PaxHeaders/` and the
   member's last part, dated as the member is, with `hdrcharset=BINARY`
   where a value is no UTF-8; `Format::Ustar` refuses it by what it is (a
   Debian package's archives, which dpkg reads without pax). A name, link
   or owner with a zero byte, a device number past seven octal digits and a
   kind no writer writes are refused in both, and so is a name or a link's
   target longer than `NAME_BYTES` (amended 2026-12-29, M4.287; below).
   Nothing written depends on the
   clock, the machine or a process: the same members in the same order are
   the same bytes. The order is the caller's -- the package writer sorts,
   the Archive Manager writes what it was given in its order -- and so are
   the owners' names: the package writer writes `root`, the Archive
   Manager none.
3. **ZIP.** `read` reads from the archive's end, as the format is read:
   the end record whose comment reaches the end -- an archive with a
   second such record, in the first one's comment, is refused, since a
   reader of either end reads another archive -- ZIP64's end by its
   locator -- or,
   as Info-ZIP's zip writes to a pipe with `-fz`, none where only the
   directory's offset is ZIP64's to say, which can only be right before the
   end -- the central directory lying whole between the entries and the
   end, holding exactly the records its end counts. Each entry's local
   header must say what its directory record says: the name -- its bytes,
   and the name a local Unicode Path field gives, which libarchive's
   streaming reader takes, or none where the directory's gives none --
   the method, the flags that change how its bytes are read, and the
   CRC-32 and sizes
   -- or, with a data descriptor (with or without its signature, sizes of
   eight bytes where the entry is ZIP64's and of four otherwise, the other
   width taken too where every value is the directory's), nought or the
   directory's value in each, as Info-ZIP writes them. Two entries of one
   name -- as a reader goes by it, decoded, a backslash a slash where the
   system parts names so -- are refused (Android's "Master Key",
   CVE-2013-4787), and so are two whose bytes overlap (Fifield's bomb,
   CVE-2019-13232), a spanned archive and a masked directory. Names
   are UTF-8 where bit 11 or a matching Unicode Path field (0x7075) says
   so; IBM's code page 437 where a system of Microsoft's or IBM's made the
   entry and the bytes are no UTF-8; the bytes as written, UTF-8 where they
   are, where another made it -- as Info-ZIP's unzip, libarchive and 7-Zip
   read a name Info-ZIP's zip and macOS write unflagged.
4. **ZIP data.** `Entry::data` decodes stored and deflated entries, through
   Debian's zlib, held to the size and CRC-32 the directory names
   (`Checked`): data that ends early, goes on past its size or sums to
   another CRC-32 is an error of its own. Another method's bytes are
   `Entry::raw`, for a caller's decoder under the same check: the Archive
   Manager's reader decodes bzip2 and zstd, like every compressed stream,
   by `atomos-archive-decoder`, refused at the byte past its bound. **An
   encrypted entry -- ZipCrypto, WinZip's AE-1 and AE-2, PKWARE's strong
   encryption -- is listed with its encryption and its data refused by
   name.** The owner decided it (Q6 of 2026-12-20, recorded as
   Q-537): ZIP's AES and ZipCrypto are read only and never written, and
   encrypted archives are written as 7z's AES-256 alone. Reading them
   belongs to the sandboxed archive reader and the formats' read
   exceptions in `atomos-cryptography` (roadmap M12.24, M12.26, M12.29),
   not to this crate; no encrypted ZIP writer is built, here or later.
   The default ratio, deflate's, holds every method: bzip2, LZMA and
   Zstandard expand further than deflate can, so a caller that reads them
   raises `Limits::ratio` and holds them by the size bounds -- the Archive
   Manager does.
5. **The ZIP writer** writes entries stored or deflated, each with its
   permission bits, MS-DOS's time and Info-ZIP's extended timestamp, UTF-8
   names flagged where they are not ASCII, in ZIP64 where a size, an offset
   or the count needs it -- decided before the data from deflate's bound,
   so that a local header never has to grow -- and copies an entry of
   another archive as it is stored, encrypted or not, under a new name --
   except an entry of PKWARE's strong encryption, whose decryption records
   a copy does not carry, which is refused rather than written unreadable.
   An empty name, a name -- with a directory's slash -- or the target of a
   link it puts longer than `NAME_BYTES`, a repeated name and a method it
   does not write are refused (amended 2026-12-29, M4.287; below: the
   bound replaces the 65,535 bytes a ZIP header's length holds).
6. **One set of bounds.** `Limits` -- entries, a name's bytes, metadata
   held in memory, one entry's size, all entries' sizes, and a compressed
   entry's ratio, deflate's at most 1032, the most deflate can expand -- is
   every reader's, each refusal an error that names the bound; a name's
   default is `atomos_archive::name::NAME_BYTES`, the bound the writers
   write within (amended 2026-12-29, M4.287; below). A caller
   sets its own: OSV's archive its 64 MiB entry and 2 GiB total, a layer
   its 1 MiB of metadata, the Archive Manager its count of entries alone,
   since its extraction refuses, before a byte is written, what the
   destination cannot hold.
7. **Where names become paths is the caller's.** The crate hands over a
   name as the archive says it; refusing `..`, an absolute name or a link
   that leads out stays where a name becomes a path: the Archive Manager's
   `EntryPath` and its `openat2` destination, the layer reader, the package
   reader -- each with its own tests, unchanged by this decision.

   **Amended 2026-12-27** (block membernames, roadmap M12.117; the
   coordinator's ruling S2 of 2026-12-27 20:03): the refusal of `..`, of an
   absolute name and of a zero byte is no longer each caller's. It is
   `atomos_archive::name`'s, the one checked name of an archive's member,
   `Name`, which every caller holds: the Archive Manager's `EntryPath`,
   moved there whole and renamed, the layer reader, a release's content pin
   (`atomos_engine::content`) and its unpacking for the build
   (`atomos_recipe_runner::unpack`), and a toolchain's tarball. A name is
   read normalised, as tar extracts a member and a layer is applied -- a
   leading `/`, empty and `.` components dropped -- or canonical, as
   `git archive` writes it, where any of them refuses it: the difference is
   a parameter, never a second reader; a release's members are named below
   its one top directory by one function of the type. A name's bounds, its
   bytes (`NAME_BYTES`, Linux's `PATH_MAX`) and its depth (`DEPTH`), are
   constants of `atomos-archive`, which the readers' `Limits` and the
   Archive Manager's take, its reader's protocol carrying twice the bytes
   (`MAXIMUM_NAME`) so that a name within the bound arrives whole. The destination -- `openat2` beneath it, a link
   that leads out, a name laid twice -- stays the caller's, as above. Why:
   the content pin and the unpacking each refused a hostile name with a
   copy of one function; had the copies parted, a release would have been
   verified as one tree and built from another (D-20261226-2153: one way,
   and the old way gone). The property test
   `what_the_content_pin_verifies_is_what_the_unpacking_lays`
   (`atomos-engine`'s `tests/content.rs`) holds the two to one tree. The
   engine's readers of a Debian package's members (`bootstrap`, `deb`)
   read each name, and the member a hard link names, by the same type,
   normalised -- dpkg-deb's leading `./` dropped -- and as text
   (`atomos_engine::deb::path_of`; the coordinator's ruling of 2026-12-28
   03:48): a member that climbs out, holds a zero byte or is no UTF-8 is
   refused at its name, before the image tree's own rule of a path
   (`atomos_modulekit::rootfs`) is asked.

## Consequences

- Verified against implementations that are not it (§7): the crate reads
  twenty-nine archives GNU tar 1.35, bsdtar 3.7.4, Info-ZIP's zip 3.0 and 7-Zip
  25.01 wrote, in every format they write, as the tree they were made from
  (`tests/fixtures/*/make-fixtures.sh`, which reproduce them byte for
  byte); the oracles extract and list what the writers write with the
  pinned GNU tar and bsdtar, and test and extract it with unzip, 7-Zip and
  bsdtar, and read what the pinned zip writes today. The Python oracles of
  `atomos-oci`'s reader went with it.
- A package's bytes are those the old writer wrote: a package of every
  kind of member, a divided long name among them, keeps its 16,064 bytes
  and its SHA-256 (`atomos-modules`, `a_package_keeps_the_bytes_the_writer_of_decision_0056_wrote`).
  No product code writes an OCI layer; the tests' layers are written by the
  same writer.
- Fuzz targets `read_tar` (retargeted) and `read_zip` (new); OSV's archive
  in `read_vulnerability_feeds` is read by the same reader.
- The lock loses fourteen crates (`tar`, `zip`, `filetime`, `xattr`,
  `typed-path`, `constant_time_eq`, `zeroize_derive`, `bumpalo`, `js-sys`
  and `wasm-bindgen`'s five), and the cryptography list two rows.
- Measured ([0124](../measurements/0124-the-archive-formats-against-tar-and-zip.md)):
  36 % less binary than the two crates, a dependency set of 11 crates
  instead of 25, the same speed but for writing a stored ZIP (0.64 to 0.67
  of the crate's).
- M12.25's two defences (overlapping entries, a local header that differs)
  are built here, with M4.80's shared bounds type for tar and ZIP.

## Alternatives

- **Keep the crates.** Five implementations, `zip`'s cryptography and
  `wasm-bindgen` in the lock, and three readers whose bounds differ.
- **libarchive through a binding.** Refused by decision 0114 for the
  Archive Manager -- C in the process, issue 326's links followed -- and
  more so for the build, which reads every package of an image.
- **Grow `atomos-oci`'s reader.** It was the best of the three tars, and
  is this crate's beginning; but a layer's crate is no place for the
  Archive Manager's or the scan's ZIP, and the model may not depend on it.

## Cost of dropping it

Some 7,000 lines of the crate and its tests, and its fixtures: going back
means the `tar` and `zip` crates in the model, the scan and the tests again,
oci's own reader and modules' own writer back, and five places to hold to
one idea of a hostile archive.

## Amendment of 2026-12-25 (codecowners): `ar` read here, alone

The engine read a Debian package's container, the common `ar` archive,
with a loop of its own (`atomos-engine/src/deb.rs`), which this record's
"one crate for the container formats atomos reads itself" did not reach.
It is `atomos_archive_read::ar` now, beside tar's and ZIP's readers in
the readers' crate (the amendment of 2026-12-24 above), and the engine's
`deb` keeps only what a package's layout adds (decision 0273's `atomos-debian`). The reader stays
for good: the bootstrapper extracts Debian's packages with it (the
owner, 2026-12-24 02:05, D-20261224-0205).

- **The format** is the common one `deb(5)` names, as dpkg-deb and GNU
  `ar` write it: the magic, each member's header of sixty bytes -- a name
  of sixteen with GNU's optional slash, a time, an owner, a group, a mode
  and a size, each written from its field's first byte and padded with
  spaces, and the two bytes that end it -- its contents, and a line feed
  after contents of an odd length.
- **What is refused** is at least what dpkg-deb and GNU `ar` refuse
  (CONTRIBUTING §5d rule 17): no magic, a header that does not end as one,
  a size whose first byte after the spaces before it is no decimal digit,
  contents past the end. Where either reads on, the reader refuses what
  the format does not write: a header or a padding cut short, a size with
  spaces before its digits, which both pass over, or of spaces alone,
  which dpkg-deb reads as nought, a number of its field that is more than
  digits and then spaces, a name that is empty or one of GNU's and BSD's
  long-name extensions -- which `deb(5)` excludes -- or that holds a space
  or a NUL,
  where GNU `ar` ends a name and dpkg-deb does not, and padding that is no
  line feed. What the two read as different members from the same bytes
  is not read here at all. Each refusal names the byte its header begins at.
  dpkg-deb's own verdict on the same bytes is an oracle test.
- **No `Limits`:** the archive is read from memory and nothing of it is
  copied -- each member's name and contents are parts of the input, at
  most one member per sixty bytes -- so nothing expands, and the bounds
  of the streaming readers have nothing to hold. The `data.tar` inside a
  package is held by the tar reader's `Limits` as before; a bounded
  decoder of its compression is the boundeddecoder block's.
- **No writer.** The one `ar` writer, `atomos-modules`'s, makes the
  packages atomos builds for images of Debian's packages and leaves with
  them (decision 0300, point 13; roadmap M24.29); a writer here would be
  work for what is on its way out. Its tests read what it writes through
  this reader. The Python reader of `package-accounts.py` leaves with the
  table it serves, as that record says.
- **Two dialects, one reader** (the coordinator's ruling on train J,
  2026-12-25, where this amendment met the toolchain's leak check, which
  reads the static libraries the toolchain builds member by member): a
  caller names its `ar::Dialect`, and there is no default. `Debian` is
  the format above, every rule of it. `StaticLibrary` reads a static
  library as binutils read one (`bfd/archive.c`): GNU's own members are
  members, kept by their names -- the symbol table `/` (`/SYM64` for
  64-bit offsets), the table of long names `//`, and a member named by
  its place in that table, `/` and decimal digits -- whose time, ids and
  mode GNU `ar` may leave spaces, as it does in the table of long names'
  header; the last member's line feed may be left off, as binutils reads
  the end there; and a thin archive, `!<thin>`, is refused as one. Every
  other rule is the Debian dialect's. Each dialect's own rules have their
  breakers, the bytes the other reads.
- **Fuzzed** by `read_ar`, which holds what reads, in either dialect, to
  be the input whole.

ZIP's CRC-32 is `atomos-crc`'s from this amendment on (decision 0234,
amended the same day): `atomos-archive` depends on that leaf alone of the
project.

## Amendment of 2026-12-29 (capturenames): one bound of a name, both sides

The hardware harness's capture wrote a tar member whose name was longer
than the 4,096 bytes `atomos-archive-read` takes by default: the fuzz
target `check_capture` kept 135 such inputs on the router
(archreview-r111, R111-1 (b)). What atomos writes, atomos's own reader
must read, so the bound is one constant of the crate both sides depend
on, §7's bound of a member's name, `atomos_archive::name::NAME_BYTES` --
4,096 bytes, Linux's `PATH_MAX`, past which no path the kernel takes
reaches -- which the writers now hold to as the readers do (the
coordinator's ruling of 2026-12-29 on the block's review; roadmap M4.287):

- **§2, the tar writer**, refuses a name or a link's target longer than
  it in either format, by its own `Long` error that names the member,
  before a byte of the member is written; a reader would refuse the
  archive at it. Within the bound, a name or link ustar cannot hold is
  met as before.
- **§5, the ZIP writer**, refuses an entry whose name -- with the slash
  it adds to a directory -- is longer, put or copied, and the target of a
  link it puts, by the same error. A link's target is the entry's data,
  which `atomos-archive-read` makes a link at any length; the Archive
  Manager makes no longer one a link (its `Limits::link_bytes`), so the
  writer writes none. An entry copied from another archive keeps its data
  as it is stored. The bound replaces the 65,535 bytes a header's length
  field holds, which a `const` assertion holds above it.
- **§6, `Limits`**: a name's default bound is `NAME_BYTES`, and the
  Archive Manager's engine's limits of a name and a link's target are it
  too. The engine counts the slash a folder is written with, so that it
  refuses that one entry as too long rather than leave the writer to
  refuse the whole archive.
