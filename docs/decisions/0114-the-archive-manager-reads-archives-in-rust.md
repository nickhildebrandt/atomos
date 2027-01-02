# 0114 -- The Archive Manager reads and writes archives in its own process, in Rust

**Date:** 2026-12-18 · **Status:** superseded in part; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the File Roller port's, within
the owner's decision that GNOME's apps are ported to Rust on GTK 4 and
libadwaita; numbered from 0114 for QA to renumber); superseded in part by
0125, amended by 0135 and the reconciliation of 2026-12-20 · **Amended by:**
[0135](0135-tar-and-zip-are-atomos-s-own.md), whose `atomos-archive`
replaced the `tar` and `zip` crates; the reconciliation of 2026-12-20
(parsing in a sandboxed helper; the app a part of Files) · **Paragraphs:**
§3, §4, rules R22.16 · [porting
specification](../desktop/ports/file-roller.md) · **Superseded in part by:**
[0125](0125-atomos-syscall.md) · **Amended by:**
[0300](0300-the-exit-from-debian.md) (2026-12-23: libbz2 is its Rust port,
libbz2-rs, not Debian's, in M24.18)

> **Amended 2027-01-01** (block oneopener, roadmap M22.845): 3.'s
> extraction opens every component beneath the destination name by name
> with `openat(2)` and `O_NOFOLLOW`, `..` refused
> (`atomos_syscall::fs::open_beneath`), never by `openat2`, which the
> `RestrictSUIDSGID=` of the app's unit answers `ENOSYS`; what is added is
> gathered beneath a chosen folder through a descent that keeps the
> folders on its way down (`atomos_syscall::fs::Descent`), and read again
> through a descent held from one addition to the next
> (`sources::Opener`), not from the chosen folder each time: a folder it
> holds that is renamed away meanwhile is read where it went, and what
> keeps the read to the person's choice is the check of the file's
> device, inode and size against those gathered
> (`writing::source_file`), any other file refused. The unit holds the
> whole baseline.

> **Amended 2026-12-20** (reconciliation R-47 f): three of the owner's
> decisions of 2026-12-20 overtake the design below, which stays for its
> reasons:
> - **Parsing runs in a sandboxed helper process**, not in the app's own
>   process: "Security: parsing runs in a sandboxed helper process.
>   Performance must be good" (the owner's desktop feedback, 2026-12-20);
>   new archive formats wait for the desktop's sandbox-helper mechanism,
>   with no interim exception (Q8, about 04:40 to 05:15). The tight
>   sandbox is for such helpers alone (Q-575).
> - **tar and ZIP are atomos's own**, not the `tar` and `zip` crates: "zip
>   is written ourselves too, like tar. Our own ZIP reader and writer,
>   together with the archive readers" (the owner, 2026-12-20 about 06:55;
>   Q-520, the lane `tarzip`, roadmap M12.26, M3.102).
> - **The Archive Manager becomes part of Files**, not a separate app:
>   archives open like folders (the owner's desktop feedback, 2026-12-20,
>   confirmed by voice about 19:20; research `desktop-unification.md`
>   §1). The standalone app is interim.
>
> **The first of them built 2026-12-22** (roadmap M12.26, block
> archivereader): the engine parses no archive. Each open archive has its
> reader, `atomos-archive-reader`, a helper of decision 0139's shape
> started through `atomos-confinement`'s launcher with the archive as a
> read-only descriptor and a `SOCK_SEQPACKET` channel; it identifies,
> lists and decodes -- with the crates this record names, which left the
> engine for it -- and answers in fixed messages of at most 64 KiB
> (`atomos_archive_manager_model::protocol`). The engine checks every name,
> size and link again (`reading::members`), ends a reader that says
> nothing for 30 s, that is stopped or that answers out of turn by
> `SIGKILL`, and keeps the encoders alone, for what it writes itself: the
> compressions' through `atomos-archive-encoder`, an encoder of that
> crate's own, so that it depends on no compression's crate and names no
> decoder of one; a ZIP entry copied as stored by a record with no read
> methods (`atomos_archive::zip::Stored`). Not yet held by construction:
> `atomos-archive`'s own readers -- `tar::Reader`, `zip::read`, a ZIP
> entry's `data` with its Deflate -- share the crate with the writers the
> engine needs, so the engine could still name them; it names none in its
> code. Splitting the readers into a crate of their own is the block
> `archivesplit` (the coordinator, 2026-12-22). §3's extraction stands as written; §4's
> bounds are now the reader's and the engine's both.
>
> **Held by construction 2026-12-24** (roadmap M12.90, block
> archivesplit; [decision 0135](0135-tar-and-zip-are-atomos-s-own.md)'s
> amendment of that day): `atomos-archive`'s readers -- `tar::Reader`,
> `zip::read`, a ZIP entry's `data` with its Deflate -- are
> `atomos-archive-read`'s, a crate of their own, and the engine depends on
> `atomos-archive`, the writers and what both share, alone. Its row of
> `ci/dependency-direction.tsv` does not name the readers' crate, so an
> edge to it fails the deps stage (REQ-SEC-25, with its breaker): no reader
> of an archive is a name the engine can reach. Nor is a compression's
> library, which holds its decoder beside its encoder: archivereader took
> them out of the engine's manifest, and since this day the rows of
> `ci/owners.tsv` for `bzip2`, `flate2`, `liblzma` and `zstd` name the only
> crates that may link each directly, the engine none of them, held by
> cargo-deny in the deps stage.

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

GNOME's File Roller 44.8 reads and writes archives in two ways: through
libarchive in its own process, and through some twenty archiver programs it
runs and whose output it parses (`src/fr-command-*.c`). Which of the two
serves a type depends on the programs a machine has installed
(`src/fr-init.c:343-400`), so the same archive behaves differently on two
machines; the output parsers overflowed their buffers (upstream issues 325
and 327); passwords went to the programs on their command lines (issue 56);
and libarchive's extraction followed links already in the destination
(issue 326, open).

The atomos Desktop's apps run no programs (rules R22.16, CONTRIBUTING §3).
What is left is a library in the process: libarchive through a binding, or
crates written in Rust.

## Decision

**The engine, `atomos-archive-manager-model`, reads and writes every archive
it serves in its own process, through crates written in Rust over Debian's
compression libraries:**

| What | Crate | Library |
|---|---|---|
| tar, read and written | `tar` 0.4 (already a dependency, decision 0007) | -- |
| ZIP, read and written | `zip` 9.10, features `deflate-flate2-zlib` and `zstd` only | Debian's zlib and libzstd |
| gzip, xz and LZMA, zstd | `flate2`, `liblzma`, `zstd` (decision 0039) | Debian's zlib, liblzma, libzstd |
| bzip2 | `bzip2` 0.6.1 with its `bzip2-sys` feature, not its default | Debian's libbz2, found by pkg-config |

1. **`zip`** is the ZIP implementation of the Rust ecosystem: it reads the
   central directory, ZIP64, the UTF-8 flag and CP437 names, Info-ZIP's
   Unicode path and extended timestamp fields, and copies an entry as
   stored (`raw_copy_file_rename`), which lets a change rewrite an archive
   without decompressing what it does not change. Its features beyond those
   listed are off: its AES, SHA-1 and HMAC because OpenSSL is the one
   cryptography library (§4), so encryption waits for a decision of its own
   (the specification's D3); its LZMA and xz because liblzma is the one; its
   bzip2 because either of its bzip2 features turns the Rust port of
   libbzip2, `libbz2-rs-sys`, on through a feature of the same name -- the
   model decodes a bzip2 entry (APPNOTE method 12) itself, with `bzip2`
   over Debian's libbz2, and holds it to its CRC-32 with `flate2`'s `Crc`.
2. **`bzip2`** is linked against Debian's `libbz2` (`libbz2-dev`'s
   `bzip2.pc`), as decision 0039 links every compression library: a flaw
   is fixed by Debian's security update, not by our next build. Its default,
   the Rust port, would be a second bzip2 beside the one every Debian
   system carries.
3. **Extraction is the model's own**, not a crate's: every component
   beneath the destination is opened with `openat2` (`RESOLVE_BENEATH |
   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`) through `rustix`, files are
   created `O_EXCL | O_NOFOLLOW`, links made after every file; so a link an
   archive or an earlier archive made is never followed (upstream issue
   326), whatever the archive's format.
4. **Every reader is bounded**: entries, name and link lengths and depth by
   `Limits`, each decoder's memory, each entry's data by its header's size,
   and every operation cancellable between pieces of 64 KiB.

## Consequences

- The types served are the same on every machine (specification §2); the
  ones only programs served -- 7z, RAR, ISO 9660, cpio, rpm, deb and the
  rare ones -- are a product decision each (D2), each needing a reader of
  its own with a decision.
- `ci/host-setup.sh` installs `libbz2-dev`. The oracles of
  `tests/archives.rs` -- GNU tar and Info-ZIP's unzip reading what the
  engine writes, and the engine reading what GNU tar writes -- ask Debian's
  `tar`, `gzip`, `xz-utils` and `unzip`, pinned in `ci/oracles/packages`
  and laid over the machine's in namespaces of the test's own (decision
  0077): nothing of them is installed where the tests run, and a program
  the environment lacks fails the test rather than being the machine's.
- `zip` 9.10 asks `zstd` 0.14.5, which moves the lock of the workspace and
  of `fuzz/` from 0.14.3 (with it `zstd-safe` 8.4 and `zstd-sys`
  2.2.0): still Debian's libzstd, found by pkg-config, not the copy the
  crate carries.
- The program's binary links `libbz2.so.1.0`, `libz.so.1`, `liblzma.so.5`
  and `libzstd.so.1`, Debian's.

## Alternatives

- **libarchive through a binding** (`compress-tools`, `libarchive3-sys`):
  one library for every format upstream reads, Debian's. Its extraction
  is the one that followed links into other folders (issue 326) and stopped
  at a warning (issue 11); the bindings are thin `unsafe` layers with few
  users, and the model forbids `unsafe`. Its readers are C parsing hostile
  input; a fuzz target over a Rust reader finds a panic, not a write out of
  bounds.
- **`sevenz-rust2` for 7z** now: a reader and writer in Rust, with AES of
  its own -- the second cryptography library §4 forbids for its encrypted
  archives. Left with D2 and D3.
- **`bzip2`'s default**, the Rust port: memory-safe, but a copy of bzip2
  that Debian's updates do not reach; decision 0039 took Debian's for every
  other compression library, and the Rust ports `lzma-rust2` and
  `miniz_oxide` were replaced for the same reason.
- **Dropping bzip2 inside ZIP**: simpler, but Info-ZIP's `zip -Z bzip2`
  writes it and upstream reads it.

## Cost of dropping it

The engine's readers and writers are three modules each
(`reading/{tar,zip,single}.rs`, `writing/{mod,sink}.rs`); replacing `zip` is
replacing `reading/zip.rs` and the ZIP sink, about 600 lines, behind the same
tests.
