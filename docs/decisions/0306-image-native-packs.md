# 0306 -- atomos delivers prebuilt components as image-native packs composed by the person's build

**Date:** 2026-12-29 · **Status:** accepted, the record of the owner's
rulings of 2026-12-23 02:37 and about 02:50 (D-20261223-0237: nothing
atomos brings is compiled at the person's place, ZFS's module included;
the form of delivery the study artifactformat's) and of 2026-12-24 00:10
(D-20261224-0010: a release built once, no second builder), written by
the block pieceformat on the coordinator's release of the study
(2026-12-24) and his rulings coretech-r3 (A: this layout is M9.28's update
layout), coretech-r4 (B-34: one key a run; B-37: one write-once store),
coretech-r9 (Z-2: one block form, the encoder's), coretech-r10 (B-2: the
night's figure checked on ten pairs) and archreview-r79 (R79-16: the
writer's silent conversions); the owner's question of the study's §11
open, built on its recommended answer (point 9) · **Paragraphs:**
CONTRIBUTING §4 (C-FORMATS-1: one owner of the pack's format), §6a (no
silent behaviour), §7 (every parser fuzzed) · **Evidence:**
[measurement 0219](../measurements/0219-what-delivering-prebuilt-pieces-costs.md);
the study artifactformat (its report of 2026-12-23 with its strands and
its independent review, kept outside the repository) · **Rows:** M2.23;
M9.28 (amended), M9.62 (absorbed by M9.74); M15.103, M15.104, M9.74 ·
**Amends:** [0005](0005-own-squashfs-writer.md) (the writer's blocks
are also a pack's runs, at the release's level; the pack's reader beside
it), [0054](0054-zfs-the-one-filesystem.md) (the module ships in the
kernel's pack), [0056](0056-the-build-sandbox-a-central-facility.md)
(atomos's recipes run in the release; their results reach a person's
build as packs), [0067](0067-atomos-writes-its-own-updates.md) and
[0098](0098-versions-pushed-without-a-management-server.md) (an update
carries runs, M9.74's), Q-371 (the module ships in the kernel's pack) ·
**Stands beside:** [0300](0300-the-exit-from-debian.md) (point 5: how the finished
artefacts reach a machine, which this answers; the signed index of the
base line, M24.7),
[0307](0307-atomos-ledger-the-one-log-engine.md) (the write-once
`Store`),
[0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as superseded in part by D-20261224-0010, Q-028 and
[measurement 0013](../measurements/0013-packing-the-image.md) (the
blocks a build keeps)

## Context

The owner decided on 2026-12-23 that nothing atomos brings is compiled at
the person's place, OpenZFS's module included: the release builds every
component ([0300](0300-the-exit-from-debian.md) point 5), and how the
finished components reach a person's build and a machine was left to the
study artifactformat. Today a person's build installs packages and packs
the image itself, and a machine's update is the whole slot: for the
laptop 800.7 MB of system, 12.7 MB of verity and 43.4 MB of UKI, 856.8 MB
each time.

The study measured the candidates on real trees, each in at least two
versions -- four nightly images of the test laptop, a router and a
desktop base built from source with a security fix of util-linux and a
kernel point release -- with scratch tools and atomos's own squashfs
writer (measurement 0219). Four results decide it:

- **The build cache's steps cannot be delivered.** A step's key holds its
  parent's, and every module's epoch moves with atomos's code: two laptop
  images three hours apart, the same 31 steps on the same archive state,
  share none of their 31 keys. A delivered step fits one exact chain.
- **Per-file units carry the least.** One night of the laptop (v3 to v4):
  the image in FastCDC chunks of 64 KiB 30.9 MB, component archives
  31.6 MB, a casync stream 20.9 MB, per-file objects 7.7 MB; the
  util-linux fix 0.49 MB per file against 25.3 and 123.2 MB of whole
  image.
- **squashfs's blocks are position-free.** A data block carries no
  position, only the inode's `start_block` and the fragment table do; a
  person's build that laid the release's blocks instead of compressing
  wrote the same image in 1.10 s against a cold 55.1 s, and another
  configuration from the same blocks in 1.53 s, identical to its cold
  write.
- **Shared fragments couple neighbours.** A fragment block packs the
  tails of many files and so belongs to no component: with them one new
  small file sends its component's fragment blocks again (21.7 MB a night
  against 7.8 to 8.0 MB without). Without fragments the image grows by
  1.18 % at zstd-15 at today's 64 KiB blocks (835.4 MB against 825.6 MB);
  at the release's zstd-19 the runs are 825.2 MB, 0.05 % below today's
  image (measurement 0219; the study's 1.8 % and 1.3 % were at 128 KiB).

## Decision

1. **The release delivers every component it builds as a pack, and the
   person's build composes.** A component -- atomos's own programs, a
   kernel in a variant (`generic`, `zfs`), a library, a locale -- is one
   pack, built in the release from its recipe and keyed by its own
   inputs alone, never by a chain. A person's build resolves its
   configuration to packs, fetches the runs it lacks, verifies each, and
   lays them side by side, writing only the tables, the configuration's
   own files, dm-verity's tree, the initramfs and the UKI, and signing
   (M15.103): it compresses nothing of atomos's. The configuration and
   the combinations never touch a pack.

2. **The pack's form** is one module's, `atomos_image::squashfs::pack`,
   whose documentation holds the byte layout; `ci/formats.tsv` names it
   the format's one owner. A pack is its **table of contents** followed by
   its **runs**. The table begins with the magic `atompack`, the block
   size, 65536 (the image's), squashfs's number of the compressor, 6
   (zstd), and the compressor's description, `zstd <libzstd's version> at
   level <level>`; then each run -- its content SHA-256, its stored
   SHA-256, its length and one squashfs size word per 64 KiB block --
   and each entry in path order, with its mode, owners, time, extended
   attributes and kind, a file naming its run, a link its target, a hard
   link the path it is another name for. There is **one run per distinct
   content**, each file's blocks compressed alone by the image writer's
   one `squeeze`, a block kept uncompressed where compressing does not
   shrink it, the tail a short block of its own: **no fragment is shared
   between files**, so a changed file is a changed run and nothing beside
   it. A hard link carries its file's mode, owners, time and attributes,
   which an image keeps once in the file's inode, and no path lies
   beneath a file or a link. A reader refuses every table the writer would
   not have written -- a run named twice or never, out of the order of
   first use, a block word the writer would not write, a run kept whole
   whose two digests differ, a hard link whose fields are not its file's,
   a path beneath a file or a link -- so a component has one table and
   one digest. A compressed block is taken only as one zstd frame as
   libzstd writes a block it is given whole: a single segment naming the
   block's length, so that its window is no larger than the block, as the
   kernel's squashfs reads it, with nothing after it. **A pack's digest is the SHA-256 of its table of
   contents**: the table names every run's stored digest, so the digest
   verifies the whole pack, and it is the pack's name in the release
   index and on a server.

3. **Two digests a run, one key.** A run is **named** by the SHA-256 of
   its uncompressed bytes, so that a later pack -- of another component,
   or of the same at its next version -- is known to hold a content a
   cache or a machine already has, whatever compressed it. It is
   **verified and kept** by the SHA-256 of its stored (compressed)
   bytes: that is the one key of a run in the cache (atomos-cache, Q-307,
   verified on every read). It is **fetched as a range of its pack**,
   which lies under its table's digest (point 7): that digest verifies the
   pack as a whole, through the stored digests its table names, and is
   not the digest of the file's bytes (the coordinator's ruling of
   2026-12-29 10:05, below). The uncompressed SHA-256 stays in the table
   of contents alone, which maps it to the stored digest; **it is never a
   second keyed path in the cache**. A table whose two digests of a run
   disagree, and a run whose bytes are not its digest, are refused, naming
   the pack and the path.

4. **The compressor is one pinned component of the release line**, its
   description in every pack's header, **changed only on purpose**. A
   name over compressed bytes alone would make every compressor change a
   full fetch for everyone (OCI's weakness, about 805 MB for the desktop
   (E)); the content name of point 3 keeps a content recognisable across
   such a change, and the pin keeps the change from happening by
   accident. A fix of libzstd is taken into the line's pin only where a
   release check shows that it leaves the bytes of the line's whole
   corpus unchanged; where they change, the change is announced as one
   full fetch. **That check is not built yet**: its carrier is the
   release line's compressor pin, the remaining part of roadmap M2.23.
   The person never compresses atomos's runs, so the person's own libzstd
   never matters; the kernel only decompresses. Blocks are compressed
   through atomos-archive-encoder's one block form (`zstd_frame`, its
   description from `zstd_version`), the squashfs writer's and the
   packs' alike; atomos-image names no codec crate.

5. **The release's runs are compressed at zstd-19**
   (`atomos_image::squashfs::pack::LEVEL`; measurement 0219): the release
   compresses once, a block decompresses as fast whatever its level, and
   every download and slot is smaller. The image's own level for blocks
   a person's build compresses -- the configuration's files -- stays 15.

6. **The release index is the one signed index** of
   [0300](0300-the-exit-from-debian.md) and roadmap M24.7, extended with
   the packs; **never a second index.** After its recipes it names each
   pack in a line `pack <name> <variant> <version> <sha256> <length>`:
   the component, its variant, its version, and the SHA-256 and length of
   its table of contents (TUF's targets, with the index's rising version
   and expiry its rollback and freeze protection). The pack lines change
   nothing of the index's date, which stays its recipes' newest release,
   nor of its expiry, its timestamp or its signing path
   (`atomos_release_index`; signed autonomously once green, the owner,
   2026-12-23 02:29). A run is accepted only by its digest, from a table
   whose digest that signed index names; no server, mirror or cache is
   trusted, and the composed image is then held by dm-verity and the UKI's
   signature. A pack read whole is first held to the digest the index
   names, before any of its runs is decompressed, so an unsigned table
   costs no decompression.

7. **Where a release lies is one directory form**:

   ```text
   timestamp/<line>         the line's newest timestamp's signed note
   index/<line>/<version>   the index's signed note
   packs/<sha256>           a pack, under the SHA-256 of its table of contents
   ```

   **This is roadmap M9.28's update layout** (the coordinator's ruling A,
   coretech-r3): the artifact store, a mirror, a site's relay (M5.62) and a
   release medium hold the same directory under the same SHA-256 names,
   and there is **never a second update layout** beside it. A mirror is a
   copy of the directory; a medium with it lets a person's build compose
   with no network. It is written through atomos-ledger's write-once
   `Store` ([0307](0307-atomos-ledger-the-one-log-engine.md)), the store
   M9.28's artifact store and the image stores build on: a key created
   once, the same bytes found again no change, other bytes refused, never
   written over; **every pack before the index that names it**, so no
   reader finds an index whose packs are not there
   (`atomos_release_index::layout`), and each pack only once the pack's
   reader holds it whole, since a broken pack written would hold its key
   for ever. The timestamp (TUF's, [0300](0300-the-exit-from-debian.md))
   is the one key replaced: it names the newest index and is signed again
   every twelve hours over the same index, so it is written whole over the
   one before, never through the write-once store and never before the
   index it names; its rising version lets a reader refuse an older one.
   Replacing it is the server's step of M9.28. A first fetch is a GET per needed
   pack; an update single-range GETs for the missing runs, which each
   verify alone, so an interrupted fetch resumes at the next run.

8. **Reproducible.** The same tree gives the same pack, byte for byte,
   whatever order its attributes are listed in and on however many cores
   its blocks were compressed -- tested on one machine
   (`the_same_tree_with_its_attributes_listed_otherwise_gives_the_same_pack`);
   a tree is a map of its paths, so the order it was put together in is
   not the writer's to see; nothing of the writing machine is in a pack,
   its compressor's description being the line's pin. A release is built
   once, in one build environment, and no second builder compares it
   (D-20261224-0010): its build will be held bit for bit repeatable by a
   repeat on the same machine, run as a test, and the module signatures
   will be appended to the one build's modules only once that repeat has
   matched (M24.11, M24.14), so that the packs' unsigned bytes are what
   the repeat compared. Neither is built yet; both wait in M2.23.

9. **Fetching only what is needed, or the whole release, is the owner's
   open question** (the study's §11): only the needed packs is fastest and
   smallest (25 to 860 MB), but the requests tell a server or mirror which
   components, firmware and so hardware included, a machine has; the whole
   release is about 1.2 to 1.5 GB (E). It is built on the recommended
   answer -- **only what is needed, with a switch** of the command line,
   not a field, that fetches the whole release -- so that another answer
   is one change. **The switch is piecestore's** (roadmap M15.104), which
   fetches; this record's layout serves either answer unchanged.

10. **Not here:** composing at the person's (M15.103, piececompose: the
    writer taking runs and writing tables, no fragments, and the
    composition-time derivations -- accounts with fixed ids, enablement
    links, identity files, merged caches, the initramfs's prefix and its
    command line); the store and fetching (M15.104, piecestore: packs and
    runs in the one content-addressed cache, fetched by range from any
    source); a machine's update (M9.74, pieceupdate: only the runs a
    machine lacks, the rest read from its running slot through that
    slot's dm-verity device, the root hash checked); the recipes
    themselves (prebuilt, and debianexit's programme of the base,
    roadmap M24); the release's bill of materials naming the packs'
    digests, which atomos's one CycloneDX writer writes (M0.345,
    releasebill), not a second writer here.

### What it changes in earlier records

- **[0005](0005-own-squashfs-writer.md):** a pack's runs are the
  writer's own data blocks, made by its one `squeeze` -- each file's blocks
  compressed alone, the tail a block of its own -- at the release's level;
  the squashfs module also holds the pack's writer and its reader, and
  there is no second writer of squashfs's blocks.
- **[0054](0054-zfs-the-one-filesystem.md) and Q-371:** OpenZFS's module
  ships finished in the kernel's pack -- the variant `zfs` of the kernel,
  with its `modules.dep` -- built and signed with that kernel in the
  release; never built at the person's.
- **[0056](0056-the-build-sandbox-a-central-facility.md):** atomos's
  recipes run in the release alone; what they make reaches a person's
  build as packs, the "verified hit in atomos's signed artefacts" its
  amendment of 2026-12-23 names. At the person's build the facility runs
  only what that record leaves it there (as amended 2026-12-27 by
  [0371](0371-the-image-store.md), Q-709).
- **[0067](0067-atomos-writes-its-own-updates.md) and
  [0098](0098-versions-pushed-without-a-management-server.md):** a version
  pushed or written carries runs, and the writer seeds from its running
  slot; designed and built by M9.74 (pieceupdate), which amends them in
  their words.
- **Q-028 and [measurement 0013](../measurements/0013-packing-the-image.md):**
  the blocks a build keeps by the hash of what they hold are, for
  atomos's components, the blocks the release ships.

## Alternatives

Figures from measurement 0219: the laptop's root tree, one night (v3 to
v4), unless said otherwise.

| | Why not |
| --- | --- |
| The whole image, as today | 800.7 MB of system every update (856.8 MB with verity and the UKI), and the person's build packs it itself: 51 to 55 s on 6 threads of an 8700G |
| The build cache's step layers, keyed by their chain | 31 of 31 keys new between two images three hours apart with the same steps on the same archive state; a delivered step fits one chain, and its layers are trees that still need packing |
| The image in content-defined chunks (FastCDC, desync with the running slot as its seed; roadmap M9.62) | 30.9 MB a night against about 7.8 to 8.0 MB as runs (E): a changed file shifts its chunk's neighbours. The figure is checked on ten real update pairs (47-deltaupdates, measurement 0509); chunking winning by more than a fifth comes back to the coordinator with this record |
| Component archives, a zstd-19 frame per component (about an OCI layer, a Nix NAR) | the smallest first download, 686.1 MB, but 31.6 MB a night (72 of 606 fetched whole), and the person recompresses all of it, 51 to 55 s; worth it only below about 19.5 Mbit/s on a first build, a possible later option |
| Per-file objects (composefs, OSTree) | 7.7 MB a night, but the objects are uncompressed files: the image is packed still, or the root is overlayfs over a store with fs-verity, which ZFS does not have (openzfs#20273) and atomos's slots do not give |
| casync's catar stream in chunks | 20.9 MB a night, and the catar is unpacked and the image packed again |
| zstd:chunked, eStargz | 7.6 MB a night, but tar layers, unpacked and packed again; its idea -- a table of contents and fetches by range -- is taken |
| EROFS pieces | +7.2 % (128 KiB pclusters) and +4.8 % (1 MiB) on every download and slot against squashfs at zstd-15 (without `-Efragments` and `-Ededupe`); its compressed rebuild only on an unreleased development branch, its rebuild of 606 images not finished in 45 min; its alignment would save a build 1 to 2 s, and it would be a second writer beside [0005](0005-own-squashfs-writer.md) |
| Nix's NARs | input-addressed paths change for every dependant: 0.80 MB for the util-linux fix against 0.49, no deltas since Nix 2.0 |
| OCI layers | a layer is named by its compressed bytes, so the same content compressed again is another layer, and a change fetches the whole layer; stays the form of container images |
| Image-native runs with fragments shared per component | 0.10 % smaller than without fragments, but 21.7 MB a night, 18.9 MB of it fragment blocks sent again because one small file changed |
| Runs named by their compressed digest alone | every compressor change a full fetch for everyone, about 805 MB for the desktop (E): the defect held against OCI |
| Binary deltas (zstd `--patch-from`) as the default | 6.6 MB a night, the smallest, but the receiver gets the uncompressed file and must compress it, byte-identical only with the release's compressor; matching by path finds nothing where paths move, as every module of a kernel does |

## Consequences

- A person's build composes in seconds and downloads what it lacks: the
  study's targets (E) are about 75 s for the large desktop's first build
  at 100 Mbit/s, almost all download, and 1 to 3.5 s after a change of
  the configuration. Build cache, download and update become one
  mechanism: a run is the same object in the release's store, the
  person's cache and a machine's slot.
- Built by M2.23: the pack's writer and its reader (fuzzed, `read_pack`),
  the index's pack lines (fuzzed, `read_release_index`), the layout
  published through the write-once store, the encoder's one block form,
  and the squashfs writer's 22 silent conversions of a value out of range
  made refusals (archreview-r79 R79-16; CONTRIBUTING §6a), since a reader
  trusts every field the writer writes. Not wired yet: the release's own
  step that writes the packs of what it builds -- today atomos's own
  programs; the initramfs's prefix and the UKI's kernel once the release
  builds them -- and the compressor pin's release check (M2.23).
- An image without shared fragments is about 1.2 % larger at the same
  level (64 KiB blocks, measurement 0219); at zstd-19 it is 0.05 %
  smaller than today's image at zstd-15. A no-fragment image at zstd-19
  more than 1.5 % above today's zstd-15 image refutes this record
  (the study's criterion (c)), as does a composed image that differs from
  a cold write of the same input (a), measured by piececompose's
  acceptance.
- Every component needs release-fixed account ids and declarations for
  what composition derives (accounts, enablement, identity files, merged
  caches); that is M15.103's and debianexit's, not a pack's.
- Reversing it means a person's build that packs again and updates that
  carry whole images; the packs' format is one module and one table of
  `ci/formats.tsv`, its layout one directory form.

## Amendments

### 2026-12-29: whole packs, a run fetched as a range of its pack (the coordinator's ruling)

The block's independent review found point 3 and coretech-r4's B-34
saying more than the layout does: B-34 had a run "kept and fetched under
the SHA-256 of its stored bytes, the `packs/<digest>` path's digest too",
while a pack lies whole under the SHA-256 of its table and a run is a
range of that file. It offered two ways: (A) whole packs with range
fetches, the text narrowed; (B) the table alone under its digest and every
run under its own. The coordinator ruled (A) on 2026-12-29 at 10:05,
against the review's recommendation of (B): a first installation is one
GET per pack, read in one stream, where runs of their own would be one
request and one file per distinct content -- tens of thousands for a
desktop; a mirror stays a copy of few files; and nothing is lost in
trust, since the signed index names a table's digest and the table names
every run's. So the text is made true and the layout stays:

- **A run's stored digest verifies it and is its key in the cache.** It is
  fetched as a range of its pack (`Run::range`), and taken only where its
  bytes are that digest's.
- **A pack lies under its table's digest**, `packs/<sha256>`, which
  verifies the pack as a whole -- the table by that digest, every run by
  the stored digest the table names -- and is **not the digest of the
  file's bytes**. A store that holds a blob only under the digest of its
  bytes is not where packs lie.
- **A relay or a cache holds a pack** by reading its table, holding the
  table to the digest the signed index names, checking each run against
  its stored digest, and only then keeping the file
  (`atomos_image::squashfs::pack::unpack`, which refuses a table of
  another digest before it decompresses anything); the release's own
  publishing does the same before it writes a pack once
  (`atomos_release_index::layout::publish`). What it keeps of a run, by
  its stored digest, a later pack's range need not fetch again.

**Bytes held twice across packs.** Each pack holds each of its contents
once; a content in two packs is in both. Counted on one real desktop
release of measurement 0509's pairs -- the laptop's v4 tree of
2026-12-13, split as 0509 splits it, a pack per Debian package
(`var/lib/dpkg/info/*.list`, merged `/usr` folded) and the files of no
package one pack, the runs at zstd-19 in 64 KiB blocks (measurement 0219,
"Bytes held twice across packs"): **601 packs, 33,348 runs in them, of
32,295 distinct contents; 761 contents in more than one pack; 9.25 MB held
twice, 1.11 % of the packs' 834.4 MB** -- Debian's changelogs and
copyrights, shared by the binary packages of one source. A machine that
keeps runs by their stored digest fetches each once.
