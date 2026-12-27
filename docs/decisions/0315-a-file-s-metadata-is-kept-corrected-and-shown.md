# 0315 -- A file's metadata is kept, corrected and shown, never removed silently; one engine, `atomos-metadata`, reads and writes it for every app

**Date:** 2026-12-23 · **Status:** accepted (the owner, voice,
2026-12-23 07:42, D-20261223-0742-5: "an export removes no metadata
silently; metadata is edited in Files for as many kinds of file as
possible"; his answers of 2026-12-24 02:03 and 02:04 to the research
block filemetadata's questions 1 and 2, D-20261224-0203 and
D-20261224-0204: the rule as sharpened, and the FileChooser portal as a
place that shows personal data; point 6 as his words of 2026-12-24 ~01:45
settle it, D-20261224-0145-4: the metadata editor is part of Files, so
the Document Viewer's document properties open Files' page, the block's
question 3; drafted by the research block filemetadata, landed by the
block metadatacore) · **Paragraphs:** §3, §5, §7 · **Rules:** R22.6
(amended here), R22.16 · **Rows:** M22.263, M22.264, M22.265, M22.267,
M22.269, M22.271, M22.274, M22.276, M22.278, M22.280 · **Amends:**
[0233](0233-one-metadata-reader.md) (the allow-list "written fresh on
every save" is replaced by point 1; the one reader grows into the engine
of point 3), [0247](0247-the-decode-helper.md) (§5: the helper hands over
the engine's record in the engine's own encoding, not a fresh EXIF block)
· roadmap M22.23, M22.27, M22.51, M22.112, M22.120, M22.159, M22.202,
M22.216, M22.218 (dated notes) · **Evidence:** the research block's
report `filemetadata-report.md`

The thumbnailer's own orientation reader of
[0235](0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md)
is gone already, by 0233's amendment of 2026-12-24 (picturehelper), which
moved the reader into the leaf `atomos-metadata` that this decision grows.
[0143](0143-the-sound-recorder-s-capture-settings.md) is unaffected: a
recording without a tag removes nothing.
[0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md),
accepted 2026-12-24, already carries point 4 below in its points 7 and 9;
the convertdesign draft's M22.217 is folded into M22.271.

## Context

A file carries facts beside its content: a photo's capture time, camera,
place, title, keywords and rating; a song's artist and cover; a video's
place and date; a document's author and template. The atomos Image
Viewer's model kept 40 EXIF entries on an allow-list and wrote them fresh
on every save, so a Save dropped XMP and IPTC (keywords, ratings,
captions, the IPTC copyright fields) and an Export dropped the place by
default (`saving.rs`, `Location::Removed`). The Converter's draft (0296
§7) had "Remove location and personal data" ticked in advance. The owner
ruled on 2026-12-23 that an export removes nothing silently and asked for
metadata to be seen and edited in Files for as many kinds of file as
possible.

Practice agrees with him. The Metadata Working Group's guidelines 2.0
(2010, §4) say: "Deletion of metadata MUST only be done with specific
intent"; "descriptive metadata ... must only be deleted by explicit user
intent"; "non-descriptive metadata ... should only be modified or deleted
if it is known to be inaccurate". GNOME's glycin, which Loupe edits
through, keeps every other segment when it rotates or crops a JPEG and
corrects only the orientation. darktable, Capture One and Shotwell export
every field, the place included, unless the person unticks it. Apple's
share sheet and photo picker include the place and offer to leave it out;
Android's picker leaves it out unless the receiving app asks.

## Decision

1. **The rule, for every app that writes a file: keep, correct, show.**
   - **Keep:** every piece of metadata the file holds stays, byte for
     byte where it is not touched -- what atomos cannot read (maker
     notes, unknown chunks, boxes and namespaces) included. Nothing is
     removed because a list does not name it.
   - **Correct:** what the change makes untrue is made true, by a closed
     table per kind of change (EXIF 3.0's Annex H and XMP Media
     Management are its sources): dimensions, orientation (upright
     pixels, orientation 1), colour profile, duration, page count;
     derived copies of the content (embedded thumbnails and previews,
     MPF images, a motion photo's video) recomputed or, where atomos
     cannot recompute them, left out; another program's edit
     instructions (`crs:`) left out when the pixels change; XMP's
     `InstanceID` new on every save, `DocumentID` new and `DerivedFrom`
     set on a new file. A proof the change breaks -- a C2PA manifest, an
     ODF signature, a PDF signature whose DocMDP forbids changes -- is
     named to the person **before** the write; the write leaves out a
     manifest or signature that would no longer verify, and a PDF
     certified against all change is not written.
   - **Show:** private data -- place (in any of its forms), serial
     numbers, names of people, unique identifiers, edit history that
     links copies, store accounts in purchased media, a document's
     template path, a download's origin in the file's extended
     attributes -- is kept, and is shown where the file leaves:
     the export and the Converter's window, Files' properties page, and
     the FileChooser portal (the owner, 2026-12-24 02:04,
     D-20261224-0204). Each offers one choice, "Leave out personal
     data", off at every start. What a target format cannot hold is
     mapped to its equivalent (MWG's mappings) and, where it cannot be,
     named before the write.
2. **Three operations, nothing else, change metadata:** *edit* (the
   person changes properties: only the touched forms change, every form
   present kept in step as MWG requires), *transform* (an app changes the
   content: point 1's corrections), *strip* (the person asks to leave out
   chosen classes: every form of them, in every place, and no byte of
   them left in padding). Strip's undo keeps what it removed in memory
   only, while Files runs, and is never persisted. An unreadable metadata
   block is carried as it is and named, never turned into an empty
   record.
3. **One engine, `atomos-metadata`**, Apache-2.0 (atomos's own code;
   [0103](0103-the-desktop-s-licence-boundary.md) makes GPL only what
   ports GNOME), a leaf on the one reader of each framing: `atomos-png`
   ([0251](0251-one-reader-of-a-png-s-framing.md)), `atomos-xml`,
   `atomos-archive`'s ZIP, and the PDF crates of
   [0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md).
   Three layers:
   - a **lossless container layer** that reads a file into regions --
     the content (never interpreted, kept byte for byte), metadata
     blocks, preserved structures and offset dependencies (MPF, `stco`
     and `co64`, `iloc`, maker notes at their original offset) -- and
     writes a plan of regions with its inverse delta;
   - **native models** of each standard: EXIF, XMP, IPTC-IIM with its
     digest, ICC (carried), ID3v1 and v2, APE, Vorbis comments, `ilst`,
     QuickTime keys, Matroska tags, PDF Info and XMP, ODF `meta.xml`,
     OOXML's core, app and custom properties;
   - a **semantic view**: properties of a closed vocabulary, each of a
     class -- descriptive, technical, personal, derived, proof --
     reconciled across forms by MWG's rules.

   The framings of formats no other part of atomos reads (JPEG, TIFF,
   RIFF, GIF, ISO BMFF, EBML, Ogg, FLAC) live in its container layer;
   a framing that gains a second reader of its own moves into a leaf, as
   PNG's did (0251).
   It is the one reader and the one writer of metadata in atomos:
   encoders and muxers write the content only, and the engine writes the
   metadata into their output. It runs in a helper confined by decision
   [0139](0139-the-desktop-s-helpers-confine-themselves.md)
   (`atomos-metadata`, under `/usr/libexec/atomos/`) for Files, inside
   the picture helper ([0247](0247-the-decode-helper.md)) beside the
   decoder, and inside the other confined readers that need it (the
   content index, mass rename); it is fuzzed per format, reading and
   writing. Audio's native models are lofty's (MIT OR Apache-2.0),
   adopted as atomos's own code under §5d rule 4 as the member
   `atomos-audio-tags` (the tag models alone); its file-level writing,
   MP4 walker and Ogg pager give way to the engine's container layer.
4. **No format has two writers.** The Converter, the image editor's Save
   and Export (M22.120, folded into the Converter's M22.216 by 0296) and
   `atomos-picture-write` write metadata through the engine;
   `atomos-pdf-write` (0254) writes a PDF's Info and XMP from the engine's
   model by incremental update; OpenRaster keeps the original byte for
   byte ([0248](0248-the-project-file-is-openraster-with-atomos-s-namespace.md)),
   and an export from it takes the original's record.
5. **A write is proven before it replaces anything.** The engine writes
   into a new file in the target's directory -- unnamed (`O_TMPFILE`)
   where the file system has it, else a hidden name; a second, fresh
   helper reads it back and must find the content equal to the plan's
   (for an edit or a strip: the original's content, judged per container
   -- the entropy-coded data, `IDAT`, the samples of `mdat`, an Ogg
   stream's packets, since re-paging changes its pages; for a transform:
   the encoder's output) and the metadata equal to the plan; the file
   takes the original's mode, extended attributes and ACLs, and its owner
   -- a file whose owner the person cannot give it is not replaced and
   says so; it is synced and renamed over the original in one atomic step
   (`renameat`), and the directory synced. The inverse delta, the size of
   the changed metadata, is the undo: it rebuilds the original byte for
   byte and is refused once the file has changed since. A file with more
   than one name is not replaced and says so. The modification time moves,
   as any change of content moves it (backups and synchronisers judge by
   it); the file's birth time becomes the write's, which no call can set
   back -- Files' page shows it changed at once, and the manual says why.
6. **Files' properties page is the one place to edit**, one file or many,
   opened by every app through `org.freedesktop.FileManager1.
   ShowItemProperties`; the viewer's information panel stays a
   read-only summary that opens it, and the Document Viewer's document
   properties (M22.202) open it too (the owner, 2026-12-24 ~01:45,
   D-20261224-0145-4: the metadata editor is part of Files). With many
   files, a field shows its value where all agree and "different values"
   where they do not, and only a field the person commits is written.

## Alternatives

- **The allow-list, rebuilt on every save** (0233, research §5): safe
  against stale thumbnails, but it removes what the person wrote
  (keywords, ratings, IPTC) without saying so: against the owner's rule.
- **Strip personal data by default on export** (0296 §7, iOS until 26,
  Android's picker): protective, but silent; the owner rejected it.
- **Edits in a database or sidecar** (Apple Photos, Shotwell, digiKam's
  options): the file leaves without them; a second store beside Files.
- **Several libraries** (exiv2 for pictures, TagLib for audio, GStreamer
  tags for video): C++ and C parsers of untrusted files, two writers per
  format, against 0235 and R22.6.
- **ExifTool's backup files (`_original`)**: safe, but a second file
  beside every edited one; the inverse delta gives the same safety
  without it.

## Consequences

- The editor's Save keeps every other program's metadata; its Export
  keeps the place unless the person leaves it out.
- The engine is about 51 days of work over ten rows; about 4.5 days of
  it move from M22.217 and M22.216.
- R22.6 reads: the metadata structure of every format is read and
  written by `atomos-metadata` alone; it decodes no pixel and no sample.
- The specification's area METADATA
  ([metadata.md](../specification/metadata.md)) states the engine's core
  as requirements, each traced to this decision.
- To reverse: an allow-list could come back as a choice of the strip
  operation; the engine stays.
