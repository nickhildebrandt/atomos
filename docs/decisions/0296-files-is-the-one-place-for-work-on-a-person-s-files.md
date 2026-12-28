# 0296 -- Files is the one place for work on a person's files: archives, metadata, converting and disk usage; Disks is an administration app of its own

**Date:** 2026-12-24 · **Status:** amended 2026-12-26 by 0399 (points 6
and 11: converting in atomos Media's worker), 2026-12-27 by its
amendment (point 6: scaling, turning and colour by its one renderer),
2026-12-27 by 0421 (point 7: the writers' engines) and 2026-12-28 by 0409
(Files recommends its commands); accepted (the owner, voice, 2026-12-24
~01:45, D-20261224-0145-4; the converting design from the research block
convertdesign, 2026-12-23, adapted by filesintake) · **Evidence:**
[measurement 0211](../measurements/0211-sampled-size-estimates-and-two-pass-size-targets.md);
the research blocks' reports `convertdesign-report.md` and
`filesintake-report.md` · **Amended by:** [0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (points 6 and 11; point 6 again by its amendment of 2026-12-27),
[0421](0421-one-picture-library-of-atomos-s-own.md) (point 7: the
writers' engines);
[0409](0409-what-a-window-can-do-a-command-can-do.md) (Files recommends its commands)

**Amends:**
- roadmap M22.23: "the read-only parts of Disks folded in" no longer
  holds. Files keeps removable media (mount, unmount, eject) and gains
  disk usage; drives, partitions, SMART, benchmarks, formatting and images
  are the Disks app's.
- [Q-589](../QUESTIONS.md#settled): the Archive Manager's features move
  into Files (M12.32); the interim app goes with it, its file types and
  bus name to Files.
- roadmap M22.120: folded; its writers become the one picture writer, its
  dialog goes, its Export becomes Files' converting window.
- metadata through `atomos-metadata` (the metadata engine's decision, which lands
  with the engine's first block, 03-metadatacore), which reads ISO BMFF
  and Matroska (M22.271, the brief 04-metadatavideo; convertdesign's
  M22.217 folded there).
- R22.20, by one sentence: by default the format a purpose needs, within
  the consent ([0118](0118-one-consent-for-everything-proprietary.md)).
- R22.59: "Files with Disks" reads "Files"; Disks holds no device access
  and has no host-access profile (point 2).
- [0246](0246-the-document-scanner-s-pages-decoded-in-process-encoded-by-gdkpixbuf.md)
  and [0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md)
  (their JPEG), once the picture writer's users move (M22.225);
  [0143](0143-the-sound-recorder-s-capture-settings.md) (the Sound
  Recorder's encoding), once M22.223 lands.
- [0262](0262-apps-contribute-to-the-shell-as-declared-providers.md)'s
  first providers (02-fileactions item 4): the Archive Manager and "the
  converter's app" are no providers; Files declares "Convert…" as a file
  action of its own, so the viewers list it.

**Rows:** M22.213 to M22.225 (converting); M22.321 (disk usage);
M22.323 to M22.327 (Disks).

> **Amended 2026-12-28** by
> [decision 0409](0409-what-a-window-can-do-a-command-can-do.md)
> (the owner, 2026-12-27 15:26, D-20261227-1526-25: what a window can do
> and makes sense on a command line, a command does too). Each of Files'
> functions that passes 0409's test has its command on the same library,
> which Files recommends by 0264's `recommends`: `archive` for archives,
> `transcode` for converting, `metadata`, `trash`, `search`, `xdg-open`
> and `drive` for people's media; copying, moving, listing and disk usage
> are the compatible commands' (`cp`, `mv`, `ls`, `du`, `df`). The
> archive manager's command-line options leave with 05-archivesinfiles,
> and `archive` (49-archivecommand) carries their functions; disk usage's
> tree stays the window's (D-20261223-0301).

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place). **Point 6** reads: video and sound
> convert in atomos Media's confined worker, `atomos-media-host`, under
> its convert purpose -- roadmap M22.214's one worker, the player's
> decoder and the converter's worker one program -- by libavformat and
> libavcodec of atomos's own build: no autoplugging, streams that already
> fit copied packet by packet; scaling and turning by libswscale and
> libavfilter with exactly the named filters, which only the converter
> uses (and libswscale the video thumbnails); FFmpeg and dav1d are never patched; a missing piece is a stage of
> atomos Media's converter. Converting an HDR video to an ordinary one is
> such a stage, by a filter FFmpeg's newest release has ready
> (D-20261225-0425-2 and D-20261225-0427-4 as 0399 reads them onto
> FFmpeg; the brief 05-tonemap). The briefs 04-transcoder and 08-smartcut
> build it so. **Point 11** reads: without the consent the image carries
> FFmpeg's royalty-free build, so video and sound in VP8, VP9, AV1,
> Theora, Opus, Vorbis, FLAC and MP3 convert; H.264, HEVC and AAC are
> refused by name; nothing is built for that case alone.

> **Amended 2026-12-27** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> as amended 2026-12-27 (the owner's decisions D-20261227-0900,
> D-20261227-0926-4 and D-20261227-1526-40, quoted in that amendment;
> the coordinator's ruling (a) on the study mediaediting: one pixel path,
> libswscale not built). In point 6 as 0399 read it, "scaling and
> turning by libswscale and libavfilter with exactly the named filters,
> which only the converter uses (and libswscale the video thumbnails)"
> reads: deinterlacing and the HDR conversion by libavfilter's named
> source stages, which only the converter uses; scaling, cropping,
> turning and colour conversion by atomos Media's one renderer,
> `atomos-media-render`, drawing on the graphics card in the convert
> purpose's worker; a video thumbnail converted out of YCbCr by
> atomos-colour and scaled by atomos-resample, the one resampler. The
> conversion is the export of a one-clip composition, and the smart cut
> the export's pass-through over a composition (the briefs 04-transcoder
> and 08-smartcut).

## Context

The owner, 2026-12-24 ~01:45: "Generell das Archivprogramm soll auch in
den Dateimanager eingebaut werden ... Unser Metadatenbearbeiter kommt in
den Dateimanager und das Converter-Programm kommt in den Dateimanager
... die Belegungsanalyse, Baobab, ... in den Dateimanager mit integriert
... Aber Laufwerke sollte doch sein eigenes Programm sein ... Das ist ja
ein Verwaltungstool ... aufgebaut ist wie GNOME Disks."

Earlier: converting is one way only, every option wherever it is opened
(2026-12-22 23:47); metadata is edited in Files for as many kinds of
file as possible (2026-12-23 07:42); long work of every app runs
detached in one central service that survives the app's crash
(2026-12-24 01:45, D-20261224-0145-2, M12.88).

The study convertdesign recommended an app of its own for converting,
for three reasons: one confinement profile for encoders, work that
outlives the window it came from, and one bus entry. The operations
service (M12.88) now carries the second for every app; the confined
transcoder carries the first wherever the window lives; Files' bus name
carries the third. Nothing is left that needs a program of its own.

## Decision

1. **Files is the one place** where a person works on their files:
   browsing, copying, archives (opened as folders, extracted, compressed),
   metadata (read and edited in Files' Properties), converting (pictures,
   sound, video) and disk usage. None of these is a program in the app
   list, and no other app carries a second form of them. Apps that show a
   file reach Files' part by its file action (0262) or its bus interface.
2. **Disks is an administration app of its own,** built after GNOME
   Disks' workflow (newest main), with no C taken over: drives,
   partitions, SMART, benchmarks, formatting, partitioning, disk images,
   and unlocking and passphrases (held on the owner's question on
   encrypted people's media, row M22.327). It is built on atomos's own libraries and
   services (the hardware library's inventory and disk health, fdisk's
   partition code, the media service's jobs and mounter, the one disk
   writer) and holds no device access itself. Everything the project's
   configuration owns (the machine's boot disks, its pools' members, the
   sources of its configured mounts, its vault) is shown and explained,
   and every act on it is refused with the reason and the way that does
   it (`atomos.yaml`, `atomos disk`), decided by one classification that
   the terminal's tools and Disks share. Writing an image to a drive stays
   Files' window ([Q-637](../QUESTIONS.md#settled)); Disks opens the same
   window.
3. **Long work** of every part of Files (copying, extracting, compressing,
   converting, metadata written to many files, writing a drive) is a kind
   of work of the operations service (M12.88): a described piece of work,
   never a closure; its parsers and encoders run in their confined
   helpers, never in Files and never in the service.
4. **Converting is one window of Files**, the same wherever it is opened
   from, for one file or many, always with every option:
   - opened by Files' "Convert…", by the same file action in every app
     that shows a file, and by the image editor's Export…, which hands
     over the rendered picture as a sealed frame
     ([0247](0247-the-decode-helper.md)'s form) on Files' bus interface;
   - ordered: the files with a before/after preview; the purpose
     (Sending, Plays Everywhere, Best Quality, Sound Only, Custom); format,
     quality and size with privacy, each with one sentence on its effect;
     the destination; More Settings with every option in the same window;
     a summary always in sight: sizes before and after, time once
     measured, the drive's free space after;
   - after a successful conversion it offers to move the originals to the
     Trash; nothing happens by itself (the owner, 2026-12-23 06:40).
5. **One catalogue of encodings,** `atomos-encoding`, with the one
   component that explains a choice's effect on quality, size and
   processor load: used by the Camera (first), Files' converting, the
   Sound Recorder and screen recording. Formats, encoders in order (card
   first), five quality steps measured at equal perceived quality, what
   the machine can do at run time, what the consent (0118) allows.
6. **Video and sound convert through an explicit graph** on the playback
   chain's tables, in a confined transcoder
   ([0139](0139-the-desktop-s-helpers-confine-themselves.md)): no
   autoplugging bin, no `encodebin`; streams that already fit are copied;
   GStreamer is never patched; a missing piece is an element of atomos's
   own (tone mapping).
7. **Pictures are read only through `atomos-picture`** and written only
   by `atomos-picture-write`, the one picture writer (the editor's Save
   and `atomos-openraster`'s PNG too); PDF is `atomos-pdf-write`'s
   (decision 0254, the PDF engine, which lands with its first block,
   pdfsyntax). They write content only; the metadata is
   `atomos-metadata`'s.
8. **Originals are never written:** names follow Files' keep-both rule;
   no partial file is visible (the service's staging and publish).
9. **Metadata is kept, corrected and shown** (the metadata engine's decision; the owner,
   2026-12-23 07:42: an export removes no metadata silently):
   - every block of the source is carried into the output, mapped to the
     target format's forms; what it cannot hold is named before the
     conversion;
   - what the conversion makes untrue (size, orientation, colour
     profile, duration, thumbnails) is corrected;
   - personal data (place, serial numbers, names, identifiers) is shown
     in the window's privacy section with one switch, "Leave out personal
     data", off at every start (the component of M22.264, a row of the
     metadata engine, which 03-metadatacore lands; the owner,
     2026-12-24 02:03, D-20261224-0203);
   - encoders and muxers write content only; `atomos-metadata` writes the
     metadata into their output (that decision's point 4).
10. **Sizes before starting** (measurement 0211): pictures by encoding;
    video at constant quality by twelve warm sample windows shown as a
    range as wide as the encoder family's measured error; size targets by
    two passes aimed 3 % under, a check and one retry.
11. **Without the consent:** Debian's bad, ugly and libav sets are absent
    ([0220](0220-the-media-stack-is-a-module-of-its-own.md) §5), so
    pictures and sound convert and video is refused by name (libvpx serves
    the Camera's recording only, the owner 2026-12-22 23:43); patent-pool
    formats and VP8/VP9 are refused by name; nothing is built for that
    case alone.
12. **Disk usage is a view of Files** over a folder, a drive or a dataset:
    what ZFS knows without walking (the dataset's use, its snapshots'
    share, compression) is shown apart from what a walk finds, and
    deleting from it is Files' own operation, with the honest statement
    of what the deletion frees now and what snapshots still hold.

## Alternatives

- **The Converter as an app of its own** (convertdesign's
  recommendation): its reasons are met by the operations service, the
  confined transcoder and Files' bus name; it would be a second place
  beside Files, against the owner's 01:45 words.
- **A kit component embedded in every app:** the same window by code, but
  every host's profile grows by the encoders and every host carries the
  window: ruled out as before.
- **Disks folded into Files** (M22.23 as written): administration is not
  file work; a drive's partitions and SMART belong in a tool for that,
  as GNOME has it.

## Consequences

**Easier:** one place to look; one queue (the service's); no "create
beside" grant for a converter app (Files and the service write as the
person); one catalogue for every app that writes media.

**Harder:** Files grows; each part is a module of `atomos-files` over a
GTK-free model crate of its own, so that the window's code is tested
apart and Files' start stays within its budget (R22.9). The editor's
export crosses a process boundary (a sealed frame).

**To reverse:** a part could move into a program of its own; its model,
helper and service kind stay as they are.

## Amendments

### 2026-12-27: the writers' engines (decision 0421)

Point 7 stands -- pictures read only through `atomos-picture`, written
only by `atomos-picture-write`, content only -- and decision 0421 point 9
names what writes behind it: PNG, WebP, JPEG, TIFF and JPEG XL by their
owner crates, atomos's own code (`atomos-png`, `atomos-webp`,
`atomos-jpeg`'s encoder from jpegli's methods, `atomos-tiff`,
`atomos-jxl`), AVIF and GIF by atomos Media's worker (its AV1 encoder and
`mov` muxer; FFmpeg's `gif` encoder with `palettegen` and `paletteuse`).
The research block convertdesign's door to C encoders (its §8.4, and
03-picturewrite's rule "a safe Rust encoder within 10 % of the C library,
else a binding") is closed: no C picture library is bound for writing.
