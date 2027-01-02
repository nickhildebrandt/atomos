# 0247 -- The decode helper: a picture decoded, sized and colour-managed in a confined process of its own

**Date:** 2026-12-21 · **Status:** amended; accepted 2026-12-27 as
amended by 0421 (the coordinator's intake of the study imagelibrary);
accepted 2026-12-25 (the coordinator, on the review of M0.129: built, a
detail of the implementation); proposed from 2026-12-21 (roadmap M22.112,
the image editor research's E1; libjpeg-turbo stays out under decision
0235, ruled 2026-12-22) ·
**Amended by:**
[0315](0315-a-file-s-metadata-is-kept-corrected-and-shown.md) (§5: the
engine's record in its own encoding);
[0421](0421-one-picture-library-of-atomos-s-own.md) (its decoders and
`moxcms` adopted, the protocol's raster, region and planes, the open
point carried) · **Paragraphs:** §3, §4, §5, §7 · **Builds on:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (the confined
helper), [0233](0233-one-metadata-reader.md) (one metadata reader, run in
the decode helper), [0235](0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md)
(no C decoder reads an untrusted image) · **Amends:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (`clone` for a
thread; SC-12's kinds, §9; 2026-12-23: `fcntl` with `F_GETFD` alone, §9,
and a helper's last line, §3) · **Amended by:**
[0350](0350-where-a-function-several-programs-need-lives.md) (2026-12-29:
§2's datagrams replaced by the one framed channel)

> **Amended 2026-12-26** (block jpegowner; C-FORMATS-1, one crate owns a
> format): the helper decodes a JPEG by atomos's one JPEG decoder,
> `atomos-jpeg`, a library on `zune-jpeg` that the PDF engine's
> `DCTDecode` calls too (§1 and §6 as amended): the scale is chosen, the
> colour space set and the decode's bytes reserved there, of a budget of
> the helper's whole address space, so that a decode whose bytes alone
> exceed it is answered as too many pixels before it allocates; that
> budget nothing can stop is not polled, as `zune-jpeg`'s cancellable
> decode is the slower. `png` is still called directly. The decode takes
> the time it took: measured on the block's final tree in one release
> process on a build VM, the helper's former calls of `zune-jpeg` and
> `atomos-jpeg` interleaved, 400 decodes each, four runs, the medians of
> the 24-megapixel photo whole are within 2 % of before (66.3 to 78.9 ms
> against 66.2 to 80.3), at the size of a 2,560 by 1,600 screen within
> 0.3 % (72.9 to 106.6 against 72.7 to 106.3), and of a 12-megapixel grey
> photo at that size within 1 % -- inside the spread of the runs, which
> ran on a shared VM; and 144 decodes
> of the fixtures and the photos give the same pixels. The confined
> first frame's test of 140 ms passes, with `atomos-jpeg` optimised in
> the tests as the helper is, since the decoder's generic code is
> compiled where `atomos-jpeg` names it; its own alternated
> measurement varies on a shared build VM more than any difference here
> (the base's median 116 to 161 ms in three rounds).

## Context

The Image Viewer, and the editor it is extended to (`research/image-editor.md`),
opens photos from anyone: a web page, a message or a USB stick may hand a
person a picture made to break the decoder that reads it. R22.16 and
decision 0139 have such a picture decoded in a helper that confines itself
before it reads a byte; decision 0233 puts the one metadata reader into the
same helper; the research's §7.1 to §7.4 split glycin's design into a
client and its loaders, ask for the first frame at the size of the screen,
and set a colour policy: sRGB and Display P3 kept, any other profile
converted into a wide space, never clipped to sRGB.

Row M22.112 named libjpeg-turbo for the JPEG decoder, for its reduced
inverse DCT: a 24-megapixel photo shown on a screen of 2560 by 1600 needs
only a quarter or a half of its pixels decoded. It also named glycin's
loaders, adopted and started through the confinement helper.

## Decision

1. **Two crates, as the research's §7.1 splits glycin.**
   `atomos-picture` is the program's side: the protocol and the client,
   no decoder. `atomos-picture-loader` is the helper, a library its tests
   and fuzz targets reach and a program installed as
   `/usr/libexec/atomos/atomos-picture-loader`.
   **Nothing of glycin is adopted**, against the row: glycin is its
   design -- a client, loaders in processes of their own -- around glue
   that atomos already has in its own form. Its peer-to-peer D-Bus
   between client and loader is replaced by the fixed messages of §2 (the
   archive reader's kind, M12.26); its bubblewrap sandbox by decision
   0139's confinement, which the helper lays on itself; its loaders'
   dispatch through `image-rs` by the two decoders it would call,
   `zune-jpeg` and `png`, called directly; its colour conversion in the
   client by `moxcms`, its own ICC engine, run in the helper (§7). What
   is left of glycin's code is that glue, which atomos would carry
   only to replace.
2. **The transport is a datagram socket pair of fixed binary messages**,
   each one datagram of at most 64 KiB (the archive reader's kind, M12.26),
   every number little-endian: a 16-byte request (a box in the orientation
   the picture is shown in, or the whole picture; the colour space
   wanted), answered by a refusal, or by the metadata and then the frame's
   header. The readers are total and pure, fuzzed
   (`read_picture_message`) and held by property tests.
3. **The pixels travel in a memory file the program makes and seals**
   *(amended 2026-12-23, below)*: the client makes it empty and open to
   sealing, and hands it over as the one descriptor beside the request;
   the helper writes the frame into it from its start (`pwrite(2)`) and
   then sends the header, with no descriptor. The client then seals it
   with all four seals (`F_SEAL_WRITE`, `GROW`, `SHRINK`, `SEAL`) and takes
   it only at a size of exactly the header's stride times its height. With
   the write seal set, no process -- the helper included -- can change a
   byte of it, and no mapping that could is left, for the kernel refuses
   the seal while one is: so the program may map it read-only and hand it
   to GDK as it is, or read it (`Frame::pixels`). A seal the kernel
   refuses is the helper's doing -- a writable mapping left, or the seal
   against seals set first -- and breaks the protocol. A memory file's
   writes count against `RLIMIT_FSIZE`, so the helper's file-size limit is
   the largest frame, not nought (the research's §7.2 said nought). A
   memory the helper cannot write the frame into is refused
   (`Refusal::Memory`), and the helper stays for the next request.

   *(Amended 2026-12-23, roadmap M0.278, archreview-r37 R37-2.)* §3 first
   had the helper make the memory, seal it and send it beside the header.
   A stage of tests ended the helper by its filter (`SIGSYS`) before it
   answered -- once, its only such red in the 2,203 gate captures kept --
   and the cause was proven on a build VM: the kernel refuses a
   descriptor's send (`ETOOMANYREFS`) while the sender's user has more
   descriptors in flight than the sender's `RLIMIT_NOFILE`, and the helper
   may open eight. With nine held in flight by another process of the
   same user, the helper's send of the memory was refused five times in
   five, its work ended, and its exit -- `exit_group`, off its list, as
   every end of a confined helper is (decision 0139) -- ended it; with
   eight, five frames in five came. A stage of tests passing 253
   descriptors at once, or on a desktop whatever the person's other
   programs pass at a busy moment, can hold more than eight. The helper
   therefore hands over no descriptor: the program sends one under its own
   limit, as every program does, and a send it is refused is said at once
   rather than waited out. This is the cure this decision's Open section
   first named for a compromised helper's memory files, taken out of it:
   `memfd_create` and `sendmsg` left the helper's list (with `recvfrom`,
   for `recvmsg` and `pwrite64`), so a helper taken over holds no memory
   file but those its requests brought -- at most five beside its three
   descriptors, against some sixteen before -- each bounded by its
   file-size limit. A helper whose work ends says why on its standard
   error before its filter ends it at its exit. The memory is sealed by
   the program after the header, not sized before the write: a helper's
   header may claim any frame up to the largest either way, so sizing
   first bounds it no tighter, and costs a round trip.
4. **The client holds every answer to the protocol before a pixel is
   read**: the metadata before the frame and once; the frame's size
   exactly `protocol::fitted` of its stored size into the box, turned
   where the record's orientation transposes; the space the one asked for;
   no descriptor with any message. A request is
   never waited to be sent: a helper that leaves its requests unread
   breaches the protocol. A breach, a malformed message, a missed deadline
   or an ended helper ends the helper, and the channel is emptied of what
   it left there; a refusal leaves it running for the next request.
5. **The metadata is the one reader's record** (decision 0233), read in
   the helper and handed over as a fresh EXIF block written by the
   reader's own writer; the client reads that block again with the same
   reader's EXIF part alone, never its readers of JPEG and PNG. The pixels are never turned by the orientation: the program
   applies it as it shows them.
6. **JPEG is decoded by `zune-jpeg` at the smallest scale of its reduced
   inverse DCT that still holds the frame** -- an eighth, a quarter or a
   half of each side (`JpegScale`, `decode_scaled_into`), or whole where
   none does -- and resized from there to the frame (§8); not by
   libjpeg-turbo. libjpeg-turbo reads an untrusted image in C, which
   decision 0235 rules out for Files and which this decision rules out
   here; binding it would take a sixth crate allowed `unsafe` (§3), which
   only the owner grants. A 24-megapixel photo for a screen of 2560 by
   1600 decodes at a half, a quarter of the samples to take into linear
   light and filter. zune-jpeg's decode at a half takes more processor
   time than its whole one (66 to 74 ms against 50 to 57, measurement
   0173): its reduced output leaves the decoder's fast loop over a row's
   blocks. The resize after it takes 9 to 11 ms against 24 to 28 from the
   whole picture, so the frame takes the same time either way, about 91
   ms, and the half about 150 ms of processor time in all against 230 to
   270.
   The reduced transform keeps each 8-by-8 block's lowest frequencies of
   its stored samples: a low-pass of the code values, an averaging in
   gamma space over the scale's two, four or eight pixels, which the
   linear-light resize after it cannot undo. The scale is the smallest
   that holds the frame, so that resize still reduces by up to two, in
   linear light, and the error stays where gamma-space averaging is
   largest: a pattern finer than the scale. Against a whole decode
   resized in linear light, a photo's frame differs by a mean CIEDE2000
   of 0.35 and at most 3.9, under one just-noticeable difference on
   average; columns of black and white one pixel wide, gamma averaging's
   worst case, by a mean of 18.7 (measurement 0173, its second
   addendum). PNG is decoded by `png`, whole, its sixteen-bit samples
   handed over little-endian.
7. **Colours are managed in the helper, by `moxcms`.** A profile is judged
   by a lattice of probe colours (216 colours, or 256 greys) within one
   step of eight bits: one that maps them as sRGB does is sRGB, as Display
   P3 does is Display P3, and the pixels are kept; any other profile is
   converted, in stripes of 256 rows, into BT.2020's primaries with sRGB's
   transfer at sixteen bits. A PNG's `cICP` comes before its `iCCP`. A
   profile that does not read, or describes other pixels than the
   picture's, is no description: the picture is taken as sRGB. A request
   for a space converts into it. **Amended 2026-12-25** (the coordinator,
   block paint): the profile is read and the transform made by
   `atomos-colour`, the one reader of ICC profiles, a library the display
   list of decision 0254 shares, which the helper calls inside its
   confinement.
8. **The resize is the helper's own Lanczos3, in premultiplied linear
   light** (the research's §7.4; `resize.rs`). A resize of the stored
   samples averages their code values, not their light: a pattern of
   black and white one pixel wide comes out at 128 of 255 where its light
   is 188, and the frame is the proxy the editor's edits and histogram
   read, so the error would spread. Each row of the picture is read once,
   taken into linear light by a table of its samples' values as it is
   read, filtered along into a window of as many rows as the filter is
   tall, and summed down the window into the frame's rows, which a table
   puts back into the transfer -- 2^16 steps of linear light for
   eight-bit samples, 2^20 for sixteen, each step under a sample's value
   by black, where the transfer is steepest. No linear copy of the picture
   is made, and the resize takes the frame's room, not the picture's.
   Alpha is multiplied into the linear samples and divided out, so that a
   transparent pixel lends its neighbours no colour. The frame's rows are
   filtered in eight bands, the first on the helper's thread and each other
   on one of its own -- a laptop's hardware threads at the least, a
   number and not the machine's count, which the standard library reads
   from the cgroup's files that the helper's confinement refuses -- while
   the decode before is one thread's. The metadata is read on a thread
   beside the decode (§5), which takes the scale that holds the frame
   either way round and so does not wait for the orientation. The sums are 32-bit floats; each layout of
   samples has a filter of its own, its channels known to the compiler.
   Every frame's samples carry sRGB's transfer -- each of the three
   spaces has it -- so one pair of tables serves all. A picture in sRGB
   or Display P3 is resized first and its colours managed after (§7), at
   the frame's size; any other is converted into BT.2020 with sRGB's
   transfer first, and resized after. `fast_image_resize`, which this
   decision first took, mapped the whole picture into sixteen-bit linear
   samples before its filter: 37 ms of the 6000-by-4000 photo alone, and
   a copy the size of the picture.
9. **The confinement is decision 0139's**: an explicit map of
   descriptors (0 the picture, 1 the channel, 2 the program's standard
   error), an environment of nothing but a coverage profile's path and,
   since 2026-12-25, glibc's arenas bounded to one
   (`GLIBC_TUNABLES=glibc.malloc.arena_max=1`, set by the launcher for
   every helper: each thread's arena otherwise reserves 64 MiB of the
   address space below, measurement 0362), its
   limits (an address space of two of the largest frame -- a whole
   picture and its colours converted beside it -- and 1 GiB, a file size of
   the largest frame, eight descriptors, thirty seconds of processor
   time), `no_new_privs`, Landlock without a path and a seccomp allow-list
   that is the trace of its reference work. **The list holds `clone`, for
   the resize's threads (§8), and this decision amends 0139 for it:**
   0139 refused `clone` on every list, a helper then working on one
   thread. A filter whose list holds it lets `clone` run only with the
   flags of a thread as the C library makes one -- `CLONE_VM`, `FS`,
   `FILES`, `SIGHAND`, `THREAD` and `SYSVSEM`, with or without `SETTLS`,
   `PARENT_SETTID` and `CHILD_CLEARTID`, nothing in the high word -- and
   ends the helper at any other: a process, a `vfork`, a namespace of its
   own. `clone3` stays refused, its flags in memory no filter reads; it is
   answered `ENOSYS`, on which the C library makes its thread by `clone`.
   For that, SC-12 (decision 0139) gains three kinds of instruction: a
   load of either half of the first argument, an `and` with a constant,
   and the return `Unsupported` -- `ENOSYS` and no other number. Its
   reason holds: a fixed, nonzero error is a call failing as one the
   kernel lacks, which no caller takes for success. A thread shares the
   helper's memory, descriptors, limits, filter and Landlock domain, so
   it adds no reach; it lets a helper taken over by its picture run on
   more cores at once, within the same thirty seconds of processor time,
   which every thread counts against. The threads are made by the
   standard library's scoped threads, and end before the frame is handed
   over. Tested: a probe under a list with `clone` makes a thread and is
   ended at a process; under one without, it makes the process.

   *(Amended 2026-12-23, roadmap M0.278.)* The list holds `fcntl` as a
   margin entry: the standard library, in a build with debug assertions
   -- the tests' -- checks that a descriptor it closes is open
   (`F_GETFD`), and the helper built as it ships makes no `fcntl`. The
   helper lays a restriction on its list, in its code, as every program
   lays its own (`AllowList::restricted`, roadmap M21.6): `fcntl` runs
   only with `F_GETFD` as its command, its second argument, and any other
   ends the helper: a lease or a lock on the person's file, its status
   flags changed, a descriptor copied. One list and one filter serve every build: a list
   that differed by build would ship a filter the tests never ran.
   Tested: under the helper's own layers a probe reads its channel's
   flags (`F_GETFD`) and is ended at its status flags (`F_GETFL`), which
   it reads without the filter.
10. **One new direct dependency**: `moxcms` 0.9.3 (BSD-3-Clause OR
    Apache-2.0; with it `pxfm`), the ICC engine glycin uses, in pure Rust,
    optimised in the development profile with the decoders, so that the
    first-frame budget is a gate in every test run. `fast_image_resize`,
    taken first, left with the helper's own resampler (§8). **Amended
    2026-12-25**: `moxcms` is `atomos-colour`'s, the owner of ICC profiles
    in ci/formats.tsv, and the helper's through it.

## Consequences

- A program shows a photo through `atomos_picture::client::Loader`; no
  decoder runs in its process.
- The first frame's processor time is a test with a budget
  (`tests/confined.rs`): a 24-megapixel JPEG fitted to 2560 by 1600, the
  median of nine runs of the helper's processor time within 100 ms as an
  image ships it, and within 140 ms in a test build, whose metadata
  reader is unoptimised and whose decoders have no link-time optimisation;
  judged where the machine is quiet, and a run on a busy one says that it
  was not. Resizing the stored samples, the helper took 82 ms; resizing
  in linear light by `fast_image_resize`, about 185. **Decoded at a half
  (§6), resized by its own resampler on eight threads (§8) and its
  metadata read beside the decode, it takes 88 to 93 ms as shipped and
  100 to 111 in a test build, on two VMs at a load of 0.25 to 0.29 per
  processor:
  within the budget** (measurement 0173, its second addendum). The time
  the test reads is the helper's first thread's, which decodes and
  filters the first of the even bands while the others run: the time
  from the request to the frame on an idle machine. All its threads
  together take 140 to 150 ms.
- **The editor's proxy keeps this budget.** Its frame is this frame -- the
  screen's size, asked by the same request of the same helper -- and the
  edits run on it after it is shown; a budget of its own would be needed
  only for a proxy larger than the screen, which the research does not
  ask for.
- A pattern at the reduced decode's own frequency comes out darker than
  its light: columns of black and white one pixel wide, decoded at a
  half, by a mean CIEDE2000 of 18.7 from the whole decode resized in
  linear light (§6). A photo differs by 0.35 at the mean.
- The client and Files's thumbnailer hand their helper its file the same
  way, by one code path in the helpers' launcher (decision 0139):
  `launch::opened` (read-only, no terminal taken, no wait on a pipe, a
  regular file of at most the helper's bound), `launch::environment` and
  `launch::Ending`, so that a hardening of it reaches both.
- Files's thumbnailer still decodes on its own path with its own reading
  of the orientation, against decision 0233; it moves onto this helper in
  a later row.
- The metadata reader lives in `atomos-image-viewer-model`, so this crate
  depends on an app's model; a leaf crate for it is a later row.
- A JPEG in CMYK is converted by the decoder's own formula, not by its
  profile. WebP, GIF, TIFF, AVIF, JPEG XL, SVG, HEIC and raw files, the
  early scans of a progressive JPEG and the Image Viewer's use of the
  helper are later rows.

## Alternatives

- **libjpeg-turbo, as the row said.** Its decode at half the size is
  faster -- the research measured 50 ms to the frame against zune-jpeg's
  60 to 67 -- and a third of the memory, but it is C reading an untrusted
  image (against decision 0235), a sixth `unsafe` exception, and a C
  library in the helper's trace; ruled out under decision 0235 on
  2026-12-22.
- **The whole decode, resized on the threads.** As fast to the frame as
  the half (measured alternately at about 91 ms each, measurement 0173),
  and exact in light where the half averages its stored samples (§6);
  but it takes 230 to 270 ms of processor time against about 150, the
  whole picture's samples taken into linear light and filtered, and the
  coordinator's ruling of 2026-12-22 asks for the reduced decode first.
- **glycin itself, or its loaders adopted** (the row's wording). Peer
  D-Bus, bubblewrap and its loaders as separate programs, colours
  converted to sRGB in the client (wide gamut clipped): against decision
  0139's confinement and the research's colour policy. Its loaders alone,
  adopted, would bring their D-Bus server and `image-rs` glue, each
  replaced here (§1).
- **Colour management in the program.** The program would parse an
  untrusted profile; it is parsed in the helper instead.
- **The helper writing the pixels through a shared mapping.** `mmap` is
  on its list already, for its allocator; but `atomos-syscall` wraps no
  `mmap(2)`, and neither crate may map without it, having no `unsafe` of
  its own (§3). Written with `pwrite(2)`, the frame costs one copy of a
  screen's pixels.
- **A higher limit of descriptors for the helper** (2026-12-23), so that
  its send of the memory passes the kernel's bound on descriptors in
  flight. The bound is the user's, over every process of the person, so
  any limit only moves the point where the helper's frames fail with
  what other programs pass; and it would loosen the bound on what a
  helper taken over holds. The program making the memory removes the
  send (§3).

## Amended 2026-12-24

- **A sealed copy for a program that has read the picture already.** The
  Settings look at a person's picture before it is decoded (GNOME's mark
  of the initials, decision 0241 amended the same day), so they hold its
  bytes: `Loader::start_copied` hands the helper those bytes as descriptor
  0, a memory file written by position and sealed against writing,
  growing, shrinking and further seals, in place of the person's file.
  The helper reads it as it reads a file; it never holds the person's
  file, nor a descriptor it could write through, and decodes exactly the
  bytes the program looked at. This closes "The person's file in the
  helper" below for that program; `Loader::start` keeps handing the file,
  as the Image Viewer's pictures may reach the helper's bound of 256 MiB.
- **The first program on the helper** is the Settings (roadmap M22.291),
  and the desktop image carries the helper at
  `/usr/libexec/atomos/atomos-picture-loader` (`atomos_config`'s
  `PICTURE_LOADER`, held to `client::PROGRAM` by `atomos-picture`'s test).
- **No program decodes a picture in its own process: a ban in every
  crate.** What this decision builds on -- decision 0235, no C decoder
  reads a picture a program must not trust -- is held by construction:
  GdkPixbuf's loaders, and GDK's and GTK's functions that decode a file,
  a stream or bytes, 26 in all, are refused by Clippy at their resolved
  paths, however they are imported, in every crate of the workspace. A
  check of class S (decision 0279, section 2) of the desktop's rule
  R22.16: keeping those decoders out of a program's process is the
  security property. Each is a row of the owner table, `ci/owners.tsv`,
  written into `clippy.toml`; the desktop kit's test
  `every_decoder_the_workspace_refuses_is_named_and_decodes_a_picture`
  names each under an `expect` and has it decode a picture, so that no
  row names a function gone or stops firing unnoticed, and a test that
  reads a reference picture of its own is granted it by its row. A
  program that meets the refusal decodes through `Loader` here. What no
  path reaches -- a file set as a property, a loader made as any GObject,
  a header read, a file's icon, a pasted or dropped picture -- the table
  names as not refused; atomos uses none of them today.

## Open

- **`zune-jpeg`'s reduced decode on its fast loop.** The decode is now
  most of the frame -- 66 to 74 of its 90 ms, on one thread -- and the
  decoder's reduced output takes its general loop over a row's blocks,
  so it is slower than its whole decode. A reduced decode as fast as the
  whole one would take about 20 ms off the frame and widen the budget's
  margin of 7 to 10 ms; it is the decoder's, for its authors or a later
  row.

- **The person's file in the helper** (closed for the Settings on
  2026-12-24, above; closed for every program on 2026-12-31, below). Descriptor 0 is the picture's own file, read-only.
  Since 2026-12-23 a helper taken over can take no lease or lock on it:
  its filter lets `fcntl` run with `F_GETFD` alone (§9). It can still
  hold the file open as long as it runs; the program handing over a
  sealed copy in a memory file, as the Settings do, takes the file out of
  the helper. A later row for the other programs.

## Amendments

### 2026-12-24: the metadata reader in its leaf; the picture's bounds the protocol's

- §5 and the Consequences' "the metadata reader lives in
  `atomos-image-viewer-model` ... a leaf crate for it is a later row": done.
  The helper and its client link `atomos-metadata` (decision 0233 as amended
  2026-12-24), and neither depends on an app's model any more.
- The longest side and the most pixels of a picture the helper decodes
  (`LONGEST_SIDE`, 65,535; `MOST_PIXELS`, 2^28) are the protocol's own,
  `atomos_picture::protocol`'s, no longer the Image Viewer model's: the
  helper's address space is sized from them (§9), whichever program asks.
  The model keeps its own picture's bound, of the same values today, as the
  editor's memory budget; the protocol's may never exceed it, for a frame
  decoded whole becomes the model's picture, and the model's test
  `every_size_of_a_whole_frame_the_decode_helper_hands_over_is_a_picture_the_model_takes`
  holds them to it.
- "Files's thumbnailer still decodes on its own path with its own reading
  of the orientation": its reading of the orientation is now this helper's
  (decision 0235 as amended 2026-12-24); its decoding moves onto this helper
  as a request of it in a later block.

### 2026-12-23: the engine's record handed over (decision [0315](0315-a-file-s-metadata-is-kept-corrected-and-shown.md))

§5: the metadata the helper hands over is `atomos-metadata`'s record in
the engine's own encoding (one writer and one reader of it, fuzzed as
`read_metadata_record`), no longer a fresh EXIF block: the record now
holds XMP, IPTC and the blocks the engine carries without reading them.
An unreadable block reaches the client named, never as an empty record.

### 2026-12-27: accepted, as decision 0421 amends it

Decision 0421 (the owner's words of 2026-12-27 19:53 and 20:12, read by
the study imagelibrary) puts this decision in force, changed where it
says; each earlier sentence stays above with its reason, which held for
foreign crates:

- §1, "its loaders' dispatch through `image-rs` by the two decoders it
  would call, `zune-jpeg` and `png`, called directly": the two decoders
  become atomos's own code, adopted into `atomos-jpeg` (04-jpegadopt) and
  `atomos-png` (04-pngadopt), and the helper calls those owners; every
  other format of 0421 point 2 is decoded here by its owner, those of 0421
  point 3 in atomos Media's worker.
- §2 and §4: the protocol takes `atomos-raster`'s types, a region of the
  picture beside the box, and a `Planes` answer -- the planes as the
  decoder made them, at the codec's reduced scale, for a program that
  finishes them on the graphics card (02-pictureraster).
- §6 and §8: the helper never resizes (0421 point 7): its answer is at the
  codec's nearest reduced scale at or above the box, and scaling is
  drawing, on the card; `atomos-resample` stays the processor scaler of
  machines without one.
- §7, colours managed in the helper "after the resize at the frame's
  size": the helper still reads the profile, by `atomos-colour`, and
  converts what only a profile describes -- CMYK and table-based profiles
  into RGB at sixteen bits -- but hands every other picture with its
  colour as `atomos-raster`'s description (H.273's code points or the
  closed form), and the transfer, the primaries and the panel's step run
  on the graphics card where the program shows it (0421 points 6 and 7);
  with no resize in the helper, nothing comes "after" it. A program that
  asks for finished pixels gets them converted into the space it asks for,
  as §7 says.
- §10, "One new direct dependency: `moxcms` 0.9.3": `moxcms` (with
  `pxfm`) is adopted into `atomos-colour` (03-colouradopt), no longer a
  dependency, and so is no row of `ci/dependencies.tsv` once that block
  lands; its row's end of 2027-01-07, written while this decision was
  proposed, is replaced by the adoption's roadmap row.
- Open, "`zune-jpeg`'s reduced decode on its fast loop ... for its authors
  or a later row": the later row is 04-jpegadopt (roadmap M22.690), whose
  target is a half-scale decode in at most half the whole decode's time.

### 2026-12-29: the datagrams replaced by the one channel (decision 0350)

The block helperstart, on [decision
0350](0350-where-a-function-several-programs-need-lives.md):

- §2, "a datagram socket pair of fixed binary messages, each one datagram
  of at most 64 KiB": the client and the helper speak over
  `atomos-confinement`'s one framed channel, a `SOCK_SEQPACKET` pair, each
  message one record. The messages, their bytes and their readers are
  §2's as they were -- `atomos_picture::protocol::Requests` and `Answers`
  are their kinds of the channel: a request carries one regular file
  beside it, the frame's memory, an answer none, each held to its longest
  -- and the readers stay fuzzed (`read_picture_message`).
- A request that does not read, or does not bring its one memory, ends
  the helper's work unanswered, where it was answered by
  `Refusal::Request`: the program sent it, so the program is broken.
  `Refusal::Request` is gone, and a refusal of code 1 reads as no
  answer (Files' thumbnailer refuses in a protocol of its own).
- The helper sends its answers by `send(2)` (the channel's own way for a
  message with no descriptor), so its list holds `sendto` and never
  `sendmsg`: §3's "it hands over none" stays its filter's, as the breaker
  `the_helper_hands_over_no_descriptor_whose_send_depends_on_the_persons_other_processes`
  proves.
- The helper is started by the parent's side (decision 0350): its
  picture at 0, its channel at 1, the program's standard error at 2; it
  is kept for its `Loader`'s life, as before, and started again on the
  same picture after its end. Whether an idle time ends it is
  24-picturehelper2's to measure.


### 2026-12-30 (picturehelper2): a bound refused by its kind; Files and the Scanner its programs

Rows M22.112 and M22.140, in block 24-picturehelper2:

- **A bound refused by its kind** (the clarity round's A46-2). The one
  refusal of a picture past the bounds is two: `Refusal::SideTooLong`
  (code 9), a side longer than `LONGEST_SIDE`, and
  `Refusal::TooManyPixels` (code 5), more than `MOST_PIXELS` in all or a
  decode its budget does not hold. Each carries the width and height the
  picture's header declares (`protocol::Sides`); the count's carries none
  where the decode stopped before the header. A refusal's message is
  fourteen bytes -- its code and the two sides, little-endian, nought
  where none are carried -- and the reader refuses sides a code does not
  carry (`Malformed::Sides`), so that a refusal reads one way alone. The
  client's texts name the kind and never format the numbers; a program
  that says them reads them from the refusal.
- **Files's thumbnails and the Document Scanner's pages are requests of
  this helper** (decisions 0235 and 0246 as amended today). Files asks a
  frame fitted to the thumbnail's box in sRGB, one helper a picture, and
  turns it by the record's orientation in its own process (§5: the helper
  never turns pixels); the Scanner asks a page whole in sRGB of a sealed
  copy of its bytes. `atomos-files-thumbnailer` is gone, and no product
  crate decodes PNG or JPEG outside this helper and `atomos-jpeg` (the
  PDF engine's `DCTDecode`, decision 0254); the Scanner's model keeps
  `png` for the PNG it writes until the one picture writer takes it
  (08-picturewriteusers); the manual builder, never shipped (decision
  0070), reads the website's pictures by a decoder of its own until the
  same block moves it.
- **The resize stays in the helper for a thumbnail** until 02-pictureraster
  builds the answer at the codec's reduced scale that the amendment of
  2026-12-27 names (§6 and §8: the helper never resizes) and Files scales
  on the card (02-uirenderer3, 25-thumbnailcache): Files asks `Fitted`, as
  the Image Viewer does today. The resize's share is small: in the
  helper's own work on a photo of 24 megapixels, the answer takes 53.8 ms
  for a box of 256 and of 128, against 52.8 and 52.5 ms for the reduced
  decode alone, so the resize and the conversion into sRGB take 1.0 ms
  (1.9 %) and 1.3 ms (2.4 %), the median of nine.
- The amendment of 2026-12-29's "(Files' thumbnailer refuses in a
  protocol of its own)": that protocol is gone with the thumbnailer.
- **An idle time does not end a kept `Loader`**, measured as the
  amendment of 2026-12-29 asks. A helper kept idle holds 15.6 MB resident
  after a thumbnail's frame, 30.3 MB after a frame fitted to 2560 by
  1600 and 14.4 MB after a whole frame (`VmRSS`, the median of nine). A
  helper started again costs 8 to 28 ms more for its first frame than a
  kept helper's frame: 76.4, 163.7 and 174.3 ms against 68.6, 144.0 and
  146.8 ms, the start alone 0.4 to 1.7 ms. Files, the Document Scanner
  and the Settings each end their helper with its answer, so no program
  keeps one idle today. The question returns when the Image Viewer keeps
  helpers of the pictures it shows (M22.27).

### 2026-12-31 (picturehelper2, attack-r30-1): a request no person made bounds its decode

Row M22.112, in block 24-picturehelper2, on attack-r30-1:

- **The finding.** Moving Files's thumbnails onto this helper raised what
  a picture the person only lets a folder show may hold. The thumbnailer
  held one to 2^27 pixels at eight bits RGBA, an address space of 1.25 GiB
  and 4 s; the helper's whole-picture bound (`MOST_PIXELS`, at up to
  sixteen bits) let a PNG of 2.0 MB stating 16,384 by 16,384 RGBA at
  sixteen bits, BT.2020 with PQ's transfer, hold 4.07 GiB resident for a
  thumbnail of 256. Two at once passed a seat session's account on an
  8 GiB laptop, and the helper, the largest process in the account's
  slice, would be killed first, and Files's unit stopped with it.
- **The bound travels in the request.** A request may carry the most its
  decode may hold (`Request::holding_at_most`), in whole mebibytes in the
  two bytes after the colour's code, which were reserved until now; nought
  is none. The helper counts what the frame holds at once -- the pixels
  decoded at the scale it decodes them, their colours converted beside
  them, at the decoded size where the conversion comes before the resize,
  the frame resized, and a profile the picture embeds, its bytes as the
  profile's one door gathered them (attack-r75-1), the conversion then
  counted as made into the widest memory at the larger size, so that no
  profile is read before the count -- from the picture's header and its
  gathered profile, before the pixels are allocated, and refuses a picture
  past the bound by its count (`Refusal::TooManyPixels`, with the sides it
  declares). The decoders' own budgets are held to the bound as well. The
  program holds the answer to it too: a frame of more bytes than the
  request lets the decode hold is a breach of the protocol
  (`Breach::Bound`), since a whole picture's sides are the helper's word
  alone, and a helper taken over would otherwise hand the program a frame
  as large as its own bound. §9
  stays as it is: the address space is still sized from `MOST_PIXELS`,
  whichever program asks, and the Image Viewer's whole and screen-sized
  requests keep it.
- **Files's bound is the thumbnailer's**: 512 MiB
  (`thumbnail::MOST_MEBIBYTES`), 2^27 pixels at eight bits RGBA. The
  attack's picture is refused from its header, before its pixels are
  allocated, and the peak of that refusal -- the larger of the asker's and
  its reaped helper's, as the kernel counts it -- stays under the bound.
  That is all the test measures: a picture just within the bound (11,580 a
  side) and one just past it (11,590) are held to it by the count's
  arithmetic, not decoded, so no peak of an accepted decode at the bound
  is measured; the count is what holds it.
- **The Document Scanner's bound is the size of the largest page the
  app kept before**: 768 MiB (`pixels::MOST_MEBIBYTES`), `MOST_PIXELS` at
  eight bits RGB, on each of its requests (`pixels::request`). A page's
  frame lands in the app's own memory, so the attack's picture as a
  scanned page is refused by its count from its header as well, and the
  app lets its page's own frame go before it asks the page converted into
  sRGB, holding never two at once. The bound counts what the helper holds,
  not the page the app keeps, and the coordinator kept it so (the
  interdiff review's decision 1, (a), 2026-12-31 15:3x).
  Each request is counted by itself: the decoded pixels' bytes, and
  beside them the bytes of their colours converted, where it asks them
  converted. The
  first, in the page's own colours, holds a page naming no profile, or
  sRGB's or Display P3's, as it is, and converts any other into BT.2020 at
  sixteen bits (six bytes a pixel); the second, for a page not in sRGB,
  converts it into sRGB (three bytes a pixel from eight bits, six from
  sixteen). Of the pages a scanner sends, these are refused that the app
  took when it decoded them itself: RGB at sixteen bits naming no profile
  or sRGB's, past 2^27 pixels (six bytes; A4 at 1200 dpi in 48-bit RGB,
  9,921 by 14,031, holds 835,209,306 bytes, and `tests/scanned.rs` refuses
  it by its count); RGB at eight bits in Display P3 or another profile,
  on the sRGB request, past 2^27 (three and three; A4 at 1200 dpi in
  24-bit Display P3 among them); grey at eight bits of a profile not
  sRGB's, past 115,043,766 (one and six); grey at sixteen bits of such a
  profile, past 100,663,296 (two and six); RGB at eight bits of a profile
  neither sRGB's nor Display P3's, past 89,478,485 (three and six); and RGB
  at sixteen bits in Display P3 or another profile, past 2^26, 67,108,864
  (six and six; A4 at 900 dpi in 48-bit Adobe RGB among them). Grey at
  either depth and RGB at eight bits, naming no profile or sRGB's, are
  never refused by it before `MOST_PIXELS`. Each is said as "the page is
  too large to keep", with a resolution at which it is taken whatever its
  colour depth and profile (`pixels::fitting`, sixteen bytes a pixel) where
  the refusal names its sides.
- **The helper's processor time is named once**, in the protocol
  (`protocol::PROCESSOR_SECONDS`): the helper's limits and the Scanner's
  deadline for a frame both take it.

### 2026-12-31: one start, a sealed copy; the protocol on `atomos-raster` (02-pictureraster)

- Open, "The person's file in the helper ... A later row for the other
  programs": closed. The helper is started one way: `Loader::start`, which
  handed it the person's file as descriptor 0, is gone, and every program
  hands it a sealed copy of what it read (`Loader::start_copied`) -- a
  memory file written by position and sealed against writing, growing,
  shrinking and further seals -- so that no helper holds a person's file
  open, whichever program asks (forgottenjoin J1353). The confined tests
  start it so, and one holds its descriptor 0 to a sealed memory file.
- §2 and §4, as 0421 amends them, built: a request names the box, a region
  of the picture in the orientation it is stored in (the whole picture
  where none is named) and the answer's form -- `Finished`, grey or RGB in
  the colour asked for, or `Planes`, the decoder's planes with their
  colour -- and the frame's header carries the picture's stored size, the
  region, the codec's reduction and the frame's size, layout, samples,
  alpha and colour as `atomos-raster`'s types (decision 0421 point 1). The
  pixels are packed, plane after plane, and the header has no stride: the
  layout and the size say every plane's bytes. The client holds a frame to
  the region asked for, to a size at the reduction that holds the box's
  fit, to a finished frame's layout and colour, and to a planar frame's
  code points, before a pixel is read. A JPEG's planes are its Y'CbCr
  as `zune-jpeg` hands it, each plane at the luma's size (4:4:4), BT.601's
  in full range: the chroma's own subsampled planes come with the
  decoder's adoption (04-jpegadopt, roadmap M22.690). A picture whose
  colour only its ICC profile says, asked for as planes, is answered as
  interleaved grey or RGB -- planes no program could convert by code
  points --, kept where its profile is sRGB or Display P3, else converted
  into BT.2020's primaries with sRGB's transfer.
- §6 and §8, as 0421 amends them, built: the helper resizes nothing.
  Its frame is the region at the codec's nearest reduced scale at or above
  the box -- a JPEG's eighth, quarter, half or whole, a PNG's whole -- and
  the program scales it as it draws it; the Settings' avatar does. So a
  frame's size is bounded by the program that reads it: it names the most
  bytes it takes with each request (`Loader::frame`), and the client
  refuses a frame whose header says more before its memory is sealed or
  read, the helper kept -- the Settings take 4,096 by 4,096 pixels of
  eight-bit RGBA for the avatar.
- The header's colour is H.273's code points. A picture whose colour only
  its ICC profile describes is converted in the helper into BT.2020's
  primaries with sRGB's transfer at sixteen bits, as before, until the
  closed form of `atomos-raster`'s `Colour` travels with the frame: in the
  frame's memory beside its pixels, not in the header -- a table of 33^3
  colours is about 431 KB, a message at most `LONGEST_MESSAGE`'s 64 KiB --
  by an addendum to roadmap M22.687 (03-colouradopt), which brings the
  closed forms out of profiles (the coordinator's ruling on the review of
  02-pictureraster, 2026-12-31). A finished frame of a picture whose cICP
  chunk states narrow range is expanded into full range first.
- The 2026-12-24 amendment's bounds, "`atomos_picture::protocol`'s", are
  `atomos_raster`'s since (`LONGEST_SIDE`, `MOST_PIXELS`, the same
  values), which the helper's address space is still sized from.
- With 24-picturehelper2 (re-laid on it, 2027-01-02): Files's thumbnails
  and the Document Scanner's pages are frames of this protocol too. The
  helper resizes no thumbnail any more ("The resize stays in the helper
  for a thumbnail", 2026-12-30, closed): Files asks its box in sRGB, the
  helper answers the codec's reduced scale that holds it -- a PNG whole --
  and Files resizes the frame into the box in its own process by the one
  resampler in linear light (`atomos_resample`), so that a folder's
  thumbnails hold no more than their boxes, until 02-uirenderer3 and
  25-thumbnailcache scale it on the card. Files reads the picture itself,
  a regular file of at most `MAXIMUM_IMAGE_BYTES`, and hands the helper a
  sealed copy (`Loader::start_copied`), as every program does; each takes
  a frame of at most its request's bound (`Loader::frame`'s `most`:
  `thumbnail::MOST_FRAME_BYTES`, `pixels::MOST_FRAME_BYTES`).
- The count of attack-r30-1 is the helper's of a frame it no longer
  resizes: the decoded pixels; the region cut from them where it is not
  all of them; their colours converted beside them at the frame's size
  -- into the widest pixels, sixteen bits a sample, where a profile is
  embedded, so that none is read before the count; as the conversion
  makes them where none is, sixteen bits a sample where the pixels are or
  the space asked is BT.2020's, eight otherwise --; and the profile's
  bytes. Files's bound and the Scanner's keep their values and their
  pages' thresholds above; Files's thumbnail of a picture at its bound is
  now the decoded picture itself as its frame (a PNG has no reduced
  scale), no thumbnail beside it: 11,580 a side holds 536,385,600 bytes,
  and a profile beside 6,685 a side may hold 600,212 bytes before the
  count refuses it.
