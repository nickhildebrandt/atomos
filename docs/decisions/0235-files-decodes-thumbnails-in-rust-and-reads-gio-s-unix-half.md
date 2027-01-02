# 0235 -- Files decodes its thumbnails with Rust's decoders in its confined helper, and reads desktop entries and the mount table through GIO's Unix half

**Date:** 2026-12-21 · **Status:** amended; accepted (the coordinator's decision of
2026-12-21 on the review of M22.23's first slice, finding 5 (b)) ·
**Amended by:** [0421](0421-one-picture-library-of-atomos-s-own.md)
(point 1: no C decoder outside atomos Media's worker) ·
**Paragraphs:** §3, §4, §7 · **Builds on:**
[0104](0104-gtk-4-and-libadwaita-through-gtk-rs.md) (the gtk-rs bindings),
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (the confined
helper)

## Context

Files (roadmap M22.23) shows a thumbnail for a picture, which is data from
anyone: a web page, a message or a USB stick may hand a person an image
made to break the decoder that reads it. The rulebook has untrusted images
decoded by memory-safe loaders in the sandbox helper (R22.16, DQ-24), the
loaders glycin uses; glycin itself comes with M22.27. The first slice
decoded PNG and JPEG with GdkPixbuf's C loaders (libpng, libjpeg-turbo) in
the helper decision 0139 confines, and recorded the dependency by amending
0104 in place, which an accepted decision does not take.

Files also needs two parts of GIO that gtk-rs binds outside `gio`: an
app's desktop entry, which names the app's unit and its command
(`GDesktopAppInfo`), and the watch on the mount table, which keeps the
sidebar's drives current (`GUnixMountMonitor`).

## Decision

1. **The thumbnailer decodes PNG with `png` and JPEG with `zune-jpeg`**
   (with its `zune-core`), the Rust decoders glycin's loaders use, compiled
   into `atomos-files-thumbnailer`:
   - the same helper, the same protocol and the same confinement (decision
     0139): an explicit map of descriptors, limits, `no_new_privs`,
     Landlock with no path and a seccomp list from its trace;
   - the image's size read from its header first, and an image of more
     pixels than the bound refused before anything is allocated for it;
   - no C decoder ever reads an untrusted image: GdkPixbuf's loaders are
     not used by Files, and the About dialog names no library for it;
   - the decode path is fuzzed (a target of its own beside the reader of
     the helper's answer).
2. **`gio-unix` 0.22 with `v2_84`**, gtk-rs's binding of GIO's Unix half,
   for `GDesktopAppInfo` and `GUnixMountMonitor`, as 0104 takes `gio`.
3. When glycin arrives (M22.27), its loaders take the place of the two
   decoders inside the same helper; the protocol does not change.

## Consequences

- Memory safety holds by default: a malformed picture is a refusal, not a
  corruption, and the confinement stays the second wall, not the only one.
- Two more crates are compiled into one helper, each MIT or Apache-2.0
  (and Zlib for zune's); `cargo deny` and the advisories cover them.
- Formats beyond PNG and JPEG wait for glycin (M22.27), as before.
- What a person sees changes in three ways against GdkPixbuf: a PNG cut
  short and a JPEG that breaks the standard are refused, not shown in
  part; the picture is reduced by an alpha-weighted box filter of at most
  sixteen samples a pixel, so that the work grows with the thumbnail and
  stays within the helper's processor limit at the largest picture
  allowed; a photo's EXIF orientation is read by a bounded reader of the
  helper's own and applied, as GdkPixbuf applied it.
- The helper's traced system calls shrink to seven (`brk`, `mmap`,
  `mremap`, `munmap`, `read`, `recvfrom`, `sendto`): GLib's `futex` and
  `rt_sigprocmask` are gone.
- `png` builds `flate2` with its default backend beside the workspace's
  `zlib`, and `miniz_oxide` comes in two versions, which `deny.toml`
  allows by name.

## Alternatives

- **GdkPixbuf as an interim** (the first slice): Debian's libraries, linked
  already by GTK, and confined; but a C decoder of untrusted data, against
  R22.16, and a swap later.
- **No thumbnails until M22.27**: safe, but a file browser without previews
  of pictures for months, where a memory-safe decoder is at hand.
- **The `image` crate**: it wraps the same decoders with many formats this
  slice does not offer, more code in the helper for nothing.
- **Reading desktop entries and polling `/proc/self/mountinfo` ourselves**
  instead of `gio-unix`: GIO's own reading of both written again, and a
  poll where GIO is told.

## Amendments

### 2026-12-24: the orientation read by the one reader; a palette refused

- The thumbnailer's bounded EXIF reader of its own is gone: a photo's
  orientation is read by `atomos-metadata`, the one reader of decision 0233
  (as amended 2026-12-24), so that a thumbnail and the Image Viewer turn a
  photo alike, two orientation tags included.
- A PNG whose palette is not whole entries, or holds more than 256, is
  refused as corrupt before its pixels are expanded: `png` 0.18.1, the
  newest, panics on the first. The decode helper's fuzzing found it
  (decision 0247); the thumbnailer's panic was contained by its process, but
  left Files without the thumbnail and without a reason.

### 2026-12-27: C decoders only in atomos Media's worker (decision 0421)

- Point 1, "no C decoder ever reads an untrusted image": now no C decoder
  reads an untrusted picture outside atomos Media's confined worker. Inside
  it, one worker per file under its own confinement, FFmpeg's native
  decoders read GIF, AVIF, HEIC and the rare formats decision 0421 point 3
  names, as they already read untrusted video (decision 0399). In a
  program's own process no C decoder ever reads one: the Clippy ban of
  R22.16 (decision 0247, as amended 2026-12-24) stays, and gains the codec
  crates' decode functions as rows. The reason above holds for every
  process a person's programs run in; the worker is the one place whose
  confinement was built for foreign decoders.
- Point 1's `png` and `zune-jpeg` become atomos's own code, adopted into
  `atomos-png` and `atomos-jpeg`, and the thumbnailer leaves for the decode
  helper (24-picturehelper2); point 3's glycin loaders were never taken
  (decision 0247 §1).

### 2026-12-25: the manual builder takes `png` too

The website's pictures -- a screenshot or a window's reference picture
read, each width written again, the preview card and the icon -- are read
and written by `png` in `atomos-manual-build`, in place of the builder's
own filters, inflate and encoder (the architecture review of 2026-12-22,
round 3): the same decoder as the thumbnailer's, and its encoder at
`Compression::High`, zlib's best with its adaptive filter, the least-sum
choice of a row's filter PNG's specification suggests (section 12.8). The
builder is never shipped (decision 0070), so no image gains a decoder by
it.


### 2026-12-30 (picturehelper2): the thumbnail decoded by the decode helper

**Points 1 and 3 are replaced.** Files's thumbnail is a request of the
decode helper of [decision 0247](0247-the-decode-helper.md)
(`atomos-picture-loader`, asked through `atomos-picture`'s client), which
decodes PNG with `png` and JPEG with `zune-jpeg` through `atomos-jpeg` in
the confinement it lays on itself, and for now sizes the picture by the
one resampler, Lanczos3 in premultiplied linear light (decision 0247 §8).
That resize is interim: it stays in the helper until 02-pictureraster
(M22.686) builds the answer at the codec's reduced scale that decision
0247's amendment of 2026-12-27 names -- the helper never resizes -- and
Files scales on the card (02-uirenderer3, 25-thumbnailcache), as
decision 0247's amendment of today says. Row M22.112, in block
24-picturehelper2.

- `atomos-files-thumbnailer`, its own decoders, its signature check, its
  palette guard, its box filter, its protocol and its fuzz targets
  (`decode_thumbnail`, `read_thumbnail`) are gone. The palette guard of
  the amendment of 2026-12-24 is the helper's alone (`decode/png.rs`).
- What a person sees changes once more: a thumbnail is no longer the
  alpha-weighted mean of a box in sRGB's numbers but, until the carriers
  above take the resize from the helper, the helper's interim resize in
  linear light, converted into sRGB; then the codec's reduced scale,
  scaled on the card. The picture is turned by its orientation in Files
  (`thumbnail::oriented`), as the Image Viewer turns it, for the helper
  never turns pixels (decision 0247 §5).
- One helper a picture, started for it and ended with its answer:
  [decision 0350](0350-where-a-function-several-programs-need-lives.md)
  §5 asks a helper never to read another origin's input after one.
- A picture the helper refuses keeps its icon, and Files goes on; the
  refusal names its kind (decision 0247 as amended today).
- Speed, Files's model making the thumbnails of a folder of 1,000
  photos of 24 megapixels on two threads, the median of nine runs on one
  build machine (64 processors at a load of 1.5 to 3.3 each) against the
  thumbnailer on the commit before (895eae55328), the two alternated run
  by run: 55.9 s against 59.0 s at 256 pixels, 51.5 s against 54.8 s at
  128. The helper's peak resident memory is 18.4 MB against the
  thumbnailer's 84.2 MB (`VmHWM`, the median of nine): it decodes the
  photo at an eighth, 750 by 500 pixels, 1.1 MB, where the thumbnailer
  decoded it whole.
- "When glycin arrives" no longer holds: decision 0247 adopts nothing of
  glycin. Point 2 (`gio-unix`) is not touched here.
