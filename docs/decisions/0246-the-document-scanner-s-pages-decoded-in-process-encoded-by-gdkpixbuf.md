# 0246 -- The Document Scanner decodes its pages with Rust's decoders in its own process, encodes JPEG through GdkPixbuf, and writes PDF itself

**Date:** 2026-12-21 · **Status:** amended; accepted (the docscanner lane, building
M22.25's first slice; the confinement of the decoding is a question to the
owner, row M22.140) · **Amended by:**
[0421](0421-one-picture-library-of-atomos-s-own.md) (point 2: the JPEG by
`atomos-jpeg`'s encoder) · **Paragraphs:** §3, §4, §7 · **Builds on:**
[0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md) (the scan service),
[0235](0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md)
(Rust's decoders for untrusted images)

## Context

The Document Scanner (roadmap M22.25) shows, turns, crops and saves the
pages a scanner sends. Each page reaches it as the scan service hands it
over (decision 0224): the scanner's bytes, PNG or JPEG for the scanners
the service prefers them from, TIFF or PDF from the few that offer nothing
else. A network scanner is a device nobody vouches for, so a page is
untrusted data as an image from the web is; the rulebook has such images
decoded by memory-safe decoders (R22.16).

Upstream receives a page from SANE as raw lines of pixels, so it decodes
nothing; it encodes PNG and JPEG with GdkPixbuf and writes PDF with a
writer of its own (`PDFWriter` in `src/book.vala`), each page the smaller
of its Flate-compressed pixels and a JPEG of them, cropped first. The port
receives the scanner's own file instead, which upstream never sees. Three
questions follow: what decodes a page, what encodes a JPEG, what writes a
PDF.

## Decision

1. **A page is decoded with `png` and `zune-jpeg`** -- the decoders of
   decision 0235 -- in `atomos-document-scanner-model`, in the app's own
   process: its size read from its header first and a page of more than
   2^28 pixels refused before anything is allocated for it; a page cut
   short or breaking its standard refused, said as a sentence saying what
   to do; the reader of the service's replies, the reader of the
   autosave draft and the page's decoding fuzzed (`read_scanner_reply`,
   `read_document_scanner_draft`, `decode_scanned_page`). A page that
   does not decode whole is taken out of the document, not kept. No C
   decoder reads a page.
2. **A JPEG is encoded by GdkPixbuf's saver** (libjpeg-turbo, linked by GTK
   already), behind the model's `JpegEncoder` trait, which the model's
   tests stand in for. It encodes pixels the app made, never bytes from
   outside. The pure-Rust `jpeg-encoder` crate is licensed `(MIT OR
   Apache-2.0) AND IJG`; the IJG licence is not on `deny.toml`'s list, and
   adding it is the owner's call, not a lane's.
3. **The PDF is written by the model** (PDF 1.3: a catalog, the pages, an
   information dictionary, each page one image), upstream's writer ported:
   any page written as the smaller of its Flate-compressed and its JPEG
   pixels, cropped first, so that what was cropped away is not in the
   file; and, new in the port, an uncropped JPEG page embedded as
   the scanner sent it (`DCTDecode`, turned by `/Rotate`), so it loses
   nothing a second time.
4. **TIFF and PDF pages are not shown**: each is said as a sentence (the
   scanner sent a page in a format the app cannot show), until the scan
   service takes a format preference (row M22.139).

## Consequences

- A malformed page is a refusal, never a corruption; but the decoder runs
  beside the app's memory, not in a confined helper as Files's thumbnails
  do. Row M22.140 moves it into one with glycin (M22.27).
- The app links nothing it did not link before: GdkPixbuf comes with GTK.
- Upstream's claim of PDF/A-1a (its XMP metadata) is not carried over:
  its file has no output intent, which PDF/A requires, so it was never
  one.
- The model's PDF writer is fuzzed by no target, as it reads nothing from
  outside; its output is held by tests that read it back object by object.

## Alternatives

- **GdkPixbuf's decoders**: C decoders of untrusted data, against R22.16.
- **A confined decode helper now**: the right second wall, but a helper,
  its protocol and its seccomp trace for one app ahead of glycin's, which
  M22.27 builds once for every app (M22.140).
- **`jpeg-encoder`**: pure Rust, but under a licence atomos does not yet
  allow.
- **Cairo's PDF surface**: it re-encodes every page and keeps a crop as a
  clip, with the cropped-away pixels still in the file; upstream's own
  writer, ported, has neither fault.

## Amendments

### 2026-12-24: a palette not of whole entries refused

A PNG page whose palette is not whole entries is refused as corrupt before
its pixels are expanded: `png` 0.18.1, the newest, panics on it, and the
release profile ends the app at a panic, so one malformed page from a scanner
ended the Document Scanner. The decode helper's fuzzing found it (decision
0247); its seed is in `decode_scanned_page`'s corpus. Point 1's "a page
breaking its standard refused" now holds for this case too; the decoding's
move into the decode helper (row M22.140) is unchanged by this.

### 2026-12-27: the JPEG by atomos's own encoder (decision 0421)

- Point 2, "a JPEG is encoded by GdkPixbuf's saver": a page's JPEG is
  written by `atomos-jpeg`'s own encoder, ported from jpegli's methods
  (BSD-3-Clause; roadmap M22.695), through `atomos-picture-write`, when
  09-jpegwriteusers (M22.697) lands; GdkPixbuf's saver and the model's
  `JpegEncoder` trait go with it. Until then point 2 stands as written.
- Point 2's refusal of `jpeg-encoder` stands: its licence carries IJG's,
  and no lane adds that licence.
- Point 1's `png` and `zune-jpeg` become atomos's own code, adopted into
  `atomos-png` and `atomos-jpeg`; the page's decoding moves into the
  decode helper as before (24-picturehelper2).

### 2026-12-27: the PDF written by the one PDF writer, to PDF/A-2b's rules

Point 3's writer of the model's own is gone: the model hands its pages to
`atomos-pdf-write`, atomos's one PDF writer (decision 0254 §6, roadmap
M22.200, block pdfwrite), which writes them as a new document of image
pages. What point 3 chose stays: an uncropped JPEG page is embedded as the
scanner sent it, turned by `/Rotate`; any other page is the smaller of its
Flate-compressed and its JPEG pixels, cropped first. What changes:

- The file is written to PDF/A-2b's rules (ISO 19005-2), with an output
  intent of sRGB and XMP metadata in step with its information
  dictionary, but it does not claim the conformance (no `pdfaid` part and
  conformance) until veraPDF has passed the Document Scanner's files in
  the lab: a conformance claim is never written without its proof (the
  owner, D-20261227-2102). The consequence that upstream's PDF/A claim is
  not carried over still holds until then.
- Its `/Producer` is "atomos", the writer's; its `/Creator` the Document
  Scanner; its `/ID` a digest of the file, no longer sixteen random bytes.
- A page smaller than 3 points a side, PDF/A's least (ISO 19005-2
  §6.1.13), is refused, with the advice to save it as an image.
- Flate comes from the workspace's one encoder (`atomos-archive-encoder`);
  `flate2` stays in the model only for its tests, which decode.
- The written file is read back by the one reader of PDF before it is put
  on the disk. The image documents' writer is held by the writer's own
  tests; the fuzz target `apply_pdf_overlay` exercises the incremental
  writer beneath it, not this path, which reads nothing from outside.
