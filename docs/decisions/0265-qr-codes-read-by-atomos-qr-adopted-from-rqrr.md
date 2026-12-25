# 0265 -- QR codes read by `atomos-qr`, adopted from rqrr

**Date:** 2026-12-22 · **Status:** accepted · **Paragraphs:** §3, §5,
§5d · follows [decision 0149](0149-the-event-loop-adopted-from-calloop.md)
(adoption the one way to take in another's code) and
[decision 0125](0125-atomos-syscall.md) (an adopted crate held to the
whole standard) · used by
[decision 0266](0266-the-camera-s-second-slice.md)

## Context

The Camera's second slice (decision 0266) reads QR codes from the
viewfinder's frames. Two readers were at hand.

`GStreamer`'s `zbar` element, in `gst-plugins-bad`, wraps the C library
`libzbar`: a parser written in C would read every frame a camera delivers,
which is input from outside, in the person's session. It would bring in
another element from the "bad" plugin set, which atomos's media stack is
being slimmed of, and `libzbar` itself. GNOME's own Camera, Snapshot, read
QR codes with `zbar` first and has since moved to rqrr.

rqrr 0.11.0 (MIT OR Apache-2.0) is a Rust port of quirc (ISC), the small,
well-studied reader written by Daniel Beer: an adaptive
threshold, finder patterns found as 1:1:3:1:1 runs, three of them grouped
into a symbol, its grid sampled through a fitted homography, its format and
codewords read and corrected by Reed-Solomon, its segments decoded. It
depends on `g2p` (a generator of Galois-field types), `lru` (a cache) and,
optionally, `image`.

Since 2026-12-20 the owner's direction is that another's code is either a
dependency as published or adopted under `crates/` and held to every rule
(decision 0149). A published rqrr would put upstream's code, with its
panics, beneath a parser of camera frames.

## Decision

1. **QR codes are read by `atomos-qr`, adopted from rqrr 0.11.0**, not by
   `zbar`: no C parses a frame, no element of `gst-plugins-bad` is added.
   The crate is Apache-2.0 with rqrr's MIT notice and quirc's ISC notice
   in its `ATTRIBUTION.md`, `#![forbid(unsafe_code)]`, and depends on
   `thiserror` alone. `ci/adopted.tsv` names rqrr 0.11.0 and its
   checksum; `ci/adopted/rqrr.sha256` holds the nine upstream files the
   crate follows. *Amended 2026-12-24* (block originmanifest, roadmap
   M0.377; [decision 0125](0125-atomos-syscall.md)'s amendment of that
   day): `ci/adopted.tsv` is deleted; the crate's manifest declares rqrr
   0.11.0 with its checksum, and quirc v1.0 as a second upstream, whose
   `lib/` files the code follows are kept in `ci/adopted/quirc.sha256`.
2. **Its interface is small.** `Grey::new(width, height, stride, pixels)`
   takes an 8-bit luminance plane and refuses an empty one, a side beyond
   `LONGEST_SIDE` (32 768), a stride shorter than a row and a short
   buffer; `read(&Grey)` returns one `Result<Code, Error>` for each symbol
   found, in a fixed order. A `Code` holds its payload's bytes, its first
   ECI designator, its version, error-correction level and mask, whether it
   was read mirrored, and its four corners in the image.
3. **It keeps quirc's algorithm and is split by concern**: `threshold`,
   `raster` (regions by flood fill), `finder`, `grouping`, `location`
   (version measured from the timing patterns, alignment pattern,
   homography refined), `matrix`, `format`, `codewords`, `gf256`,
   `reed_solomon`, `segments`, `versions` and `decode`.
4. **What it does otherwise than rqrr, and why:**
   - **`g2p` gives way to a hand-written GF(256)** over the polynomial
     0x11D, its tables built by `const fn`s and its field laws tested by
     property tests; the format and version words, BCH(15,5) and
     BCH(18,6), are decoded as the nearest codeword within three bits,
     where rqrr ran Berlekamp-Massey over GF(16) for them.
   - **`lru` gives way to nothing.** rqrr marked each region by one of 251
     pixel colours and kept, in a least-recently-used cache, which region
     a colour stood for at the moment, painting a region again when its
     colour was evicted. Each pixel is labelled by a 32-bit region number
     instead, so no region is ever forgotten or painted twice.
   - **The `image` feature is dropped**: a caller hands in a luminance
     plane, as the Camera's frames already are.
   - **Nothing panics on any input.** rqrr asserted that a timing scan
     found a module, expected a rotated perspective to exist, panicked on
     a perspective that mapped to NaN or out of range, on the region of a
     white pixel, and on version 0 grids; its products overflowed `i32`
     for large images; its intersection of lines divided by zero. Each is
     now a refusal or `None`, with arithmetic in `i64` and checked.
   - **Every input is bounded, as quirc bounds it**: at most 32 finder
     patterns and 8 symbols, an alignment pattern sought over at most a
     hundredth of the image, and a side at most 32 768 pixels. rqrr had
     dropped the first two, and its spiral search for an alignment pattern
     stalled on a region already claimed and was unbounded; one finder
     pattern could serve several symbols.
   - **Fixed against ISO/IEC 18004:2015**: version 21's last alignment
     centre is 94, not 92 (rqrr's table, where a symbol's correction then
     spent itself on errors before any damage); a symbol's corners lie at
     its edge, a module short of where rqrr put them; a version of 7 or
     more whose version information names another version is refused as
     `VersionMismatch`; and numeric, alphanumeric and ECI segments whose
     values break their grammar are refused as `Malformed`.
5. **It is held like every crate.** Every line is covered by asserting
   tests: unit and property tests of each module, symbols generated by
   `qrencode` 4.1.1 by `tests/fixtures/symbols/make-fixtures.sh` (versions
   1 to 40, every mode and level), and scenes rendered by
   the tests themselves -- turned, seen in perspective, damaged, padded,
   several at once, noise and flat frames. The fuzz target `read_qr_code`
   reads a frame of up to 255 by 255 pixels and checks what each code
   claims against the standard's capacities.

## Consequences

- The Camera depends on `atomos-qr`, and reads QR codes in its own process
  with no C and no further `GStreamer` element.
- quirc's limits stay: a version-1 symbol is not read at about three
  pixels a module, where the estimate of its corners fails; a regular
  lattice of identical symbols can be grouped across symbols. Reading is
  bounded but not instant on an adversarial frame of 32 finder patterns,
  so the Camera reads off the main thread.
- A payload is its segments' bytes as encoded; the ECI designator says how
  to read them, and choosing a character set is the caller's.
- rqrr's later releases are not followed; `ci/adopted.tsv` and the CI
  driver's `adopted check` hold the nine files to 0.11.0, and what changes
  upstream is weighed and taken in by hand, if at all. *Amended
  2026-12-24* (decision 0125's amendment of that day): the manifest's
  declaration and stage 1's rule C-ORIGIN-1 hold them now; a newer release
  of rqrr or a change of quirc is a dated work item of the watch.

## Amended 2026-12-24: read to the standard's bounds, measured, and written by one encoder

Block qrsound (archreview-r24 R24-4, with archreview-r31's and -r42's
additions) read the crate adversarially. What changed, each held by tests
traced to [the specification's](../specification/qr.md) REQ-QR-1 to -12:

- **Reed-Solomon to the standard's bound.** A block corrects at most
  t = (n - p) / 2 codewords, p the misdecode protection of ISO/IEC
  18004:2015 table 9 (3, 2, 1, 1 for 1-L to 1-H, 2 for 2-L, 1 for 3-L), and
  only where the error locator's degree is within t and it has as many
  roots among the block's places as its degree; every other word is
  refused (inherited from rqrr and quirc, which corrected half the parity
  and checked neither).
- **The interface.** The image's refusals are a type of their own,
  `Refused`, beside the symbol's `Error` (§5d rule 16; an image is refused
  at once, a symbol one of several), and an image is bounded by its pixels
  too, `MOST_PIXELS` = 2^25 (an 8K frame), where the longest side alone
  admitted 2^30. `EccLevel` is `ErrorCorrectionLevel`. A `Code`'s payload
  is a `Payload` of runs, each with the `CharacterSet` its ECI designates
  (Shift JIS for a kanji segment, none where no ECI is), which the caller
  converts by name; an ECI is read to its grammar (0 to 999 999, each in
  its shortest form), and one naming no known character set, or a second
  unlike the first, is refused. A structured append header is the code's
  `Part`; a code says whether it was read light on dark (`inverted`) and
  how many codewords it corrected, the margin it had left. Its corners,
  which no program read, are gone, and with them the public `Point`.
- **Light on dark.** Where an image holds no symbol dark on light, it is
  read again with its luminance reversed (section 6.2); the adopted reader
  found no finder pattern in a negative.
- **Grouping.** A group is taken first only where its symbol reads --
  both copies of its format information alike, its codewords corrected,
  its data decoded --, so that a group across two symbols of a sheet, or
  with a finder-like shape of a symbol's data, takes no pattern from a
  true one (a 3 by 3 sheet of version-1 codes: 0 of 9 read before, 8 now,
  the bound); among pairs as even, the nearest first; patterns no group
  took are grouped again with their distances within three quarters of
  each other (rqrr's pull request 58), and then once more taking a grid
  whose format reads in one copy, so that a symbol past its correction,
  or whose other copy a finger covers, is found and said with its reason;
  three patterns whose grid holds no format that reads are no symbol and
  are not reported, while three finder-like shapes whose grid holds one
  copy by chance -- most grids do -- are said as a symbol not read, never
  as a payload. Where nothing reads, the image is read again, so that
  such a refusal hides neither a negative nor a symbol the other
  threshold reads. A group is located once, on up to three regions of a
  module's size the alignment search finds, nearest the estimated place
  first, and on that place itself, as quirc keeps it where none is found;
  each pass judges the grids so sampled. Each reading's search is bounded
  by construction: its alignment spirals visit at most as many places as
  the frame has pixels, its timing lines cross at most as many pixels
  again, and at most 32 grids are refined, each refinement of a cost
  bounded by version 40's, all shared by every group tried; a frame is
  read at most four times -- linear in its size (a 4K frame of 32 finder
  patterns, read four times: about 450 ms; its half in 1920 by 1080, the
  most the Camera reads, about 210 ms).
- **The threshold** is ZXing's `HybridBinarizer`'s design -- blocks of
  eight pixels, a pixel held to the mean of the black points of the 5 by 5
  blocks around its own -- in place of quirc's moving average along each
  row, which took a module's row of one colour as its own background; and
  where it reads no symbol, the midpoint of the same blocks' darkest and
  lightest pixel (archreview-r31 C, after rqrr's issue 57), which reads
  more at two or three pixels a module, turned and in perspective, and
  fewer blurred: the two in turn read, condition by condition of the
  seeded corpus, what either reads alone (296 against 269 and 290). The readings are dark on light by the
  block threshold, then by the midpoint, then light on dark by each.
- **Writing.** atomos-qr writes QR codes too, by one encoder adopted from
  qrcodegen ([decision 0333](0333-qr-codes-written-by-atomos-qr-adopted-from-qrcodegen.md)),
  which shares the reader's tables, placement and format places.

**"quirc's limits stay" is replaced by the measured limits**
([measurement 0331](../measurements/0331-the-qr-reader-s-read-rate.md)):
of a seeded corpus of 340 degraded symbols at three pixels a module the
reader reads 296, of ZXing's and rqrr's photographs read in four turns 184
of 236 judged, no symbol of either as another payload (libzbar 0.23: 301,
none light on dark, and 160); turned 45 degrees (8 of 20) and in strong
perspective (9 of 20) it reads least, and finder patterns with corners
rounded by two modules or more not at all. Each condition's count is a
floor of its test, raised when beaten, and each symbol's codewords
corrected its margin, which a reading may not thin. Micro QR and rMQR
symbols are not read, nor the GB 2312 Hanzi mode and FNC1 (an unknown
mode). Section 5's "versions 1 to 40" is what the encoder's round trip
holds; qrencode's fixtures are versions 1, 2, 3, 5, 7, 21, 25 and 40.
