# Attribution

This crate, the AV1 decoder of every player, is in part adopted code:
GStreamer's dav1d element of **gst-plugin-dav1d** 0.15.4 (gst-plugins-rs,
repository <https://gitlab.freedesktop.org/gstreamer/gst-plugins-rs>,
crates.io's `gst-plugin-dav1d-0.15.4.crate`, SHA-256
`7fb7daa1c1746763b29ca941453d74d447a2106f6fd5e4ad563e4ed4db93ee96`),
taken in without its picture allocator, restructured and held to atomos's
rules, as decision 0272 records. It is named here as the origin only: the
element is atomos's own, registered under a name of atomos's own
(`atomosav1dec`), never under the GStreamer project's, and compatible with
nothing upstream. Upstream is watched: the CI driver (`cargo xtask
adopted`) fails the `deps` stage where an advisory names the version
followed (`ci/adopted.tsv`), and `ci/adopted.py watch` makes a newer
release that changes a file named below a dated work item.

Its tests decode files of another project as well: the AV1 test vectors in
`tests/fixtures/libaom/` (below), four of which are the seeds of the fuzz
target `decode_av1_stream` as well, copied unchanged into
`fuzz/corpus/decode_av1_stream/`, beside three inputs made of them
(below).

## Licence

gst-plugin-dav1d is licensed "MIT OR Apache-2.0", at the recipient's
option. atomos takes it under the **Apache License, Version 2.0**, atomos's
own licence (the text is in `LICENSES/Apache-2.0.txt`). The copyright
notice of the files taken, word for word from their headers in that
release, travels with every copy and substantial portion:

    Copyright (C) 2019 Philippe Normand <philn@igalia.com>

Its author, as its manifest names him: Philippe Normand, with the
gst-plugins-rs contributors. atomos's changes are licensed Apache-2.0.
Every source file says in its header which part of gst-plugin-dav1d it
follows and what is atomos's own.

## What was taken, file by file

One line per module of this crate and the upstream files it follows.

- the crate root and `registry` -- `src/lib.rs` (the plugin that
  registered the element; here no plugin: the program that decodes
  registers the element itself, in its process alone, at rank none).
- `element` -- `src/dav1ddec/mod.rs` (the element's public type and its
  registration, under the name `atomosav1dec` and the type name
  `AtomosAv1Decoder`).
- `element::imp` -- `src/dav1ddec/imp.rs` (the video decoder over dav1d:
  the state, sending data and pending data, reading pictures, handing a
  picture on as its frame, the output's negotiation, the pad templates,
  flushing, draining and finishing).
- `picture` -- `src/dav1ddec/imp.rs` (the video format of a layout and a
  depth, the colorimetry and the chroma siting from the sequence header,
  made pure functions each held by a test of its own).
- `choice` -- atomos's own.

## What is atomos's own

- **No `unsafe`.** The picture allocator, with which dav1d decoded into
  GStreamer's buffers through eleven `unsafe` sites, is dropped with its
  buffer pool: dav1d decodes into its own memory, and each picture is
  written straight into a buffer of a pool downstream offers
  (`picture::copy`) -- `glupload`'s, the graphics card's buffers, where
  that write is the upload -- or, where downstream offers none and reads a
  video meta, lent in dav1d's memory: a read-only memory a plane, holding
  dav1d's picture by its reference count, and a video meta with each
  plane's offset and stride, as the element of `gst-plugin-dav1d` 0.13
  handed pictures on. One rule, decided at each allocation query; two
  read-only properties of atomos's own count the pictures held downstream
  (`held`) and written (`copied`). The crate root forbids `unsafe` code.
- **The pictures AV1 defines, always.** The four properties
  (`n-threads`, `max-frame-delay`, `apply-grain`, `inloop-filters`) are
  dropped: every in-loop filter and film grain are applied, dav1d's
  thread count is its own, and the frame delay is one for every stream
  (`picture::FRAME_DELAY`), where upstream let dav1d choose it unless the
  stream was live: dav1d 1.5.1's frame threading can wait forever at the
  end of a broken stream (measurement 0236, section 6).
  Only the highest spatial layer is handed on, where upstream handed on
  every layer.
- **Monochrome of every depth** is handed on as the 4:2:0 format of its
  depth with neutral chroma (`picture::fill`); upstream refused monochrome
  above 8 bits.
- **The latency** is the frame delay times the frame's duration, as
  upstream reported it, made a pure function (`picture::latency`) held by
  a test of its own.
- **The locking** is restructured: dav1d is called with the state's lock
  held and nothing else, since nothing calls back into the element while
  dav1d decodes; a poisoned lock is taken over, never a panic.
- **What dav1d holds back** of a frame is handed to it again before any
  new frame, also where a picture was refused downstream in between,
  which upstream's element did not do: dav1d's wrapper panics on new data
  while it holds some back. A frame whose data dav1d refuses is let go of
  at once, for any refusal, where upstream's kept it on most; and new
  caps of the same pictures -- another frame rate, say -- set the output's
  format anew, as upstream's did.

## libaom's AV1 test vectors

The 19 AV1 files of `tests/fixtures/libaom/` are test vectors of the Alliance for
Open Media's reference decoder, libaom, unchanged: listed in libaom's
`test/test_vectors.cc`, fetched from the project's test-data store
<https://storage.googleapis.com/aom-test-data/> on 2026-12-23 with their
published `.md5` files, which lie beside them unchanged. The conformance
test (`tests/conformance.rs`) holds every frame the element decodes to the
MD5 its file publishes, and each file to its published frame count. They
are libaom's, under libaom's licence:

    Copyright (c) 2016, Alliance for Open Media. All rights reserved.
    SPDX-License-Identifier: BSD-2-Clause

the BSD 2-Clause licence, whose conditions and disclaimer are in
`LICENSES/BSD-2-Clause.txt`, with the Alliance for Open Media Patent
License 1.0 that libaom carries beside it
(<https://aomedia.org/license/patent-license/>).

Their SHA-256s:

    39759ab77483e1d11049dc38b5f5262158fd9c3cbc9d1f82a02462fc5df30e0c  av1-1-b10-00-quantizer-63.ivf
    c36cf5ab6a2e9e27c212c06863759b60791e3fa681a0800b5d57fd4192ef29cb  av1-1-b10-23-film_grain-50.ivf
    6a1b0729305a167f10737a5375f0570139f055bcd7916df260b653ab2210adc1  av1-1-b10-24-monochrome.ivf
    0e4ec80680f7af8de9621b016e0f2d7c0858b2951debc173dda50c6a051547d3  av1-1-b8-00-quantizer-63.ivf
    8bb6d2c4bfdddca26815e4545c829c8d25ed11341a8d2858ada792e50e4f1ee9  av1-1-b8-01-size-16x16.ivf
    4c95e5fda602ba097a240c6f1a402c25e1c234c4c9102ce3f188962fe348a833  av1-1-b8-01-size-196x198.ivf
    b5d9a30f24e33f8fa6a655961645650542dc2545fb7d557e2d55a043dac69f50  av1-1-b8-01-size-226x226.ivf
    5f9285cbc417b0457c806df9154a1898f0f9ca09066abfdfd828cb3b2ba0371b  av1-1-b8-01-size-66x66.ivf
    64f4e78cca42acbb0a9e25bd4a5c2ff2f96e3e911595902b60d2266a93f2c08f  av1-1-b8-03-sizedown.mkv
    919bc6e93d1127a6bd98d413dd6c3a227bd2f4f6149ea32a2b455eec380b2b9f  av1-1-b8-03-sizeup.mkv
    14a3dbf537b6bf15efc003182d9916d61438c93624a8bd26e6e3ae7eaf33ea82  av1-1-b8-04-cdfupdate.ivf
    222a9050059b254dab17cfb802ff829c778e3f93af18961a622c8268576c1395  av1-1-b8-05-mv.ivf
    b59bf9586d8546dfda81dfec4ee4e32ceb502c9d22412ab0b63a2abb534a1f14  av1-1-b8-06-mfmv.ivf
    0252716fe7a7c7f1ebb1eb23920a6737f45c10dfba942304bd339ae42b5c576c  av1-1-b8-16-intra_only-intrabc-extreme-dv.ivf
    eade696ab60415d476e1d2a489ec2cccd24d5eaaadfa4559c6488b7932274c5e  av1-1-b8-22-svc-L1T2.ivf
    d15c1c1af4afe691f67602ff9bd6d8181f48bee21529eaca5df9ab17afa5fad1  av1-1-b8-22-svc-L2T1-2.ivf
    f2af0263e91d460366d4230e83724a91dbcc8b86fb217ca0f417b58df4e2c0ad  av1-1-b8-22-svc-L2T2-2.ivf
    ba3edd82a58414f009e1c821b947ec8de4e0420f33803ca7bfea39af6aeea155  av1-1-b8-23-film_grain-50.ivf
    3dcc2a3c181f74788bd9575d94f0862d9e914415ac358a4da4ed7d904f0535b7  av1-1-b8-24-monochrome.ivf

The four seeds of `fuzz/corpus/decode_av1_stream/` are
`av1-1-b8-01-size-16x16.ivf`, `av1-1-b8-01-size-66x66.ivf`,
`av1-1-b10-00-quantizer-63.ivf` and `av1-1-b8-24-monochrome.ivf`, with the
SHA-256s above, under the same licence. Two more are
`av1-1-b8-01-size-16x16.ivf` with the IVF header's fifth byte, which the
target reads as what downstream offers, set to 1
(`av1-1-b8-01-size-16x16-downstream-plain.ivf`, SHA-256
102c13c0893cc70810b946885ee8561aecf5dccb2307cead2221ea9bbaae6afe) and to 2
(`av1-1-b8-01-size-16x16-downstream-pooled.ivf`, SHA-256
98c1e5e05d5a74a68e6638a4c97c123c24935c84c6596f7a7859ce9f9378ce4c), so
that every way a picture is handed on is seeded. The last input,
`chroma-sample-position-3.ivf` (SHA-256
465047e06b925c381b583dd008aaa7b0e98b60364af00eaa871df9f2379ba8da), is
`av1-1-b10-00-quantizer-63.ivf` changed in one byte (its 52nd, 0x24 to
0x44): the sequence header's `seq_level_idx` goes from 4 to 8, past 7, so
that a reader takes the next bit as `seq_tier`, and every field after it
is read one bit later -- a picture of 4 by 4, and a chroma sample position
of 3, reserved. It is the crash AFL found in the element on the `dav1d`
wrapper 0.11.1 (measurement 0422), kept as the target's regression. All
are under libaom's licence, as the vectors they were made of.

## atomos's own fixture

`tests/fixtures/atomos/black-16384x16384.mkv`, which `tests/limit.rs`
decodes, is atomos's own, under atomos's licence: one black frame of
GStreamer's `videotestsrc`, 16,384 by 16,384 in 8-bit 4:2:0, encoded by
libaom's encoder through GStreamer's `av1enc` (`cpu-used` 9, the realtime
profile, 2,000 kbit/s) and written into Matroska by `matroskamux`, on a
build machine (measurement 0422).
