# 0237 -- The website's text files precompressed with Brotli, by the `brotli` crate

**Date:** 2026-12-21 · **Status:** amended; accepted (the owner approved the
dependency, roadmap M14.49) · **Paragraphs:** §8b · decisions 0070, 0156 ·
**Amended by:** roadmap M0.639 (2026-12-29, block stage3green: the crate
built with no feature, its `std` left off, its cells taken by the site
build's own allocator; `alloc-stdlib` leaves the lock)

## Context

`cargo xtask site build` writes every text file of `public/` -- pages,
style sheet, script, the manual and its search index -- with a gzip copy
beside it where the copy is smaller, and each server's form sends the copy
to a browser that takes it (decision 0070's site, roadmap M14.47). Every
browser in use takes Brotli (RFC 7932) over HTTPS too, and Brotli's
dictionary holds the words of HTML, CSS and JavaScript, so it compresses
a web page further than gzip does. No Brotli encoder was in the
workspace; the owner approved one as a dependency (M14.49).

## Decision

1. **A Brotli copy beside the gzip one.** Each text file is compressed
   both ways, and each copy is written only where it is smaller than the
   file; the build's own audit and its byte-for-byte reproducibility hold
   for both.
2. **The `brotli` crate, 9.1.6, pure Rust**, with no feature *(amended
   2026-12-29: before, `std`, its one default feature, named alone)*: no
   SIMD, no FFI, no C. Quality 11, the largest, and a
   window of 2^22 bytes, as the files are compressed once at the build
   and sent many times.
3. **Built optimised even in the dev profile**
   (`[profile.dev.package.brotli] opt-level = 3`): unoptimised, quality 11
   took 79 s for the site; optimised, the largest four files (5.8 MB) take
   8.3 s on this machine.
4. **Compressed in parallel, the largest file first**
   (`std::thread::scope`, one atomic index into the files sorted by size):
   the build's writing step takes 15.1 s, its longest file bounding it.
5. **Each server sends it**: Apache's `.htaccess` rewrites to the `.br`
   copy before the `.gz` one, for a browser whose `Accept-Encoding` names
   `br`, and labels it (`Content-Encoding: br`); nginx's form says
   `brotli_static on;` before `gzip_static on;` (Debian's
   `libnginx-mod-http-brotli-static`); a static host that ignores the
   copies sends gzip or the file as it is. README-DEPLOY says each.

Measured on the built site (2026-12-21): the 245 files with a Brotli copy
are 12.91 MB, their gzip copies 3.08 MB and their Brotli copies 2.46 MB,
20 % less; the start page's HTML, CSS and JavaScript 40.1 kB in gzip and
33.4 kB in Brotli, the manual's search index 592 kB and 451 kB.

## Alternatives

- **Gzip alone**, as before: a fifth more bytes on every first visit, and
  the most on the manual's search index, the largest file a reader loads.
- **Zopfli's gzip**: a few per cent smaller than gzip at its best level,
  far short of what Brotli saves, and another dependency all the same.
- **The `brotli` program at the build**: an external command the build
  would run, against CONTRIBUTING §3's rule of no external commands
  without a sanctioned exception, and a tool every builder must install.
- **A server compressing on the fly**: the server's work at every request,
  at the lower qualities a server can afford, and one more thing each
  host must be told; the static copies need nothing but a rule.
- **The `brotli` crate's C-compatible or SIMD features**: not needed for a
  build-time encoder, and each one more surface.

## What it costs

Four crates in the lock (`brotli`, `brotli-decompressor`,
`alloc-no-stdlib`, `alloc-stdlib`), all pure Rust under BSD-3-Clause and
MIT, licences `deny.toml` allows, used by `atomos-xtask` alone and never
shipped on a machine. Dropping it costs one function, `brotli_copy`, the
`.br` rules of the server forms, and the fifth of the bytes it saves.

## Amendment (2026-12-29, block stage3green): no feature, and so no `alloc-stdlib`

The crate's `std` brings `alloc-stdlib`, and with it `brotli-decompressor`'s
`std`, which the PDF engine's crates ship in every program (decision 0254):
`alloc-stdlib` 0.3.0 ships no licence file, so the Debian package's
copyright file cannot state its terms and the release's `package` and
`readme` stages failed on it (decision 0069; the release run of
2026-12-27, `debian-copyright.py: alloc-stdlib 0.3.0 ships no licence
file`). The crate is built with no feature: the site build hands the
encoder its own allocator of cells, a boxed slice each
(`site::brotli_copy::Cells`), and its input and output through the crate's
`CustomRead` and `CustomWrite`. Without `std` the encoder estimates its
costs by its own tables, not the platform's `log2` (the crate's
`enc/util.rs`, `FastLog2`), so every copy changed once, by a few bytes,
and is now the same on every target and still the same from build to
build. Three crates stay in the lock (`brotli`,
`brotli-decompressor`, `alloc-no-stdlib`); point 2's "no SIMD, no FFI, no
C" holds as before.
