# 0070 -- The manual, built by mdBook as a library

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by the
builder, as the implementation of roadmap M14.4 under the documentation
design (atomos-coordination `research/user-documentation.md`, its toolchain
decided by the coordinator); the licence exception it needs waits for Q-407
· **Paragraphs:** §4, §5, §8, §8a, §11 · **Amended by:**
[0087](0087-the-documentation-explains-the-principles.md);
[0200](0200-the-ci-in-rust.md);
[0421](0421-one-picture-library-of-atomos-s-own.md) (the website's WebP
written through `atomos-picture-write`); the owner's D-20261226-1638
(2026-12-27: no colour held to a ratio); the owner's decision of 2026-12-27
19:12 (D-20261227-1912-7: atomos has no manual pages), built by roadmap
M14.64 on 2026-12-28

> **Amended 2026-12-20** (reconciliation R-50): **Q-407 is answered** --
> (a), by the owner's voice, 2026-12-13: mdBook builds the manual, and the
> published manual carries mdBook's MPL-2.0 files and Font Awesome's
> CC-BY-4.0 icons, the crates fenced to `atomos-xtask` by `deny.toml`'s
> `bans`, no shipped program linking any of them, with a page of
> third-party notices; the HTML manual also ships offline in the Debian
> package. The licence exception no longer waits.

> **Amended 2026-12-23** (Nick, voice, 03:09, D-20261223-0309): the full
> documentation is on the web only, and `man` fetches it; the HTML manual
> no longer goes into a package for the machine, so the offline copy the
> amendment above names is interim until the study corecommands proposes
> the record.

> **Amended 2026-12-27** (block stopgapwords; D-20261226-1701): the study
> corecommands has finished and holds nothing of it: the package's
> offline copy of the HTML manual stands until the block docsonweb
> (roadmap M14.55) takes the manual out of the package and the desktop
> image.

> **Amended 2026-12-24** (licencepolicy; the owner's D-20261223-0809-6 and
> D-20261224-1329-2): MPL-2.0 and CC-BY-4.0 are on CONTRIBUTING §11's one
> list of licences, so the eight crates' exceptions in `deny.toml`, their
> fence in `[bans]` (the owner table's rows) and the `deps` stage's rule
> that held the two to each other are gone with their reason. What the
> published manual carries and credits is unchanged.

> **Amended 2026-12-28** (the owner, 2026-12-27 19:12, D-20261227-1912-7;
> built by roadmap M14.64): atomos has no manual pages, so the section
> "The manual pages: one generator" below holds no more: `atomos
> __manual`, `atomos_cli::man`, `clap_mangen` and `roff` are gone, and the
> manual's check holds the command reference alone to the grammar
> ([0071](0071-the-command-reference-from-the-grammar.md), amended the
> same day). The section is the record of its day.

## Context

The manual is the user's documentation, beside the brain in `docs/`, which
stays the builders'. The design chose mdBook for it: Markdown sources, a
static site with its own search and no server, and what the Rust tooling
around atomos already reads. Two things were left to the build: how mdBook
is run, and how its output is held to the rules of §8a -- every page in its
shape, every link followed, the build the same to the byte twice, nothing
fetched from a third party.

## Decision

**mdBook 0.5 is linked as a library into `atomos-xtask`, the workspace's
own task runner, and run as `cargo xtask manual build | check |
vocabulary`.** No `mdbook` binary is installed, no preprocessor or renderer
runs as a program of its own, and `book.toml` naming one is refused: the
build is what the lock list pins, nothing besides.

- **`crates/atomos-xtask`**, a binary never shipped (`publish = false`, no
  `.deb`), the thirtieth crate of §5's table. It is where roadmap M2.3's
  `dist` will go, not a second task runner beside it. `cargo xtask` is the
  alias in `.cargo/config.toml`.
- **`mdbook-driver`** (with its `search` feature) loads and renders the
  book; **`mdbook-preprocessor`** is the trait atomos's own preprocessor
  implements; **`mdbook-markdown`** gives the same pulldown-cmark parser,
  with the same options, that mdBook renders with, so that a page's
  outline is read as it is rendered. The preprocessor reads each page's
  front matter (`atomos-yaml`, decision 0126's YAML reader), holds the
  page to the shape of its kind, marks a planned page as one, and attaches
  the generated pages: the command reference (decision 0071), the
  configuration reference (a stub until M14.7) and the glossary.
- **`html5ever`**, the tokenizer mdBook's own HTML renderer parses with,
  reads the built pages for their links and anchors: every `href` and `src`
  to a file of the build and every fragment to an `id` on its page. What a
  page loads -- `src`, `<link href>`, each `srcset` candidate, an object's
  `data`, a poster, an SVG `use`, and every `url()` and `@import` of its
  `<style>` elements, its `style` attributes and every style sheet of the
  build -- is followed too, and loaded from another site it is a fault, not
  a count: the manual makes no request to a third party (P3). A `data:`
  URL is no request, whatever it holds.
- **Every directive resolved**: mdBook's links preprocessor logs an
  `{{#include}}` it cannot resolve and leaves its text in the page; atomos's
  preprocessor, which runs after it, refuses any `{{#` left.
- **Reproducible**: `check` builds twice, the second time from a copy of
  the sources at another path, into two directories, and compares every
  file to the byte and its mode. mdBook 0.5.4 needed nothing for it: no
  time stamp, no random name, the search index in a stable order (measured
  2026-12-13, 106 pages, both builds identical). The two builds share one
  process, so a difference only another environment -- another locale,
  another umask -- would make is not seen; mdBook reads neither.
- **A build empties only what is its own.** mdBook reads `build-dir`
  from the book's root and empties it before it writes, so `--into .` would
  have emptied `manual/`. `--into` is read from the working directory, as
  every path a person names is, and refused in or above the sources, or
  where it holds files that no build made (it leaves
  `.atomos-manual-build`) and is not within cargo's target directory --
  below it, never the directory itself. Where nothing is named, the output
  goes under that target directory, wherever cargo's configuration put it.
- **The target directory is the one cargo states**: `CARGO_TARGET_DIR`
  where it is set, with the program in it -- stage 2 sets it from `cargo
  metadata`, so that the task writes where the stage reads -- and
  otherwise the directory above the profile directory cargo built the
  program into, which is the target directory or, built with `--target`,
  its platform's directory within it. A program is cargo's where cargo's
  lock, `.cargo-lock`, is beside it, which cargo keeps in every directory
  it builds programs into; a copy elsewhere is refused. The task does not
  run `cargo metadata` itself, as it runs no program (§3). *Amended 2026-12-14:* the first build found the
  target directory by a `CACHEDIR.TAG` above the program, but cargo writes
  that tag only into a target directory it creates, never into one that
  was there before, so long-lived target directories have none, and a tag
  says nothing of where cargo builds.
- **The theme** is mdBook's layout with atomos's colours and the system's
  faces: no font is shipped or fetched. Its two palettes, the code's
  highlighting among them, are held to WCAG 2.2 AA by `check`, from the
  stylesheet as written: every text colour on every background it is set
  on. mdBook's three highlighting sheets -- ayu's comments are 2.9:1 --
  are replaced by empty ones in `theme/`, which `check` holds to colouring
  nothing, and the palette's own `--code-*` colours style highlight.js's
  classes. *Amended 2026-12-21* (the owner, Q-503): the palettes and the
  empty highlighting sheets are gone. The theme is mdBook's five, their
  highlighting with them, as mdBook ships them; a colour measured below
  WCAG 2.2 AA is corrected through mdBook's own variable in that theme, in
  `theme/atomos.css`, which also sets the width by mdBook's
  `--content-max-width` alone. `check` reads mdBook's sheets from the
  build and holds every correction to applying and to being needed, and
  every pair of each theme to its ratio; `ci/manual-layout.py` holds the
  same in a browser (CONTRIBUTING §8a). The highlighting has no variables
  and keeps two measured shortfalls, named in roadmap M14.37. *Amended
  2026-12-27* (the owner, voice, 2026-12-26 16:38, D-20261226-1638:
  nothing for blind, deaf or otherwise disabled people is built, planned
  or tested; roadmap M22.630): no colour is measured against what it is
  read on. The corrections stay the manual's look, and `check` holds each
  to applying alone (`theme.rs`, which was `contrast.rs`); neither it nor
  `ci/manual-layout.py` measures a ratio.

### The manual pages: one generator

Two blocks wrote manual pages: this one in `cargo xtask manual man`, and the
Debian package (decision 0069) in a hidden `atomos __manual <directory>`.
There is one generator now, `atomos_cli::man`, in `atomos-cli`'s library,
and one way to run it, **`atomos __manual <directory>`**: the package's
entry point, with this block's pages (decision 0071).

- **In the program, not the task runner**, because the pages of a package
  are then the pages of the program in it: made by that very binary, with
  its grammar, its features and its version, and dated by the day of the
  commit it was built from (`atomos_version::DAY`, decision 0068) -- no
  `SOURCE_DATE_EPOCH` to set, and nothing compiled when the package is
  made, which `ci/release-package.sh` refuses. In the task runner the
  release step would have compiled `atomos-xtask`, mdBook and all, to write
  pages of a grammar built anew beside the one it packages. The program
  carries `clap_mangen` and `roff` for it, two small crates of clap's own
  project, as `ripgrep` carries `rg --generate man`.
- **This block's pages, the package's command**: the EXIT STATUS and SEE
  ALSO sections, the title in capitals as man-pages(7) asks, and the tidied
  spacing mandoc reads without a warning; with the package block's every
  operand shown, which `--help` leaves out where the usage line names it
  already -- and which the manual's command reference now shows too, the
  two lists of commands being one, `atomos_cli::documented`
  (*amended 2026-12-22*, decision 0285: now
  `atomos_cli::command_line::documented`).
- **`cargo xtask manual check`** holds the pages to the grammar, as it
  holds the reference, by calling the same function; it writes none.

### The licences (§11, Q-407)

The seven `mdbook-*` crates are MPL-2.0, and `font-awesome-as-a-crate`,
whose icon files the renderer writes into the built manual, is CC-BY-4.0
with its MIT code. MPL-2.0 is file-level copyleft: a file of theirs that is
changed is published changed; nothing of ours is touched by it.
CC-BY-4.0 asks the icons to be credited where the manual is published.
Neither is in §11's allow-list, so `deny.toml` names each crate as an
exception, and `bans` keeps every one of the eight where it is: each denied
but under its dependents of today -- `atomos-xtask`, or another crate of
the exception -- so that no other crate, a shipped one least of all, can
depend on one. The `deps` stage refuses an exception without that fence,
and shows on a broken copy that it would. No shipped program links any of
them. The
manual as published carries mdBook's MPL-2.0 JavaScript and the CC-BY
icons on these terms, with a page of third-party notices: the owner's
answer to Q-407 (voice, 2026-12-13), which also ships the HTML manual
offline in the Debian package.

## Alternatives

- **The `mdbook` binary**, installed by `cargo install`: a second toolchain
  with its own lock list or none, and preprocessors as programs talking
  JSON over a pipe. The library is the same code, pinned by our lock.
- **Zola, Hugo, Sphinx, Docusaurus**: weighed by the design; none reads
  Markdown with Rust's own tools, and the last two bring a Python or a
  Node toolchain into the build.
- **lychee** for the links: a crawler of the built HTML with its own
  dependency tree, and an MIT/Apache tool that would still fetch the
  internet when asked. html5ever is already in mdBook's tree, and fifty
  lines follow every link of a static site without a network.
- **A regex over the HTML**: misses an attribute written another way, and
  a link inside a script or a comment reads as one.

## Consequences

- `cargo xtask manual check` runs in stage 2 (`docbuild`), then Vale on
  the pages the build generates -- the command reference is the program's
  help, which is the manual's prose too -- and the manual's examples
  (decision 0072).
- A build of the manual needs the workspace and nothing else: no Node, no
  Python, no network.
- Raising mdBook is raising a workspace dependency: the reproducibility and
  the link check say at once whether it changed the output.

## Amended 2026-12-21: the website's pictures as lossless WebP

The website (M14.47) is built by the same task, and shows the atomos
Desktop's screenshots and the apps' golden window pictures, made at the
build at each width a page offers them. Each width is written twice: as
PNG, which every browser reads, and as lossless WebP (RFC 9649), which a
`<picture>` offers first and every current browser loads instead -- the
same pixels in fewer bytes. The encoder is `image-webp`, the image-rs
project's own, in safe Rust, MIT or Apache-2.0, with two small
dependencies of the same licences; it is a dependency of `atomos-xtask`
alone and never of an image. The Image Editor will write WebP with it too.

- **Alternatives:** `cwebp` from Debian's `webp` package, a program the
  build would run, which it does not (§3); `libwebp-sys`, a C library
  bound for one encoder of a format a safe Rust one writes exactly; AVIF,
  smaller still, but its encoders are C or slow and lossy, and a
  screenshot of text is to stay sharp. Lossy WebP was not taken for the
  same reason.

## Amended 2026-12-27: the website's WebP through the one picture writer (decision 0421)

The website's lossless WebP is written through `atomos-picture-write`,
whose WebP is `atomos-webp`: `image-webp` adopted as atomos's own code
(04-webpadopt, roadmap M22.691), no longer a dependency of the task's
`atomos-manual-build`, when 08-picturewriteusers lands; its PNG through the same
writer by `atomos-png`. The manual builder writes in its own process, the
pictures being files of this repository (decision 0421 point 4). The
reasons above -- lossless, no program run, no C library bound -- hold for
the adopted encoder as for the crate.
