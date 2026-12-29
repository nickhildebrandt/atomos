# 0087 -- The documentation explains the principles, with diagrams made in its build

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-453), a standing rule; the diagram tooling built 2026-12-14
(roadmap M14.23) · **Amends:** CONTRIBUTING §8a;
[0070](0070-the-manual-built-by-mdbook-as-a-library.md) (the build gains a
diagram renderer); [0072](0072-snapbox-for-the-manuals-transcripts.md) (a
transcript's output held by one rule of atomos's own, the brain's too) ·
**Research:** atomos-coordination `research/user-documentation.md` §5.4 ·
**Paragraphs:** §8, §8a · **Amended by:** Q-502 (2026-12-21: one diagram
tool, Graphviz, with a house theme); the owner's voice of 2026-12-22 (the
desktop's pages show the tests' reference pictures);
[0314](0314-the-release-document-a-signed-archive-of-json-and-html.md);
the owner's D-20261226-1638 (2026-12-27: no text equivalent for screen
readers, no contrast held);
the coordinator's ruling C19-d (1) of 2026-12-27 (a transcript shown to
its reader as the terminal showed it); D-20261230-0009 and D-20261230-0026
(2026-12-30: no start PIN and no field of physical access, two of the
Context's examples); roadmap M14.57 (2026-12-29, under Consequences: a whole
duration one field of a transcript); the
coordinator, 2026-12-29, on the owner's principle that everything is built
once (roadmap M14.65: the website's terminals shown by the one rendering)

> **Amended 2026-12-21** (the owner, voice, 2026-12-16, Q-502; roadmap
> M14.38, M14.39): **one diagram tool, Graphviz, with a house theme, and
> the text equivalent for screen readers alone.** Graphviz draws every
> kind of diagram the manual has -- sequence diagrams too, from a
> house-style template (participants, a lifeline of instants under each,
> the messages between them); Mermaid and its renderers are not taken,
> under no circumstances. The house style is the recipe's arguments, not
> the sources': rounded boxes, their spacing, the labels' sizes, a
> cluster's label at its foot. The theme's stylesheet fills and strokes
> every shape from the variables of whichever of mdBook's five themes the
> reader picks, by the class a source gives it, a meaning each (the
> subject, a check, what succeeds, what is refused, an atomos machine,
> what is outside atomos, what is stored, what is planned), and a node's
> label is a title and its detail. The visible "diagram in words" under
> each drawing is gone: the words are the drawing's SVG description, and
> the figure's caption its accessible name, both named by ARIA -- no SVG
> title, which a browser would show as a tooltip -- read by a screen
> reader, seen by nobody, which still meets WCAG 2.2's 1.1.1. Every line,
> arrow and outline is held to 3:1 on what is around it (1.4.11). Every diagram was
> restyled and each new or changed one is looked at, drawn, before it
> lands.

> **Amended 2026-12-22** (requested by the owner, voice, 2026-12-22
> ~09:55, manual screenshots from goldens; the pin and the PNG-only form
> are the lane's design; roadmap M14.58): **the pages of the desktop hold many pictures, made by the
> tests and kept current by the build.** A picture of the atomos Desktop
> or an app is a test's reference picture -- a window test's golden or a
> QEMU test's screen -- named in `manual/pictures.yaml` with its alt text
> and its caption, and read by the manual's build where the test keeps
> it: one file, no copy, so a change that blesses a golden anew changes
> the manual's picture in the same commit. What can still fall behind is
> the picture's words, so `manual/pictures.lock` pins them to the
> SHA-256 of the pixels they were read against, and a golden that
> changed fails the build until they are read again and pinned (`cargo
> xtask manual pin`). Every written page of the desktop's chapter but its
> overview shows its subject's main view under its title and a picture
> in every section that describes what is on screen; a section that
> describes nothing on screen is named in its front matter (`offscreen`),
> and one whose picture a roadmap row is still to build (`awaiting`) with
> that row, which the build holds to be neither done nor dropped.
> Each picture is written as PNG by the one encoder of the site's and
> the manual's pictures, the same bytes from the same pixels, at the size
> the test drew it. **Alternatives:** shots of their own beside the
> goldens, regenerated with them and held by a guard that a golden and
> its shot changed together -- two copies of every picture, and a guard
> on bytes that still lets the words describing them drift; screenshots
> taken by hand, which go stale silently; WebP beside the PNG, as the
> website offers -- mdBook's page of every page rewrites an image's
> `src` and not a `<source>`'s `srcset`, and every copy of the manual
> would ship each picture twice. Diagrams of principles stay as decided
> above; this amendment is about the pictures of the interface.

> **Amended 2026-12-23** ([decision
> 0314](0314-the-release-document-a-signed-archive-of-json-and-html.md);
> the owner, voice, 2026-12-23 07:42): every diagram atomos generates --
> the release document's, the Management Plane's views -- is laid out by
> atomos's own engine, `atomos-diagram` (roadmap M14.52), with the same
> classes and the same text equivalent for screen readers alone; the
> manual keeps Graphviz with its house theme until the owner decides its
> move to the engine (M14.53), so that there is one tool again.

> **Amended 2026-12-27** (the owner, voice, 2026-12-26 16:38,
> D-20261226-1638; roadmap M22.630, M14.39 dropped): nothing for blind,
> deaf or otherwise disabled people is built, planned or tested. A
> drawing carries no SVG description, no `role` and no ARIA name; the
> figure's caption names it to the eye, and the diagram in words is
> written for Vale alone. No label, line, arrow or outline is held to a
> ratio on what is around it. The three amendments above stand in all else.

> **Amended 2026-12-28** (the coordinator's ruling C19-d (1), 2026-12-27
> 21:00, at the intake of clarity round 19, told to the owner; the
> standing clarity review, the owner, 2026-12-26 21:22; roadmap M14.65):
> **the source keeps the tests' notation, and every reader is shown one
> rendering of it.** The first tutorial showed its readers `? failed`
> under a command, `[..] s` for each step's time and `[..]` for a box's
> right side, which no page explained; the website showed the same
> transcripts by rules of its own. A page built for a person -- the
> manual's, a finding's -- shows a transcript by
> `atomos_terminal_text::transcript::rendered`, the one place the
> notation is read: the command as typed; the status line left out where
> an error line says the run failed, and said at the end as `(exit status
> <n>)`, or `(failed)`, where nothing does -- a write to a full disk ends
> in silence; a step's time left out and `failed after [..] s` shown as
> `failed`; every other `[..]` and a line `...` shown as an ellipsis; a
> command whose whole output is left out shown alone. The manual's
> preprocessor renders every page's transcripts so from this amendment
> on, in one place: the pages of `src/` and the pages the build
> generates, the findings' among them, whose writer writes the notation
> and renders nothing (the coordinator's ruling on this block's review,
> 2026-12-28); the website's cut moves onto the same function (roadmap
> M14.65). A box is written in
> the source as the program draws it without a terminal, every border in
> full, only a value left open, as the brain's transcripts already were,
> so that the rendering draws no frame and the test holds the frame too.
> No page says what `[..]` stands for any more. **Alternatives:** the
> rendering closing a box at the width its rows need, as the website's cut
> does -- a second frame drawer beside `atomos-output`'s, and a test that
> holds no border; the notation explained on every page that shows it, as
> CONTRIBUTING asked -- every reader made to learn a test's notation; the
> rendering in `atomos-catalogue`, beside the findings' page writer -- the
> catalogue's subject is the findings, and a transcript is what a terminal
> showed, which `atomos-terminal-text` holds; the page writer rendering its
> own examples -- a second place that renders, and an edge from
> `atomos-catalogue`, which depends on nothing of the project.

> **Amended 2026-12-29** (the coordinator, on the owner's principle that
> everything is built once: two cutters of a step's time were one too
> many; roadmap M14.65): **the website's terminals
> are shown by the same rendering.** The site's cut keeps what is its
> own -- the lines it selects, from a command to a line it names, the
> rest said as left out, or to its block's end, and its boxes and steps'
> endings drawn as wide as what they hold -- and shows what it selects by
> `atomos_terminal_text::transcript::rendered`. What its own cutter did
> beside the rendering, the rendering does for every page: a step's
> `no answer after <time>` is said as `no answer`, as `failed after
> <time>` is said as `failed`, and a line `...` is shown as an ellipsis
> at its indentation, where the lines it stands for stood. Where the two
> showed a reader different things, the reader is shown what the
> terminal showed: a field before a column's gap keeps the column the
> source aligned; a time is a step's only on a step's line, its place
> after the check mark or no mark, as `atomos-output` draws one, and on
> any other line it is a field like any other; `? failed` is left out
> where an error line says the run failed. **Alternatives:** the site's
> cutter kept beside the rendering -- two readers of one notation, which
> had drifted (the site showed `...` and `? failed` as written); the
> line `...` shown at no indentation, as the rendering showed it until
> now -- the reader no longer sees which lines were left out, a route's
> steps or a step's claims.

## Context

The manual (decision 0070, CONTRIBUTING §8a) is organised by the Diataxis
framework: tutorials, how-to guides, reference and explanation. atomos asks
its users to decide things -- replication between sites, parity -- that
only make sense once the principle behind them is understood, and its
users are not specialists in every area.

## Decision

**The manual explains not only atomos and its features, but the technical
principles underneath**: parity and storage, performance, clustering,
networking, replication, the cryptography, the standards and protocols
atomos uses, and the industry context. **Caveats are stated openly** --
asynchronous replication between sites loses seconds; synchronous
replication stops writes when the link parts and costs a round trip per
commit.

- **Every block that adds a feature adds or extends an explanation page
  for its principle**, not only reference text, and its roadmap row is not
  done without it.
- **One place per concept**, linked from every feature that uses it; the
  manual's structure stays navigable.
- **Diagrams are generated in the docs build** from text in the sources,
  never pasted as images nobody can regenerate: Graphviz `dot` blocks
  rendered to static SVG with no script, deterministic for one pinned
  version, each with a caption and a text equivalent (since 2026-12-21
  within the drawing, for screen readers alone, and Graphviz for sequence
  diagrams too; see the amendment above). Screenshots, where a
  page needs one, are made by a test from a running machine (since
  2026-12-22 a test's reference picture, read by the build; see the
  amendment above).

## Alternatives

- **Reference and how-to alone**: tells a user what to write, not whether
  to write it.
- **Mermaid**: renders in the reader's browser with a large script, is
  weak for accessibility, and cannot reach a manual page. Rendered at
  build time instead (2026-12-16, research `manual-review.md` §3 and
  `diagrams.md`): mermaid-cli needs Node and a headless Chromium and draws
  differently on another machine; merman, the Rust port, is a young
  project of one author with about 120 crates; both ran edges through
  group titles where Graphviz did not. Not taken, not even for sequence
  diagrams: one tool (Q-502).
- **Pictures drawn by hand**: they go stale silently, which §8 forbids for
  everything else in the documentation.

## Consequences

- Each feature costs an explanation page more; the concepts' row of the
  roadmap (M14.19) grows with the principles named here.
- The docs build runs Graphviz, a program of its own. **It needs no
  exception to §3** (built 2026-12-14, M14.23): the CI scripting runs it,
  `ci/manual-diagrams.sh`, as it runs Vale, and `cargo xtask manual` only
  reads what it drew -- each drawing named by the SHA-256 of its source and
  of `manual/diagrams.recipe`, the Graphviz, plugins and arguments it is
  drawn by, under the target directory, so a stale one is never read -- and
  runs nothing. The
  exception this paragraph first foresaw is not asked for.
- **Deterministic across machines, not only for one version**: Graphviz is
  held to Debian 13's version, its packages by their Debian version, and given its core renderer and its dot layout
  alone. Without its Pango plugin it measures each label by its own tables
  of Helvetica's widths instead of the fonts a machine has installed, which
  otherwise move every node; the theme sets the labels in a face of the same
  widths.
- **The text equivalent is generated, not written**: the build reads the
  drawing's clusters, nodes and edges -- a sequence diagram's participants
  and messages -- and writes the diagram in words into it as its
  description, so the two cannot disagree; Vale reads them as the manual's
  prose.
- **One rule for every transcript** (built 2026-12-14, amending 0072): the
  generated pages show what moves with every change as `[..]`, and snapbox,
  the transcripts' runner until 2026-12-20, read `[..]` as any characters to
  the end of a line -- `error: [..]`
  passed any error, and `[..]  2 min` would pass a line whose count is
  another. `[..]` is one field now, the white space beside it any run of
  it, in one implementation, `atomos_testkit::transcript`, by which the
  manual's transcripts (`tests/manual.rs`) and the brain's
  (`tests/documented.rs`, which replaces `ci/run-all.sh`'s
  `verify_transcript`) are both held -- whole, in order, `...` alone
  leaving lines out, where `verify_transcript` had found each line
  anywhere after the last and skipped a transcript whose file was not
  there. The brain's transcripts run on projects of `docs/listings/`; the
  ones that showed a file no page held had drifted -- a count of claims
  and of steps, a key the schema had since gained, a box of the summary
  -- and run now. A reader is shown none of the notation: the page
  built from a transcript shows it as the terminal showed it (amended
  2026-12-28, above).
  *Amended 2026-12-29* (block buildtranscript, roadmap
  M14.57, REQ-DOCS-272; the coordinator's ruling 1(a) of 2026-12-29): a
  whole duration as `atomos_output::duration` writes it -- `0.4 s`,
  `3 min 07 s` -- is one field, read by that function's own forms
  (`atomos_output::duration_at`), so that a step of a minute is held as
  one of a second, and a transcript a test writes of a build on a loaded
  machine is the one it writes on an idle machine.
