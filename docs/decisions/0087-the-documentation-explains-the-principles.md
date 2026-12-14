# 0087 -- The documentation explains the principles, with diagrams made in its build

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-453), a standing rule; the diagram tooling not built (roadmap M14.23) ·
**Amends:** CONTRIBUTING §8a; [0070](0070-the-manual-built-by-mdbook-as-a-library.md)
(the build gains a diagram renderer) · **Research:** atomos-coordination
`research/user-documentation.md` §5.4 · **Paragraphs:** §8, §8a

## Context

The manual (decision 0070, CONTRIBUTING §8a) is organised by the Diataxis
framework: tutorials, how-to guides, reference and explanation. atomos asks
its users to decide things -- replication between sites, a PIN, how
physically secured a device is, parity -- that only make sense once the
principle behind them is understood, and its users are not specialists in
every area.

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
  version, each with a caption and a text equivalent. Screenshots, where a
  page needs one, are made by a test from a running machine.

## Alternatives

- **Reference and how-to alone**: tells a user what to write, not whether
  to write it.
- **Mermaid**: renders in the reader's browser with a large script, is
  weak for accessibility, and cannot reach a manual page.
- **Pictures drawn by hand**: they go stale silently, which §8 forbids for
  everything else in the documentation.

## Consequences

- Each feature costs an explanation page more; the concepts' row of the
  roadmap (M14.19) grows with the principles named here.
- The docs build runs Graphviz, a program of its own, which needs a
  sanctioned exception to §3 fenced to `atomos-xtask`, recorded with its
  block (M14.23), as the manual pages' `mandoc` oracle is.
