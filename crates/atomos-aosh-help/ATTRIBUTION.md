# Attribution

This crate's code is atomos's own: a part of the atomos Shell
(`atomos-aosh`), written for it, which takes no code of fish's or of any
other project. It reads the Shell's pages, `crates/atomos-aosh/doc_src/cmds`,
fish's documentation as the Shell keeps it (that crate's `ATTRIBUTION.md`
says what of fish was taken and changed), and writes the plain text of each
into the one file the Shell compiles in,
`crates/atomos-aosh/src/builtins/shared/pages.rs`. The part of
reStructuredText it reads is written from its specification, docutils'
"reStructuredText Markup Specification", and from Sphinx's documentation of
its directives; the pages of its tests are written for them.

## Licence

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), the Shell's licence (decision D-20261223-0426),
since what it writes is the text of the Shell's pages and is compiled into
the Shell. It links of atomos's crates only its shared part
`atomos-terminal-text`, offered under MIT beside Apache-2.0
(D-20261223-0532 as D-20261230-0011-4 amends it), and nothing of atomos
links it. The text of the licence is kept in `atomos-aosh`.
