# 0103 -- The atomos Desktop's licence boundary: its ports of GNOME are GPL-3.0-or-later, the rest of atomos stays Apache-2.0

**Date:** 2026-12-18 · **Status:** amended; accepted (the owner's decision by voice,
2026-12-18, night: the GNOME desktop rewritten entirely in Rust as a port
of GNOME, its code, interface definitions, assets and translations taken
over; the licence chosen by the coordinator within the owner's allowance)
· **Paragraphs:** §5, §11, §14 · [the desktop's rulebook](../desktop/rules.md)
· **Amended by:** the owner's decisions D-20261223-0809-6 (2026-12-23) and
D-20261224-1329-2 (2026-12-24), copyleft linked everywhere

## Context

The owner decided on 2026-12-18 that the GNOME desktop is rewritten in
Rust -- shell, compositor, services and apps -- as crates of this
repository, by reading GNOME's code, issues and comments, porting it and
improving it, with GNOME's interface definitions, icons and translations
taken over. Every component in scope is GPL: Calculator, Files, Text
Editor, Console, Document Scanner and Loupe GPL-3.0-or-later; Mutter,
gnome-shell, Settings, Clocks and Papers GPL-2.0-or-later (the research of
2026-12-18, measured from the 51.x trees' `meson.build` and SPDX headers).
A port read from that code is a derivative work, and carries the GPL
whatever atomos's own licence says.

CONTRIBUTING §11 said "Apache 2.0 for everything ... nothing copyleft",
for a reason: GPLv3's anti-tivoization clause asks whoever conveys a GPL
program in a *User Product* for what installing a modified version takes,
and atomos signs images and seals keys to a TPM. And the repository is
force-mirrored to a public host every ten minutes, so whatever lands is
published at once: the licence must be right from the first commit, not
from a later clean-up.

## Decision

- **Every crate of the atomos Desktop that ports or derives from GNOME --
  code, interface definitions, assets or translations -- is licensed
  `GPL-3.0-or-later` from its first commit**, by its manifest's `license`.
  GPL-3.0-or-later rather than GPL-2.0-or-later even where upstream is the
  latter: it is the one licence every upstream in scope can be combined
  under (a GPL-2.0-or-later work may be taken under version 3, a
  GPL-3.0-or-later one cannot go back), so the desktop's crates can share
  code with each other, and it is the licence of Apache-2.0's one-way
  compatibility, which lets them link atomos's own crates.
- **The rest of atomos stays Apache-2.0**, and so does what atomos writes for
  the desktop without deriving from GNOME: the kit every app is built on
  (`atomos-desktop-kit`), the harness its tests run on
  (`atomos-desktop-testkit`) and the message catalogues
  (`atomos-gettext`). The boundary is no wider than the port.
- **One direction.** A GPL crate may depend on Apache-2.0 crates; no
  Apache-2.0 crate reaches a GPL or other copyleft crate by any edge --
  normal, build or development, directly or through a crate between.
- **The grant.** Beyond §11's list a desktop crate may carry or link
  GPL-3.0-or-later, LGPL-3.0 (`-only`, `-or-later`) and CC-BY-SA-3.0, the
  Adwaita icons' licences. Each crate that has one is an exception of
  `deny.toml`'s, granted its own licence and no more.
- **Marking.** `LICENSES/<SPDX id>.txt` holds each licence's text (REUSE's
  layout; `LICENSE` stays the Apache-2.0 text the repository is known by);
  every source file of a GPL crate carries `SPDX-License-Identifier:
  GPL-3.0-or-later`, a fuzz target that feeds a GPL reader too; every GPL
  crate has an `ATTRIBUTION.md` beside its manifest naming the upstream
  project, the version ported, its authors as upstream lists them, its
  licence, what was taken and what was left out; the program's about dialog
  names its origin. The fuzz package, holding files under both, is
  `Apache-2.0 AND GPL-3.0-or-later`.
- **The name.** GNOME is a trademark of the GNOME Foundation. The product
  is the **atomos Desktop**; its apps keep generic names (Calculator,
  Files); GNOME is named as the origin, never in a product name. An app's
  identifier is atomos's own (`de.ts13.atomos.Calculator`, Q-417).

## Alternatives

- **A clean room** (the research's recommendation, D-2): no builder reads
  the GPL source of what it replaces; behaviour, interfaces and upstream's
  tests as external oracles; Apache-2.0 throughout. The owner's method
  is to read GNOME's code and port it, and the interface definitions and
  translations are to be taken over as they are -- both rule a clean room
  out.
- **GPL-2.0-or-later where upstream is**: impossible for the GPLv3 apps
  (Calculator, Files, Text Editor, Console, Scanner, Loupe), and two
  licences inside the desktop would keep its crates from sharing code.
- **A separate repository**: against "crates in this monorepo", and the
  same licence.
- **The whole repository GPL-3.0-or-later**: brings section 6 to atomos's
  build tool, installer and on-target daemons, which derive from nothing
  of GNOME's.

## Consequences

- **GPLv3 section 6, said openly.** atomos conveys no images: an operator
  builds and signs their own from this repository, with their own keys,
  reproducibly, so what installing a modified desktop takes -- the source
  and the operator's own keys -- is the operator's. An operator who sells
  sealed devices with the desktop on them conveys a User Product and owes
  its buyers the installation information; the desktop module's page says
  so when it is written. This is the collision §11 ruled GPLv3 out for,
  accepted for the desktop's crates alone because their upstream decides
  it.
- **No Apache-2.0 crate can reuse desktop code.** What two sides need --
  a format, a parser -- is written in an Apache-2.0 crate first and used by
  the desktop, never the other way.
- **Checked**: `ci/licence-boundary.py` in the `deps` stage, on what
  `cargo metadata --all-features` resolved for both workspaces, with fixed
  cases it asks itself first; the `contract` stage's header check holds
  every source file to its crate's licence; `cargo deny` refuses a licence
  nothing grants.
- **To reverse it** is to remove the desktop's crates: a GPL port cannot be
  relicensed by atomos.

## Amendment of 2026-12-22: the check in the CI's driver

`ci/licence-boundary.py` is ported into the `deps` stage's graph job
(`atomos-ci::deps::licences`, decision 0200, roadmap M0.83), its fixed
cases now its tests. It reads the graphs from the locks as they are;
a grant naming no copyleft package is judged only where both graphs
were read. The fence around the manual's toolchain is the deps stage's
rule §11.

## Amendment of 2026-12-24: copyleft linked everywhere, a program's licence computed

The owner decided on 2026-12-23 that any licence is taken as long as the
source is open (D-20261223-0809-6), and on 2026-12-24 that copyleft may be
linked everywhere, atomos's own programs included: the best solution is
chosen whatever its licence, and a program's licence follows what it
links (D-20261224-1329-2). What atomos writes stays Apache-2.0
(D-20261223-0532), and the ports stay GPL-3.0-or-later as decided above.
Of this record that ends:

- **One direction** and the consequence **no Apache-2.0 crate can reuse
  desktop code**: an Apache-2.0 crate may depend on a GPL crate. Its own
  files stay Apache-2.0; every program that links it is conveyed under the
  GPL, version 3, and declares so with `licence` in its
  `[package.metadata.atomos]`, which the `deps` stage holds to what it
  computes from the graph (CONTRIBUTING §11).
- **The grant**: every licence whose source is open and that a program of
  atomos's can carry is on `deny.toml`'s one list, classed permissive, weak
  or strong copyleft; no crate is excepted, the ports' own grants
  included. GPL-2.0-only, which neither Apache-2.0 nor GPL-3.0 can be
  joined with, is refused by name with the way out, and so is a licence
  the GPL cannot take in, in a program conveyed under it.

What stays: the ports' licence, the files' headers, `LICENSES/`, each
port's `ATTRIBUTION.md` and the name. The check is the graph job's rule of
CONTRIBUTING §11 (`atomos-ci::deps::licences`).

## Amendment of 2026-12-31: the message catalogues offered under MIT as well

"so does ... the message catalogues (`atomos-gettext`)" is amended
(roadmap M24.98; the coordinator's rulings of 2026-12-31 under
D-20261230-0011-4): `atomos-gettext` is offered under `MIT OR
Apache-2.0`, a shared part the atomos Shell, conveyed under GPL-2.0-only,
links (CONTRIBUTING §11, "A shared part offered under MIT as well"). It
stays outside the GPL's boundary, as Apache-2.0 is one of its two
licences; nothing else of this decision changes.
