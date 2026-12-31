# 0429 -- An own atomos is the same tree with its maker's two files

**Date:** 2026-12-30 · **Status:** accepted, the record of the owner's
decisions D-20261230-0055-2 (Nick, in chat, 2026-12-30 00:55, translated:
"May someone build their own atomos with a changed kernel? Yes, in
principle, if that does not cost us much effort, yes. But that must also
mean that we give no support for it"; the study's ob-1 and ob-3 as
recommended) and D-20261225-0931-2 (Nick, in writing, 2026-12-25
09:31), with the coordinator's D-20261229-1913; written by the block
ownline from the study ownbuild's draft, cut to the owner's cost clause ·
**Paragraphs:** CONTRIBUTING §11 (the licence, which grants no name),
§13 (a release builds everything) · **Stands beside:**
[0300](0300-the-exit-from-debian.md) (a release builds everything; point
7, the module key a signer makes for each kernel release),
[0353](0353-the-composite-signature-s-forms.md) (the composite key's
file form), [0082](0082-no-compatibility-before-1-0.md) · roadmap M2.40

## Context

The owner decided on 2026-12-25 that whoever changes atomos or a base
part may publish images, signed with a key of their own that signs their
own atomos version, and that a management plane takes only images built
with its own atomos version (D-20261225-0931-2). The study ownbuild
(2026-12-28) designed for it a machinery of "lines": a line file compiled
into every program with its own chain of keys, a changed line's release
taking its upstream's results by digest and mirroring them, "changed, not
signed" marks in five places, and the plane's line rules -- about
seventeen work-days. On 2026-12-30 the owner answered its first question
with a condition: an own atomos, a changed kernel included, if that costs
the project little, and with no support from the project
(D-20261230-0055-2).

What a builder of atomos needs that only the project holds is, read on
2026-12-30, two things, each fixed in the tree. Images are signed with
the operator's own keys (CONTRIBUTING §11), and a kernel's modules with
a module key its signer makes for that kernel release (0300 point 7).
Fixed are the release key the programs trust, against which they verify
the release index, and the name the system goes by, from which `os-release`'s `ID=`, its pretty name, the
boot menu and the firmware's boot entry follow.

## Decision

1. **An own atomos is this tree with two files of its maker's.** The
   release key the programs trust is `docs/release-key.pem`, the public
   half of a composite key as one PEM block `PUBLIC KEY` (0353), read as
   the program is compiled by the one crate that verifies the release
   index, `atomos-release-index`, and compiled in by no other. A Debian
   package of a release is still signed with another key, the pair
   `docs/release-key-ed25519.pem` and `docs/release-key-mldsa87.pem`
   (decision 0115; a test key until D-20261222-2202's end), which the
   release page, `INSTALL.txt`, `ci/release-install.sh` and the README
   name: until the block 03-releasebom2 moves those places to the
   composite key in `docs/release-key.pem`, a maker who publishes
   packages replaces those two files too, or their release page and
   installation check name atomos's pair. The name the system
   goes by is `docs/system-name`, its one line, read as the program is
   compiled by `atomos-namespace`; every place that writes the system's
   name reads it (`os-release`'s `NAME=` and `ID=`, the firmware's boot
   entry, the settings' About). A maker replaces the two files and builds
   with the commands the project uses, nothing else of the project's
   changed. Until the owner has made atomos's release key, its file holds
   no key -- only the sentence that says so, which a PEM reader passes
   over (RFC 7468 section 2) -- and no index is trusted. Each file is
   held by the tree's tests: the key file's one block reads as a
   composite key, and each file has its one reader. An index is signed
   under the key's name in the tree (`trust::KEY`), which the signer
   uses as the reader does.
2. **Its machines trust its key alone** (D-20261225-0931-2). A program
   built from the tree takes an index signed by the key of its tree's
   file and refuses any other: an own atomos's programs take none of
   atomos's releases, and atomos's take none of its. No second code path,
   no mark and no copy of atomos's results is needed for that, and none is
   made.
3. **The name.** The name file holds `os-release(5)`'s characters of
   `ID=` alone -- `a` to `z`, `0` to `9`, `.`, `_` and `-` -- and at least
   one; a file that holds another stops the build, naming the file and the
   character. Where the name is not `atomos`, the system's pretty name is
   `atomos (<name>) <version>`, so that the name atomos stands only beside
   an own name -- the owner's ob-3 as recommended, whose example puts
   atomos first ("atomos (line example)"; the coordinator, 2026-12-30
   16:20, over the brief's other order) -- and its `os-release` names no
   address of the project's (`HOME_URL=`, `BUG_REPORT_URL=`): a reading of
   D-20261230-0055-2's "no support", the coordinator's (2026-12-30 16:20;
   point 5).
   That ob-3 binds a maker who keeps the name `atomos` with a key of
   their own when they release is the maker's duty: the code cannot hold
   it, and does not try.
4. **Compiled by its maker's release run.** Nothing atomos brings is
   compiled at the person's place; a release builds everything
   (D-20261223-0237). An own atomos is compiled by its maker's release
   run, and the machine that runs it is that atomos's release machine
   (the study's ob-1 (a), which the owner took on 2026-12-30). A changed
   kernel trusts its maker's module certificate, made by the maker's
   signer for each kernel release before the build (0300 point 7;
   03-kernelreleasekey); a build never gets a key (D-20261230-0055-4),
   and that signer signs through the engine's one signing interface
   (D-20261230-0244).
5. **No support.** The project gives no support for an own atomos
   (D-20261230-0055-2): its defects are its maker's, and the project's
   address is for atomos's.
6. **A plane takes only images of its own atomos version**
   (D-20261225-0931-2; D-20261229-2100-3, its admission service renewed
   first). Images of a managed project are built in its plane; only when
   the plane cannot build, an administrator builds the project's signed
   version with the plane's own atomos version and hands it to the plane,
   which checks the signature and rolls it out in its own order, never
   past it (D-20261229-1913). The plane refuses an image whose atomos
   version is not its own, naming both versions and that way. A project
   without a plane publishes with `atomos publish`. The order of a
   plane's own machines on an update is D-20261229-2100-2's.

## Alternatives

- **The study's line machinery** (ownbuild, 2026-12-28): a line file
  with its identity, origin and chain of keys compiled into every program;
  a changed line's release taking its upstream's results by digest,
  building only what differs and mirroring the rest; "changed, not
  signed" marks in the build record, `os-release`, the boot menu, the
  machine's report and the overview; the plane's line rules. About
  seventeen work-days. Not taken: with the two files deciding, an own
  atomos's programs already trust its key alone, and the owner's cost
  clause (D-20261230-0055-2) came after the study. What it leaves out --
  results taken from atomos's releases by digest, mirrored copies, marks
  -- is not needed: a maker builds everything their release holds.
- **No own atomos** (the study's ob-1 (b)): against the owner's word.
- **A name without atomos** (the study's ob-3 (b)): would need a mark
  rule to enforce; the owner chose the name beside an own name.

## Consequences

- An own atomos is two files and the project's own commands; the project
  keeps no code for it, and its tests are the project's.
- A stolen maker's key reaches only that maker's machines.
- Goldens and claims that write atomos's name are blessed anew by a maker
  who changes it (`ATOMOS_BLESS=1`), as every generated file is.
- The licence grants no right to the name: Apache-2.0 §6 (D-20261223-0532
  keeps atomos Apache-2.0); the name rule is a rule of the project's,
  said here and in [the releases](../releases.md#building-your-own-atomos).
- Where a machine fetches its release index is not decided here (roadmap
  M2.24): an own atomos's machines are to fetch their maker's, and the
  block that compiles the address in says how a maker sets it.
- Reversing it removes the two readers' files and puts the key and the
  name back into the code.
