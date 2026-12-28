# 0432 -- atomos's own formats each have one owner on the format table

**Date:** 2026-12-28 · **Status:** proposed 2026-12-28 by the ownformats1
block (coretech-r3 strand A, A-7 to A-13; slice 1 of 2 by the
coordinator's ruling of 2026-12-26), for the coordinator's review; the
04-ownformats2 block adds the machine's own state to it ·
**Paragraphs:** CONTRIBUTING §4 (C-FORMATS-1, C-FORMATS-2), §7 (every
parser boundary) · roadmap M0.561 ·
[0012](0012-the-vault-format.md), [0032](0032-networkmanager-asks-the-keyring.md),
[0054](0054-zfs-the-one-filesystem.md), [0097](0097-the-velocity-brake.md),
[0307](0307-atomos-ledger-the-one-log-engine.md) · D-20261226-2153 (each core technology
exists once) · [0279](0279-the-rules-and-checks-of-the-test-strategy.md)

## Context

C-FORMATS-1 gives every data format atomos reads or writes one owner, and
says that for a format of atomos's own code "the table says whose the
format is": nothing can refuse a second reader written by hand, so review
finds it, and review can only find a second reader of a format whose owner
the table names (decision 0279 §2). C-FORMATS-2 holds every format the
owner reads to a fuzz target that reads it through the owner.

Until this decision `ci/formats.tsv` named, of atomos's own record
formats, the vault alone, though about a hundred are written and read
(coretech-r3 strand A's inventory). A format not on the table is one whose
second reader review cannot see, and a reader without a fuzz target meets
hostile bytes unproven. Four of them were written or read twice: the
build record's head by six partial readers beside its typed reader, the
administrators list by a copy of its writer and a third spelling in the
brake's declaration, the updater's settings and the memory share by hand
`format!`s outside their readers' crates, and the secret table's writer
and reader in two crates. The test daemon's lines were written by hand in
the daemon and read by hand in `atomos test`, each side its own idea of
the line.

## Decision

1. **Every format of atomos's own code that is read where data from
   outside the machine reaches it** -- a network peer, a medium or image
   another machine built, a file a person hands in, another machine's
   output, a project shared through its repository -- is a row of
   `ci/formats.tsv`: its owner, the crate whose code reads and writes it;
   its access; `-` for its libraries; its fuzz targets; and the decision
   that gives the owner, this one where no other does. The machine's own
   state follows in the same way (04-ownformats2), and every own format
   that gains a file or a wire takes its row in the block that makes it.
2. **One writer beside one reader, one path.** A format's writer stands in
   its owner beside its reader and holds what it writes to that reader;
   every other crate calls it. A file's path is defined once, in its
   owner, and every other crate names the owner's constant:
   - an administrator: atomos-vault's `Administrator::line` and
     `Administrator::read_line`, the one spelling of the four fields, which
     the image's list (`atomos_update::administrators::written` and
     `read`), the brake's declaration and an update's manifest all carry --
     in atomos-vault, the crate of `Administrator` both depend on, since
     atomos-update depends on atomos-brake, which so cannot call it;
   - the updater's settings: `atomos_update::settings::Settings::written`,
     its path `settings::FILE` alone (atomos-config's copy gone);
   - the secret table: its writer, reader and path in atomos-settings'
     `secrets` module, which the keyring reads through: atomos-settings
     depends on nothing of the keyring (`ci/dependency-direction.tsv`);
   - the memory share: `atomos_hardware::memory::Share::written` for the
     pool's ARC and the connection table, both paths
     `atomos_hardware::memory`'s.
3. **The build record is read once.** The partial readers of
   `atomos_engine::manifest` -- each a walk of its own over the whole
   record -- give way to one typed read of the record's head beside
   `Recorded::read`, held to the same form, which every caller and the
   fuzz target `read_build_record` read through.
4. **The test daemon's lines are one typed wire format of
   atomos-test-world**: every line the daemon says -- its answers, its
   rounds and summary, its command replies, the frames of its reports --
   one kind each beside `answer::Answer`, each with one `written` and one
   `read`, every free-text field through the one escape, and
   `read_answer_line` fuzzing the whole enum. The rows of the reports a
   frame says are tables of their own (05-tsvkinded2).
5. **Every new reader has a fuzz target** that refuses or reads, never
   panics, and reads back equal what its owner's writer wrote of what it
   read: `read_update_settings`, `read_memory_share`, `read_ca_root`,
   `read_test_networks`, `read_test_wires`, `read_test_breakers`,
   `read_scan_report`, `read_effect_times` and `read_hardware_trend`.

## Consequences

- C-FORMATS-1 and C-FORMATS-2 hold every row in stage 1's `lint`: a row's
  owner is a crate of the workspace, and every target it names a `[[bin]]`
  of the fuzz project whose source names the owner's crate.
- A second reader written by hand beside an owner on the table is a
  review's finding with the row to point at.
- The bytes the image carries do not change: each moved writer writes what
  the copy wrote, which the modules' golden files hold.
- The test daemon's lines change where a free-text field could hold a tab
  or a line break, with the daemon and its readers in one step (decision
  0082: nothing reads the old form): the reason after `TESTD nothing`
  follows a tab, not a space; the radios' line is `TESTD access-point
  <network> broadcasts` and its fields, no longer `TESTD air`, whose word
  is the reply to `air`; a broken claim's line always says `took=`; and the
  free text of the memory, tracked, rebooting, reply, unreadable, measured,
  early-tasks and network lines, and the fields of the wires file, are
  escaped -- the same bytes wherever the text holds no backslash, tab,
  carriage return or line feed.

## Alternatives

- **A scan for hand-written readers**: the kind of check decision 0279 §2
  rejects; the table names the owner, review finds the copy.
- **Rows for every own format at once**: the machine's own state is
  04-ownformats2's, so that the formats a hostile input reaches first are
  owned and fuzzed first (the coordinator's ruling of 2026-12-26).
- **The test daemon's lines as a table of atomos-tsv's kinded form**:
  they are a protocol between two programs of ours, each line one of a
  closed set of kinds, not rows of one declared table.
