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

## Amendment of 2026-12-28: the machine's own state (04-ownformats2, roadmap M0.573)

Item 1's second sentence is carried out. Every format of atomos's own code
that only the machine's own programs write and read -- its state under
`/var` and `/run`, a person's state and caches, its local sockets -- is a
row of `ci/formats.tsv` in the same way: its owner, the crate that reads
and writes it, and the fuzz targets that read it through that owner. Such
a reader meets bytes a crash cut short, a full disk truncated or another
local process left as surely as one of outside data meets a peer's: a file
is untrusted input (rules R18.2).

1. **Eleven readers lifted beside their writers**, each a pure function of
   its owner that the old call site calls, each fuzzed by a target of its
   own that reads, or refuses, and writes back what it read: the keyring's
   keep request and its answer (`keep::Request`, `keep::Answer`;
   `read_keep_request`), the cache entry's header -- one reader where four
   pieces of code read it -- and a lease's lines (`atomos_cache::header`,
   `lease::read`; `read_cache_entry_header`, `read_cache_lease`), the
   store's seal (`open_store_entry`), the sandbox's staged record and its
   manifest of owners on one length-prefixed reader of fields
   (`read_sandbox_staged`, `read_sandbox_ownership`), the Archive
   Manager's register mark (`register::mark_folders`, which refuses no
   mark and so is named for what it answers: `list_register_mark`), the
   remembered power profile
   (`profile::read`; `read_power_profile`), hotplug's kept lock and its
   presence latch (`service::Kept`, `presence::Entry`; `read_hotplug_lock`,
   `read_presence_latch`) and the CI's recording of cargo's runner with
   the arguments a step handed (`Recording`, `Handed`;
   `read_runner_recording`) -- whose second reader, the verdict's of the
   programs started, reads through the recording's own lines now. Three
   more found on the base take the same: the updater's publication lock's
   holder (`receive::Holder`; `read_publication_holder`), systemd's name
   for a connection that asks the keyring for a credential (`give::Asked`;
   `read_credential_request`) and the test daemon's record of what a start
   wrote, moved into its library (`start_written`; `read_start_written`).
2. **What a reader of the machine's state reads is only what its writer
   wrote whole.** A line or an entry counts where its end is there -- a
   lease's line its line feed, a register mark's entry its closing NUL, a
   recording's line its line feed --, so a file cut short reads as what its
   whole lines say and never as another value; a format whose writer
   writes one form reads that form alone, so that what reads is written
   back as the very bytes (the power profile's word and line feed, the
   sandbox's manifest with a mode told by 0 or 1 and an untold mode 0, its
   attributes in order).
3. **A bound is one past the longest form.** The keyring reads one byte
   past the longest request -- a name no longer than the vault's one bound
   on a name (`atomos_vault::LONGEST_NAME`, taken from the vault, never a
   second bound beside it), a line feed and the most an entry may be --,
   so that a request past it is refused as one at the socket, before the
   table is asked; and a count of fields is held
   to the bytes left before anything is read by it.
4. **The command timeline is two rows by this decision:** atomos-output
   writes it where `ATOMOS_TIMINGS` names a file, and atomos-ci reads it
   for `cargo xtask bench`. The product's program carries no reader of its
   own timeline; the reader is a tool's, which no program links. The rows
   are named as the table names every such pair, the reader's bare and the
   writer's `written`: `the command timeline` and `the command timeline
   written`.
5. **Where the safe reading is the refusal, the refusal is taken:** a
   presence latch's entry that is neither `1` nor `0` makes the latch
   unreadable, so that the person's session counts as locked until its
   lock is shown and taken away, where it read as unlocked before; a
   device kept at the lock with its interfaces out of their order or twice
   makes the kept lock unreadable, so that what it held is held while the
   lock lasts. A device kept is still matched by all it is, never by the
   name of its place (decision 0310).
6. **Rows for formats already fuzzed**: every own format of the machine's
   state that had its reader and target but no row is one now, with its
   owner's decision -- the cache's roots, a step's layer, the brake's
   clock, the secret store, a kept TPM key, the TPM's floor, the time
   service's records, the desktop's kept state (the search's index, the
   Text Editor's session, the forecasts, the network profiles and model,
   the notifications, the Calculator's windows, the starred files, the
   Document Scanner's drafts, the waveforms, the location's offset, the
   scanners' keys), the feeds' resolved addresses, the metrics record, the
   ingress port, the password attempts, the hardware's parts and
   inventory, the machine's standing in its cluster, the wake broker's
   request, and the CI's history and results.

Not here: the formats 04-ownformats1 rows already (the journal shipper's
cursor, the device signer's requests, the threat feeds' settings and kept
feeds, the continuous jobs' tables), a network feed as the fetcher keeps it
(Spamhaus's list, outside data: 04-ownformats1's), the project store's tree
encoding (train D, not yet on this block's base), and the formats with a
reader but no file yet (the permission service's tables, M22.174).
