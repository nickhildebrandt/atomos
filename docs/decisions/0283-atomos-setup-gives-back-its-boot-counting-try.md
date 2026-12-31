# 0283 -- atomos Setup gives back its boot-counting try

**Date:** 2026-12-22 · **Status:** superseded; amended before, accepted
2026-12-22: that Setup's start counts against no version on trial is the
owner's (storage design §9.2, Q-370 as amended, the night of 2026-12-18);
the state machine, the rule that gives the try back from the name alone and
where it runs the builder's, within it; superseded by the brief setupentry
of 2026-12-28, laid on develop's line 2026-12-30 (setupentrylay), the
owner's aim kept: Setup's start counts no try because it is no longer an
entry of the counted file · **Superseded by:** the coordinator's brief
setupentry (2026-12-28, roadmap M8.32 as amended: atomos Setup reached by
an uncounted Type #1 entry of its own,
`loader/entries/atomos_<version>-setup.conf`, beside the system's counted
`atomos_<version>+3-0.conf`, both starting the version's one UKI under
`EFI/ATOMOS/`; nothing is given back, `setup_try` and `Count::given_back`
are deleted, and the shared name `+0-3` is read as nothing but
systemd-boot reads it) · **Amends:**
[0260](0260-atomos-setup-the-uki-s-second-profile.md) (its consequence
"Setup started while a version is on trial takes its tries", closed),
[0067](0067-atomos-writes-its-own-updates.md) (the count of a version's
UKI read and written in one place) · **Paragraphs:** §5a, §7 · roadmap
M8.32 · **Amended by:** roadmap M9.84 (2026-12-27: `fallback` and
`FALLBACK_TRIES` gone with the writer's rename, decision 0067 as amended
that day)

> **Amended 2026-12-27** (roadmap M9.84, decision 0067 as amended that
> day): the update renames the version that runs no more, so `fallback`
> (`+1`) and `FALLBACK_TRIES` are gone from `boot_count`; `+0-D` gives one
> try back where `D` is `TRIES` alone. M8.24's refusal of `atomos machine
> setup` is then that the running version's UKI counts its boots, read by
> `boot_count`.

*Superseded (the brief setupentry of 2026-12-28, laid 2026-12-30): nothing
below nor in the amendment above is in force. Setup's start no longer
renames anything, as its entry counts nothing; the state machine of the
count stays, reading the system entry's `.conf` name, without its
give-back (decision
[0260's amendment of that day](0260-atomos-setup-the-uki-s-second-profile.md#amendment-2026-12-28-setup-reached-by-an-entry-of-its-own)).*

## Context

Both profiles of a version's UKI are entries of one file (decision 0260),
and systemd-boot's automatic boot assessment counts a version's tries in
that file's name: `atomos_<version>+<left>-<done>.efi`. Every start of an
entry of a counted file renames it -- one try fewer, one more done -- and
sets `LoaderBootCountPath` to the new name; `systemd-bless-boot good`
takes the count off once `boot-complete.target` is reached. atomos Setup's
target is `sysinit.target` alone (decision 0260), so Setup never reaches
`boot-complete.target`, and is never marked good. A version on trial (an
update's `+3-0`) started as Setup three times reached `+0-3` with no boot of
its own failed, and systemd-boot fell back to the version before.

Read in systemd 257.13's sources (`src/boot/boot.c`,
`boot_entry_parse_tries` and `boot_entry_bump_counters`;
`src/bless-boot/bless-boot.c`, `make_good` and `make_bad`): the count is
read after the name's last `+`, two decimal numbers of at least one digit
and at most `INT_MAX`, `-<done>` optional, then exactly the ending in any
case, and any other name counts nothing; a start writes `+max(L-1,0)-(D+1)`,
the done count always written, also from `+0`; `bad` writes `+0-D`, or `+0`
where `D` is nought. The entry's ID loses its counter and, with it, a
profile's `@<ID>` (decision 0260's finding), so a counted file's Setup entry
cannot be named by `LoaderEntryOneShot`: it is reached at the menu only.

## Decision

1. **The count is a state machine of one crate's**,
   `atomos_boot_disk::esp::boot_count`, the lowest crate every party reaches
   (§5): `read` of a UKI's file name exactly as systemd-boot 257 reads it,
   and `Count`'s transitions, each the rename its party makes --
   `new_version` (`+3-0`) and `fallback` (`+1`) as the update writes them,
   `started` as systemd-boot, `failed` as `systemd-bless-boot bad`, the
   count taken off (`Named::with(None)`) as `good`, and `given_back` as
   Setup. `TRIES` and `FALLBACK_TRIES` move there from `atomos-update`.
   Every reader of a count reads it there: `atomos-init`'s version of the
   entry started and its repair of a cut rename, the disk reader of
   `atomos test`, and the update writer, whose ad-hoc `contains('+')`,
   `contains('-')` and `contains("+0-")` tests it replaces.
2. **Setup gives the try back at its start, in `atomos-init`**, before
   systemd: told by the kernel's line (`boot::Options::setup`), it reads
   `LoaderBootCountPath`, works out the name before systemd-boot's start
   and renames the file back on the ESP it started from, mounted at `/efi`,
   through the kernel's FAT driver as `systemd-bless-boot` and the update
   rename it, and syncs the directory. Setup's boot is not on trial
   either: no trial's drop-ins are laid over its units (by
   `atomos-trial-generator` since 2026-12-23, decision 0067's amendment
   of that day), and a
   Setup start it cannot finish stops where a person sees why, rather than
   start the machine again into the version's next try
   (`boot::asks_for_setup`, read as `atomos.rescue` is, before the line is
   held). *(Amended 2026-12-24, D-20261224-1352: the boot image carries no
   rescue shell any more and `atomos.rescue` is gone; `asks_for_setup` is
   read on its own, and a Setup start that stops names an installation
   medium as the next step.)* The variable is read by the one reader the ESP's repair and
   `atomos-update trial` read it by too, `atomos_boot_disk::slot::counted_file`,
   as systemd's own programs read it (`efi_get_variable_path`): each `\` a
   `/`, the name what follows the last, the directory what goes before it.
   Only a file in `/EFI/Linux` is given back.
3. **The give-back is the inverse of systemd-boot's start, from the name
   alone**, as nothing records what the name was before it: with tries
   left after the start, `+L-D` was `+(L+1)-(D-1)`. With none left, the
   start took the version's last try or found it with none; a version
   given `B` tries reaches `+0-B` exactly at its last, so `+0-D` gives one
   try back where `D` is a number of tries atomos gives (`TRIES`,
   `FALLBACK_TRIES`), and otherwise takes back the done count alone. A count
   restored to nought done is spelled as atomos writes it.
4. **On the ESP the machine started from alone.** systemd-boot renames the
   file it started, and the copies of the other boot disks follow a count
   only as the running system mirrors it before `boot-complete.target`
   (storage design §3.3, item 5; roadmap M7.33), which Setup never reaches:
   no other copy ever holds Setup's start, and the next mirroring carries
   the count given back.

## Alternatives

- **Recording the name before the start**, on the ESP or in a variable of
  atomos's own, at every counted boot: a write at every start for the one
  state the name leaves ambiguous, and a record that is stale the moment
  anything else renames the file.
- **No give-back where no try is left**: exact for a version that had none,
  but the last try of every version on trial is then lost to a Setup start
  -- the case this row exists for, at its sharpest.
- **A unit in `atomos-setup.target`**: a second program on the ESP and a
  window in which Setup runs with the version counted; `atomos-init`
  already holds the line, the variable and the ESP, and acts before
  systemd.
- **Through atomos's own FAT editor before the ESP is mounted**, as the
  repair of a cut rename is: its rename takes eight-and-three names alone,
  and a long name's in-place rewrite is atomic only where every changed
  character lies in one directory entry; the kernel's rename, cut short,
  leaves two names that the next start's repair makes one, keeping the one
  with fewer tries -- a give-back cut short is one not made. That next
  start counts nothing: systemd-boot starts the name with more tries,
  cannot rename it to the other, which is there, and sets no
  `LoaderBootCountPath`, so the boot is not on trial and a hang of it
  waits for a person. A cut rename of systemd-boot's own or of
  `systemd-bless-boot`'s leaves the same; it is said here, not new.
- **One spelling of an untried count** (`+1-0` for the fallback): the
  spellings are decision 0061's and 0067's, read across the update's
  tests; the model keeps both and restores each.

## Consequences

- **The one name two states share is `+0-3`**: a new version's last try,
  or the fallback, out of its one try, started twice more. Read as the
  first, the second is given one try -- the version that ran well before
  the update, whose next start decides as its fallback boot did. So does a
  version `systemd-bless-boot bad` marked at its second start (`+0-2`),
  which atomos never runs, started once more. No give-back ever leaves
  more tries than a version had, or one.
- **`atomos machine setup` is refused while the running version counts**
  (storage design §9.2), and has to be: `LoaderEntryOneShot` cannot name
  the Setup entry of any counted file -- `+1` and `+3-0` too, as
  systemd-boot takes the count out of every counted entry's ID. The
  command is roadmap M8.24's, not built; its refusal is that the running
  version's UKI counts at all, `!atomos_update::esp::Esp::counts_none`, not
  `Esp::on_trial` (a start counted since the count was written): the
  version a new one falls back to, `+1`, is not on trial and still counts.
  *(2026-12-27, M9.84: `+1` and `Esp::counts_none` are gone with the
  writer's rename; the refusal reads the running version's count by
  `boot_count`, above.)*
- **A counted file's system entry is ranked before its Setup's** on
  systemd-boot 257.13: the QEMU test starts the version on trial by
  default, as the system, every time.
- A try not given back is said as a warning and never stops Setup, and
  the warning says what became of the try: kept -- the version on trial
  has one fewer, as it had before this -- where the start renamed the file
  and the init could not rename it back (the ESP not mounted, the name
  already there); not known where the variable does not read; none where
  the variable names a count no start leaves, a file that is no UKI or one
  outside `/EFI/Linux`. A systemd-boot that names its file with another
  ending than `.efi` is read too, and its rename written `.efi`, as
  systemd-boot writes it (`Named::started`).
- **A Setup start that stops before the ESP is mounted keeps its try**:
  the give-back needs the ESP, mounted after the root and its overlay, so
  a start that fails at either gives nothing back. It stops where the
  person who chose Setup sees why, as decision 2 says, and the init's
  failure path says, after why, that the try stays counted, naming the
  file -- the version on trial has one try fewer when the system starts
  next. Giving the try back before the root, through atomos's own FAT
  editor, is the alternative refused above.
- **Nothing of Setup may pull `basic.target`**, nor `boot-complete.target`.
  `LoaderBootCountPath` stays set for the whole boot -- it is systemd-boot's
  volatile record of the start, not of the file's name now -- so
  `systemd-bless-boot-generator` wants `systemd-bless-boot.service` under
  `basic.target` at Setup's start as at any counted one. Setup's target is
  `sysinit.target` alone (decision 0260), so the service is never started;
  a unit of Setup's that pulled `basic.target` would start it, and it would
  run `good` on the name the init renamed away -- failing in Setup, or
  racing the rename were the give-back ever moved into a unit. The QEMU
  test stands in for systemd and does not show this; an acceptance test on
  a real image does (Tests).

## Tests

- `atomos_boot_disk::esp::boot_count`: unit tests of every transition, systemd's
  own series from its comment, the spellings, and every name a counter is
  refused in; property tests (`crates/atomos-init/tests/boot_count.rs`)
  holding `read` to a transliteration of systemd-boot's C as the oracle,
  `started` to its rename, the give-back to the exact inverse on every
  state atomos writes and systemd-boot's starts reach (the shared name
  apart, held to one try), repeated Setup starts to a fixed point, and any
  count to never more tries than before, or one; the fuzz target
  `read_boot_count`.
- `atomos-init`'s `setup_try`: the rename, a name already there left alone,
  a path outside `/EFI/Linux` -- a `/` in the variable a directory more, as
  `slot::counted_file` reads it for the ESP's repair too -- and every
  message, the kept try's of a start stopped before the give-back among
  them, by unit tests over a directory standing for `/efi`;
  `boot::asks_for_setup` by property; a variable that does not read said by
  its own name (`machine_id::read_variable`).
- QEMU (`crates/atomos-testkit/tests/qemu/setup_try.rs`):
  `setup_started_while_a_version_is_on_trial_gives_back_its_try_and_the_version_is_blessed`
  -- one UKI of the build's `signed_for` on OVMF under Secure Boot with
  Debian 13's systemd-boot: put on trial (`+3-0`), its first try
  (`+2-1`, the system by default), atomos Setup chosen at the menu (counted
  `+1-2`, given back to `+2-1` by the shipped init, which says so, and no
  trial's drop-in laid where the first try had one), its second try
  (`+1-2`, not `+0-3`) marked good, a start that counts nothing, and,
  put on trial again with the system's slot taken away, Setup chosen once
  more: its start stops before the ESP is mounted, and the init says the
  try stays counted (`+2-1`). The system the shipped init hands over to
  is a probe, standing in for systemd: what the test shows is systemd-
  boot's count and the init's give-back. The probe stands in for
  `systemd-bless-boot` too, marking the version good with the rename
  `good` makes, and for the update that puts a version on trial.
- Left (roadmap M8.32): an acceptance test on a real image, beside
  `atomos-cli/tests/acceptance/slots.rs`, which boots real images with
  `systemd-bless-boot`: an update on trial, Setup chosen at the menu,
  `systemd-bless-boot.service` asserted inactive and the version's UKI
  given back, then the system started and blessed by the real
  `systemd-bless-boot`.
