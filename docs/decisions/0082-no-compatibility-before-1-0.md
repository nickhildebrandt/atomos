# 0082 -- No compatibility before 1.0

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-452), to be asked again at 1.0; in the owner's register D-20260923-0320 (the owner, 2026-09-23 03:20: the networks and firewall schema may be thrown away whole) · **Amended by:** Q-535 (2026-12-23: no
version or format number in any format of our own);
[0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
(2026-12-27: the release notes' "what changed" from the interface
ledger, recorded before 1.0 and binding from 1.0) · **Supersedes:** the automatic
translation of former spellings in Q-331 and Q-337 (the rulebook's "Former
spellings"), and the `atomos migrate` of the configuration-language audit's
migration plan · **Amends:** CONTRIBUTING §13a, the
[API standard](../api/standard.md#versioning-and-compatibility)'s
compatibility rules (binding from 1.0), roadmap M5.20 · **Paragraphs:**
§5c, §13a

## Context

atomos is 0.x and runs in no production before 1.0. Still, the build phase
kept paying for compatibility: former spellings of the configuration read,
warned of and translated (Q-331, Q-337), a migration command proposed to
rewrite projects, repairs of state that older images left on machines
proposed by reviewers, and an API diff against the last release. Each is
work for nobody, and each leaves code that a later round has to find and
remove (§5c). The owner stressed it as "very, very, very important": we can
always break everything.

## Decision

**Until 1.0, atomos keeps no compatibility of any kind with anything it was
before.**

- **No migration**: no `atomos migrate`, no step that rewrites a project,
  a vault, a settings file or a pool's state into a newer form.
- **No versioning** of schemas, the configuration language, APIs, formats
  or programs for compatibility's sake (§13a's "our files carry no
  version" stays; the API's compatibility rules bind from 1.0's release).
- **No former spellings**: a renamed or removed field, value or command is
  gone. A key the language does not have is refused at its line with a
  clear error naming it; nothing is translated and nothing warned of as
  former.
- **No repair of state left by older images**: a machine made by an
  earlier 0.x is installed again.
- **Reviews**: a finding of the kind "machines made before this fix are
  never repaired" or "existing projects break" is answered "not before
  1.0", and nothing is built for it.

Existing compatibility code is dead code by this decision and is removed
(§5c): the former-spelling readers and their warning, with the roadmap's
language block (M3.49).

**From 1.0 on** the owner is asked again; CONTRIBUTING §13a's reader's
contract and roadmap M16's migration framework are the starting point.

## Alternatives

- **Translate former spellings until 1.0, then remove them** (the audit's
  plan): every rename pays twice, for a reader nobody needs.
- **Compatibility from the first public release** (0.1 on): the releases
  before 1.0 are for trying atomos out; they carry no promise.

## Consequences

- A rename is one change, in the schema, the docs and the examples, with
  no second path beside it; the language can be redesigned freely (Q-331's
  redesign stays allowed, without translation).
- A user of a 0.x release rewrites their project and reinstalls their
  machines when atomos changes; the release notes say what changed.
- The readers' compatibility, the API diff and M16 start at 1.0 with
  nothing behind them, which keeps them simple.

## Carried out 2026-12-20

A sweep of the whole repository -- crates, CI, the brain and the
manual -- for migrations, versions with more than one accepted value,
former spellings, repairs of what older images left, deprecated aliases
and shims in atomos's own formats. Removed:

- **The passphrase vault's move** (decision 0057, Q-350): `atomos vault
  move`, `project::Vault::migrated`, and `atomos admin init` taking such a
  vault over. A vault of that form beside a project is opened by no
  command, and no first administrator takes it.
- **The XChaCha20-Poly1305 read** (Q-236): `Vault::converted`,
  `seal::unseal_before_q236` and the `chacha20poly1305` dependency. A vault
  sealed so is refused by the size of its wrapped key, before any
  passphrase is tried, never taken for a wrong one. EX-7 is Git's SHA-1
  object names alone.
- **A project's vault without its anchor**: refused where it is opened,
  and the `vault-unanchored` warning gone. An escrow keeps none, as it
  never did.
- **The machine ID's earlier name on the ESP**, `EFI/atomos/machine-id`,
  which PID 1 moved.
- **The lock list's `base` line** (Q-375): `lock::translated`, its own
  refusal and `atomos lock update`'s reading of it; a build's record
  naming a base image, told apart before the check of its `atomos`.
- **Optional parts of an image**: the dm-verity parity, the drop-in for
  emergency and rescue mode on trial, the `.breaks` section of a UKI a
  test image is made from, and a members list's line without its
  transport -- each required now, as every image atomos builds carries it.
- **A build's record without its `commit`** said as one older than
  decision 0068: it names no commit, and is refused as that.
- **Numeric account ids** said as taken as they are, in the files module's
  page, a remedy and a check that passed them on: the schema refuses every
  one (Q-337).
- **`ci/run-all.sh --tier merge`**, the release tier's former name.
- **`atomos lock update` on a list it cannot read**: refused as any
  command refuses it, saying to move the file away.
- **Texts that told of a former atomos** where the code keeps a present
  case: the update's unproven version (`Unproven::Absent`, which a
  manifest taken away before the first boot was marked good still
  reaches), the bill of materials without its source packages, a UKI
  without a section, `atomos admin recovery-key` for a project with none
  -- the schema lets a project have none.

Kept, and why:

- **Refusals that name what was removed**: the configuration's removed
  keys (`schema/removed.rs`), `target: network_boot`, acknowledgements of
  warnings no longer raised, `address: pppoe` and `tests/it/spellings.rs`.
  They read nothing and translate nothing; each refuses at its line with
  the reason, the form CONTRIBUTING's configuration principles ask for.
- **What another's format fixes**: Git's SHA-1, ZFS's
  `mountpoint=legacy`, Debian's formats, Argon2's parameters in the
  vault's header, cargo 1.99's build layout that `ci/build-sweep.py`
  sweeps, upstream's own spellings in the desktop's ports.
- **The update's rules for 1.0** (the N/N-1 rule, roadmap M16) and the
  API standard's deprecation rules, which bind from 1.0.
- **Version lines with one accepted value** in atomos's own formats,
  until Q-535 was answered: gone since 2026-12-23 (the amendment below).
- **The vault's known answers**: the files the vault at `f5fd66de` wrote,
  in the format written today, pinning every key it derives
  (`atomos-vault/tests/fixtures/known/`, with an anchored project vault
  beside them). They read nothing of an atomos before: a vector the code
  under test does not write again is what holds a derivation fixed.
- **Every refusal of a former form says so**: a vault sealed under a
  passphrase where a project's vault is, a master key wrapped in another
  size, a record with a field no record has, an image without a section
  every image carries -- each names this decision and what to do, never
  "damaged".

## Amended 2026-12-23: no version or format number in our formats (Q-535)

The owner's decision of 2026-12-23, 08:09 (D-20261223-0809, Q-535 option
(a)): "One rule for version numbers: until 1.0 no file format of ours
carries a format number anywhere". A format's first line, or its magic, names the format
alone, and its reader takes exactly that and refuses anything else at line
1 by the format's name -- never a translation of the numbered form. Carried
out for the `--json` envelope by findingsmodel (`{result, findings}`) and
for the rest by formatnumbers (roadmap M3.243):

- **First lines:** the velocity brake's ledger (`atomos-brake-ledger`) and
  approvals (`atomos-brake-approval`, its signatures' namespace), a
  machine's report (`atomos-report`), a build's composition
  (`atomos-composition`) and the canonical graph inside it
  (`atomos-graph`), the notification store (`atomos-notifications`) and
  `atomos edit`'s crash journal (`atomos-edit-journal`).
- **Magics:** the cache's entries (`atomos-cache`, was `atomosC1`), the
  engine's layers (`atomos-layer`, was `atomosL3`) and the Sound Recorder's
  waveform cache, whose version byte after `atomos-waveform` is gone.
- **Members:** the Text Editor's `session.json` has no `version`, and the
  network manager's model kept across a restart no program version.

What a machine kept in an older form is refused as no such file, with the
consequence each reader already gives one it cannot read: the brake's
ledger begins an epoch, the notification store and the session start
empty, a cache entry or layer is a miss, the waveform is measured anew.

**Stays, as somebody else's or as no format number:** the numbers of
foreign protocols and formats (CONTRIBUTING §13a: D-Bus's protocol, the
portals' `version` properties, Wayland's interface versions, qcow2,
CycloneDX, CTRF, OpenRaster, PulseAudio, SSHSIG, Argon2's, the kernel's
ABIs, ZFS's release, WinZip's AES strength, Cargo.lock's); a release's
version (a date), which is content; the major version in atomos's own
D-Bus interface names (`Notifications1`, `LiveItems1`, `ConsoleHost1`,
decision 0262 after the D-Bus API design guidelines) and the private
Wayland protocol's name (`atomos_shell_v1`, the Wayland protocols'
naming); and the domain-separation labels of signatures and derivations
(`atomos/ledger/v1`, decision 0307; the composite key's derivation
labels), which name a purpose, not a form. **The versioninimage block's:**
an update's manifest's first line `atomos-update 1` and a build's proof's
`atomos-proof 1` -- that block rewrites the manifest and takes both
numbers with it (the coordinator, 2026-12-24).

## Amended 2026-12-27 by [decision 0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)

The consequence "the release notes say what changed" gets its source:
one interface ledger records, for each release, every promise atomos
makes -- the configuration's keys, the command tree, the settings'
definitions, our stored formats, the protocols' messages, the module
interface and the API surface -- and one check compares a build with the
release before it, classing each difference as compatible, deprecating
or removing (0412 point 8). The notes' "what changed" is that
difference. **Before 1.0 the ledger is recorded and compared and refuses
nothing**: this decision stands, and a removed spelling is still refused
at its line, never translated. From 1.0 the comparison refuses a removal
that no release warned of (Q-583's N and N-1). What a maintainer does at
a change of a promise is [the interfaces' runbook](../upkeep/interfaces.md);
the ledger is built by the block interfaceledger.
