# 0100 -- No implicit choices: absence means nothing, never something

**Date:** 2026-12-17 · **Status:** amended; accepted (the owner's decision
by voice, 2026-12-17, Q-518; its two readings below the coordinator's, which
the owner may overrule) · **Amends:**
[0098](0098-versions-pushed-without-a-management-server.md)'s derived
`updates.reachable_from`, Q-496's free feeds and the ZFS research's `arc:`
(Q-507) · its `outputs` of a `vm` gone with the field, by
[0141](0141-a-virtual-machine-s-disk-is-the-installer-s.md) · rulebook
rewritten (M3.53); the reader, its contract and every example to follow
(M3.54-M3.57) · **Paragraphs:** §6a, §11b, §11c · **Amended by:**
[0141](0141-a-virtual-machine-s-disk-is-the-installer-s.md),
[0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(the zone's recommended value);
D-20261230-0009 (the owner, 2026-12-30: no machine has a start PIN) and
D-20261230-0026 (the coordinator, 2026-12-30: no field of physical access)

## Context

The rulebook's "Defaults and absence" was built on one premise: a field
whose answer is safe for most has a default, and absence means that
default. A *choice* was "a setting with a safe answer", *tuning* "atomos's
measured value, never required", and neither was ever refused where it was
absent; the examples wrote no default, and a test held them to it.

So a machine's file said less than what the machine does. Of the 36 kinds
of decision `validate` prints, a share were not consequences of the file
but values filled in for it -- "the 90 days are atomos's own, as
`journal.keep` is not written", "`time.servers` is not written", "the
project's file says nothing of its use, which is taken to be commercial".
A reader of the file could not tell a decision somebody made from one
nobody made.

The owner decided on 2026-12-17:

- **Choices** -- anything with a real alternative -- are written explicitly
  in the YAML. `validate` refuses a missing one and shows the line with the
  recommended value; `init` and the assistant write them, with a comment.
- **Consequences**, where there is no alternative without contradicting
  the file, stay derived.
- Everything stands at least once and at most once, expressed elegantly
  and understandably, with no boilerplate.

The research `explicit-choices-and-assistant.md` (2026-12-17, §1) reviewed
every row of `fields.md` (315), every derivation function of
`atomos_config::decisions` (27), every `*_or_default` reader of the schema
and every constant that stands in for a missing field, against that rule.

## Decision

### Five classes

Two words, choice and consequence, do not classify 180 fields without
either leaving decisions unwritten or filling every file with lines nobody
chose. Three more classes, each from an earlier rule of the owner's, make
the rule applicable:

| Class | The test | Absent | Written |
| --- | --- | --- | --- |
| **Choice** | Two competent operators who know the same facts would rightly write different values, because their purposes differ | Refused where it applies, with the recommended line | Required where it applies, refused where it does not |
| **Fact** | A property of the world atomos cannot know (D4, D5, D8) | Derived and said where it can be; else the conservative assumption where one exists; else refused | States the fact |
| **Standard** | The best answer does not depend on purpose; a norm, an RFC, the cryptography standard or a measurement fixes it | The standard, documented once and placed among the decisions | Only as a deviation, a weakening weighed and acknowledged |
| **Consequence** | Follows from the files; another value would contradict them | Derived, and printed with the line it follows from | Refused |
| **Nothing** | The thing does not happen: off, empty, closed, unnarrowed | Nothing happens | Turns it on |

The tool's own behaviour -- a test's patience, a variable command's --
shapes no machine and stands outside the classes, said wherever it acts.

The rulebook states it in one sentence, **absence means nothing, never
something**, and three rules: a choice is written exactly where it applies
(D7), its applicability itself a consequence; the recommendation is the
old default, moved -- the same ladder chooses it, its context-derived rung
included (D2); and a recommended value never raises a warning (D6). The
refusal is the error `choice-not-written`, never acknowledgeable, every
missing choice at once, each with the line to copy and the command that
writes it.

### The two readings (the coordinator's)

1. **Protections are atomos's standard**, written only when weakened, with
   an acknowledgement. The owner's examples of choices are all policy --
   retention, trust, licence, exposure. `dnssec: true`, `isolation:
   clients`, `encrypted: true` and the connection limits in every file
   would record no decision by anyone: `init` would write them and nobody
   would choose them, against "users never configure anything to make it
   secure" (best by default, 2026-12-16). Read the other way, each such
   field becomes a choice whose recommendation is the protection: about
   eight lines more per machine and two per network.
2. **The tool's own limits are not machine choices.** Read the other way,
   `tests.timeout` and its kin become choices at one line per test.

> **Amended 2026-12-20** (reconciliation R-38; Q-585): **reading 1 is the
> owner's.** Confirmed by voice the night of 2026-12-18: protections are
> the atomos standard, never written in the YAML, and written only as a
> weakening, with an acknowledgement, at the pool or field in the image's
> file; choices stay always explicit -- the owner's deciding reason being
> that written values would freeze old standards when atomos improves
> them. In the standard class: `boot.disks`, `survives`, `encrypted`,
> `cluster_storage.encrypted` (gone with Ceph, 2026-12-18/20) and
> persons' data opened at their login (research `storage-design.md`
> §6.1). **Amended 2026-12-30** (D-20261230-0009, the owner: no machine
> has a start PIN; D-20261230-0026, the coordinator: `physical_access`
> goes whole with it; decision 0080 as amended): `vault.pin` left the
> standard class, and `physical_access`, the fact of the physical-access
> protection in force that this amendment had declared for every image
> and refused where absent, is no field: both are refused at their line,
> naming their decision (roadmap M8.66). **Amended 2026-12-23** (roleout;
> D-20261223-0828, the owner: a kind of machine cannot be known and
> nothing is built on it): "a router" below is a machine that provides a
> network.

### The choices

Sixteen, each with one home (P1) -- no inheritance and no override, a
choice whose home is the project refused in a machine's file:

| Choice | Home | Applies | Recommended |
| --- | --- | --- | --- |
| `target` | machine | always | `installation`; `vm` for a virtual machine |
| `keyboard` | machine | always | the layout of the computer that runs `init` |
| `locale` | machine | always | `C.UTF-8` without a desktop or kiosk, else the computer's |
| `sleep` | machine | where it provides nothing (else a consequence: it never sleeps) | `allowed` |
| `journal.keep` | machine | always | `90d` |
| **`file_cache`** | machine | with a pool | `50%` of the memory left once what the machine runs has its share; M19.21's budget computes it |
| **`holds: state`** | machine, on one pool | with several pools | the first pool, as the reader takes today |
| `updates.reachable_from` | machine | a single machine of a project that admits an administrator, and -- once M9.2 builds it -- has no Management Server | decision 0098's rule. **Amended 2026-12-31** (D-20261231-0202, the coordinator, on the owner's Q-360): on a machine that ends a WireGuard access, the access first among the networks recommended, then the rest in its file's order -- its administrators reach the receiver and the read door through the tunnel, the receiver opened on no network the internet reaches into, and the access asks no plane while the project writes its peers; an access on a network whose DHCP pool hands an address to any device is left out, as every such network is |
| `vault.unlock` | machine | where a vault is carried | none until M8.4 seals to the TPM (D2, rung 5) |
| `networks.wireguard.peers.tunnel`. **Amended 2026-12-31:** `networks.vpn.peers.tunnel` (see the amendment at the end) | project | each peer | `split` |
| `users.shell` | machine | a person's account | `/bin/bash` |
| `sites`, with a `timezone` | project | at least one, always | the computer's zone; `UTC` for a cloud project. **Amended 2026-12-27 by 0413:** `automatic` where it is valid (a desktop session) and the machine provides nothing others depend on; the computer's zone with a desktop session where `automatic` is not valid; the site's zone, with both reasons, for a machine with a desktop session that provides something; `UTC` without a desktop session (see the amendment at the end) |
| **`time.servers`** | project, moved from the machine | where a machine takes time from the internet | PTB's two, Netnod's two, BEV's two, TimeNL's two and Cloudflare's, over NTS (decision 0207, amended 2026-12-25 and 2026-12-31) |
| **`threats`** | project | where a machine resolves upstream or forwards | every free feed, each with its licence as its comment; a keyed feed names its vault entry |
| `backup.every`, `backup.keep` | project | where a pool of the project holds backups | `1d`, `90d`. **Amended 2026-12-31:** `backup.keep` is the project's `retention.backups`, its recommendation unchanged (see the amendment at the end) |

### Facts newly required, and the defects they end

Where a fact was guessed with no conservative guess, it is required -- or
derived where atomos can derive it -- and a written guess no longer stands
in for it:

- **`dns.tls_name` beside `dns.upstream`: a security defect.** Absent
  today, every upstream query goes out in the clear on port 53, with no
  warning -- a default weaker than refusing. The name is derived where
  atomos knows the resolvers (the owner, 2026-12-15: Quad9, Cloudflare,
  DNS4EU and their kin), required otherwise; plain DNS is the deviation
  `tls_name: none`, acknowledged.
- **`bonds.mode`**: LACP was assumed for a fact about the switch; a wrong
  guess leaves a bond that never comes up.
- **`sites.country`**: guessed from the locale -- a person's language, not
  where a radio is -- after the timezone. Derived only where the zone names
  one country (IANA `zone1970.tab`), required otherwise; `00` the
  conservative assumption.
- **`users.service`**: the default today is the account with more rights,
  a person's.
- **`kiosk.display` beside `command`**, and **`outputs` on a `vm`** (the
  disk format its hypervisor takes).

### Removed, and refused written

- **`journal.size`**: a safety bound of the standard (a tenth of the pool),
  not a policy; it could cut `keep` short in silence. The run-time
  analysis warns where the bound would keep fewer days than `keep` says.
- **`dyndns.every`**: protocol etiquette, the standard's five minutes.
- **`use`**: withdrawn by Q-496, and still read today by `fields.md`,
  `Config::usage()` and the `threats` decision -- a stale path.
- **`dns.feeds_key`, `dns.threat_protection`, `firewall.threat_protection`**:
  one list, `threats`, in their place. The feed's kind decides where it
  applies; a keyed feed names its vault entry; a free feed left out, or
  the list emptied, is a weakening the analysis weighs.

Newly refused as consequences: `sleep` on a machine that provides anything
(the office example's `sleep: never` goes), `outputs` on an installation.
Newly refused as the standard written: `dnssec: true`, `isolation:
clients`, `encrypted: true` and their kin.

### What `validate` prints

`atomos_config::decisions` keeps the consequences and where the standard
applies; every variant that said a choice was filled in goes ("the days
are atomos's own", "`time.servers` is not written", "taken to be
commercial", "`updates.reachable_from` names none", "`outputs` is not
written", "on UTC, the project names no site"). Its module comment
becomes "What follows from a configuration".

### Amendments

- **[0098](0098-versions-pushed-without-a-management-server.md)**:
  `updates.reachable_from` is a choice, written where it applies; the
  derivation is its recommendation. The rulebook's one exception to
  "absent, nothing reaches it" goes. Safety never rested on the derivation:
  an exposed network named still warns.
- **Q-496** refined: every free feed is recommended and written by `init`,
  not on unwritten; there is still no `use:` field, and a feed's licence
  is shown when it is added and carried in its comment.
- **The ZFS research's `arc:`** (zfs-tuning §10, adopted by Q-507) is
  `file_cache`: a key names a property, not a program's word (N2), and the
  value is the file cache's share of what is left after the machine's
  budget -- the budget M19.21 computes stays derived.

## Alternatives

- **Keep defaults, and print every one.** What validate did: the file
  still does not say what was decided, and a reader cannot tell a choice
  from an accident. Rejected by the owner's rule.
- **A choice made once in the project, inherited by machines.** Breaks
  "no inheritance, no overrides": a machine's value would live in two files
  under a precedence rule. One home per choice gives "stated once" without
  it, and classes bound the repetition.
- **Every protection written** (reading 1 the other way): boilerplate
  nobody chose, and every file a place to weaken a protection by editing a
  line `init` wrote.
- **A generated file of choices beside the person's** (`nixos-generate-config`'s
  split): the choices away from the person reading the machine's file.
  The assistant's surgical edits make the split unnecessary.

## Consequences

- About four to six lines more per machine file and five per project file;
  one line fewer on a machine that provides a network (`sleep: never`). The examples gain about 34
  lines and lose 3.
- The rulebook's D1, D2, D6 and D7 are rewritten; the kinds `tuning` and
  `settings` retire (a *part* block holds what every machine has);
  `fields.md` becomes generated from one schema registry (M3.59), and
  `ci/field-kinds.py` and the shell walk of the schema go with it.
- The test `no_example_writes_a_default` is inverted: every example writes
  every choice that applies and nothing the standard says (M3.57).
- The contract holds the reader to the classes: no default for a choice,
  the standard read only as its deviation; `Option::unwrap_or` on a field
  of the schema denied by clippy, with the allowed sites listed (M3.56).
- A recommendation that depends on other lines (`updates.reachable_from`
  on the machine's networks) no longer follows them once written: the
  assistant re-asks the choices whose recommendation an edit changed, and
  under `--yes` never changes a written one.
- No migration (Q-452, decision 0082): a file without its choices is
  refused, naming each.
- Reversing it is the old rulebook and `*_or_default` again; nothing
  outside `atomos-config` and the files would change.

> **Amended 2026-12-23** (roadmap M7.51; [decision 0160](0160-three-retention-classes.md)
> as built): `journal.keep` is no machine's choice any more. The journal is
> security evidence, and its days are the project's
> `retention.security_evidence`, a choice whose home is the project, written
> in every project (the owner's answer of 2026-12-22 to evening item 15.3:
> what is global stands in the project). The machine's `journal` block is
> removed and refused at its line.

> **Amended 2026-12-24** (foldp; [decision 0094](0094-one-state-model.md)
> amended the same day): the journal's size is still no field, and atomos
> writes no `SystemMaxUse=`: journald fills a tenth of its filesystem, 4 GiB
> at most, by its own rule (journald.conf(5)), which atomos states and does
> not repeat -- the pool's size is known only once the machine runs, and
> journald reads its configuration as it starts, before the pool. The
> journal's dataset keeps that tenth of the pool and the room of journald's
> writes above it, from one function (`schema::storage::journal_reservation`)
> that the unit setting it, the claim and the least pool read. Both causes
> of the reds were real: a journal at its limit refused its rotation, and a
> journal far from it refused a file made while journald's pages were
> written (0094's figures). The room is sized for the claims' own load on a
> full pool -- a hundredth of the pool, at least 128 MiB, at most 512 MiB.
> Below a pool of about 50 GiB, a full pool with sustained logging at some
> hundred lines a second may lose lines for seconds, and the journal says
> how many. The most, 512 MiB, was proven on a pool of 2 GiB with the room
> set by hand to it (three rounds of the claims with a service logging 200
> lines a second and four processes spinning, QEMU, 2026-12-24), not on a
> pool of 50 GiB. journald takes lines again by itself once the flood ends (the test
> `a_journal_flooded_on_a_full_pool_loses_no_line_in_silence_and_takes_lines_again_by_itself`).

> **Amended 2026-12-25** (landmends, item 3; [decision 0094](0094-one-state-model.md)
> amended the same day): atomos writes `SystemMaxFileSize=16M`, departing
> from journald's own file size -- an eighth of what it keeps, at most
> 128 MiB, which every pool of about 10 GiB and more reaches. It is
> atomos's standard and no field: it follows from the journal's room on a
> full pool, which a rotation of journald's files must fit, and from no
> machine's wish. Measured (QEMU, 2026-12-25, a pool of 12 GiB): at 128 MiB
> one rotation of three journals dirtied 14.30 MB in one transaction group,
> charged 343 MB against the 295 MB the journal had above what journald
> fills, and a file made there was refused 3 times in 8; at 16 MiB the
> same 16 rounds all held, the pool dirtying 8.1 to 11.1 MB in three groups.
> The cost: journald's most of 4 GiB is 256 files rather than 32, each
> removed whole by its days, journald's count of files raised by those 256
> ([decision 0295](0295-the-journal-kept-by-the-clock-as-set.md) as
> amended), and `journalctl` merging more files as it reads: a whole read
> rose from 0.565 s to 1.251 s, the medians of five reads each, the two
> by turns -- 464 thousand entries, about 345 MB, in 43 files of 8 MiB
> against 310 of 1 MiB, scaled to an eighth of the bytes at the same file
> counts (QEMU, 2026-12-26, build16, the guest's load 2.5)
> ([journal](../modules/journal.md#the-readers-cost); open as roadmap
> M7.87). The claim
> `journal:files_at_most` holds that the size is in effect, broken by
> journald's own 128 MiB.

> **Amended 2026-12-27** ([decision 0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
> point 5; the owner's D-20261227-1555-3: "The time zone is set in the
> YAML, either dynamic or fixed; where a machine provides services, atomos
> recommends a fixed one"; the coordinator's ruling of 2026-12-28 02:47
> on 0413's review: "A person's clock is not a log"): the zone's
> recommended value is `automatic` where it is valid -- the image has a
> desktop session -- and
> the machine provides nothing others depend on (atomos-config's
> `provided`, the predicate `sleep` reads); the computer's zone where the
> image has a desktop session, `automatic` is not valid and the machine
> provides nothing; the zone of its site for a machine with a desktop
> session that also provides something, `validate` saying both reasons (a
> person's clock is not a log; a machine that provides services keeps a
> fixed zone); and `UTC` for a machine without a desktop session -- so
> that `choice-not-written` has a line for every machine; `validate`
> advises a value against the recommendation, never refuses it. Its
> consequence, said with the advice: on a machine on UTC a schedule
> written in local time runs in UTC, and people read its times in UTC.
> Where the zone is chosen moves with 0282 L5 (the installation's choice
> among the project's `timezones`, M3.180). The old reason, kept: "the
> computer's zone" was what a person running `init` most likely meant, and
> `UTC` was named for a cloud project alone; 0413 keeps the computer's
> zone for a desktop machine that provides nothing and cannot follow its
> place, as a person's clock is not a log, and recommends `UTC` for a
> machine without a desktop session, by the owner's "a fixed one" and the
> practice of Fedora CoreOS and Flatcar ("keep UTC"), since a fixed UTC
> has no daylight-saving gaps and repeats and logs compare across sites.
> `locale`'s recommendation is unchanged.

> **Amended 2026-12-31** (01-wireguardpeers; the coordinator's ruling of
> 2026-12-31 12:2x on archreview-r160-7 (b)): the row
> `networks.wireguard.peers.tunnel` is `networks.vpn.peers.tunnel`. The
> project file's key follows the command line's noun `vpn`, and
> `wireguard:` is refused with no alias (decision 0082). Its home, its
> condition and its recommendation (`split`) are unchanged; `atomos vpn
> add` writes the recommendation where `--tunnel` is not given.

> **Amended 2026-12-31** (roadmap M3.180; [decision 0160's amendment of
> 2026-12-31](0160-three-retention-classes.md#amendment-of-2026-12-31-the-backups-days-in-this-block-roadmap-m3180);
> the owner's answer of 2026-12-22 to evening item 15.3: "The journal's
> days and the backups' days stand in the project's `retention`"): the
> backup's `keep` is no key of `backup` any more. How long a hub keeps a
> backup is the project's `retention.backups`, a choice where a pool of the
> project holds backups, as `backup.keep` was, with the same
> recommendation, `90d`, and the same bounds, from `backup.every`'s days to
> `3650d`; where no pool holds backups it is refused. `backup.keep` is
> refused at its line, naming its new home (decision 0082). `backup.every`
> stays where it was.
