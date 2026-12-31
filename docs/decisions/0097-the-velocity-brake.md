# 0097 — The velocity brake: security-critical acts counted per administrator and project, blocked at a limit, released by four eyes

**Date:** 2026-12-16 · **Status:** amended; accepted · **Paragraphs:** §3, §4,
§6a, §12 · **Amended by:** the owner, 2026-12-20 (opening a person's data by
escrow is a security act under the brake);
[0161](0161-graded-containment.md);
[0307](0307-atomos-ledger-the-one-log-engine.md), 2026-12-23 (the brake's
ledger onto the one log engine, its anchor's protocol
`atomos_ledger::anchor`) and 2026-12-25 (built: kept for the security
evidence's period by authenticated time);
[0324](0324-io-systemd-metrics-the-one-way-metrics-are-read.md), 2026-12-23
(`brake metrics` a provider of `io.systemd.Metrics`; no administrator in a
metric); workloadcore, 2026-12-25 (the machine counts an entry taken out
as a deletion);
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(the brake judged before an act is logged); the coordinator's rulings on
the review of block brakeledger, 2026-12-26 (asides and unsettable clocks;
the co-signer a fresh epoch excludes; the keeper's carry, withdrawn
2026-12-27);
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md),
2026-12-25 (no ledger in a VM set's instance);
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27 (no
consent of four eyes, no approval form, no acknowledgement by a second
person; the owners' warning for continuity and notice);
[0349](0349-the-project-ledger.md) (2026-12-27: which count lives in the
register and which in the project ledger); the coordinator's ruling of
2026-12-31 on the review of block onepermbrake2 (the project's record a
gate for the publication a machine took last, `--following`);
onepermbrake, 2026-12-31 (one verdict function; exceeded built, and its
closing) · **Amends:**
[0307](0307-atomos-ledger-the-one-log-engine.md), 2026-12-25 (one partial
form a tile, as the brake's log on the ESP measured)

> **Amended 2026-12-27** by [decision 0349](0349-the-project-ledger.md) as
> amended against
> [0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
> (block ledgeronregister): **where which fact lives.** The acts on
> administrators and devices -- this table's administrators added and
> removed, the recovery key named, replaced or removed, locks, revocations
> and weakenings -- are counted and braked by the register's writer over
> the register's own entries (0379 item 11); the recovery key's first
> naming is counted there as an administrator added. The project ledger
> counts nothing of them, and asks no consent of its own kinds: each is
> its actor's alone, by the right it asks, as the owner's D-20261227-1912
> has every act -- no four eyes, no approval, and none of this record's
> "not one the actor added in the last day" on a ledger's entry.

> **Amended 2026-12-20** (reconciliation R-05, R-38; Q-564, Q-585):
> - **"The containment engine (F25)"** named below as an executor is
>   [decision 0161](0161-graded-containment.md), graded containment, whose
>   brake against mass triggering is an instance of this one (the owner,
>   2026-12-16 about 08:42: "The existing containment mass brake and the
>   helpdesk-lock brake become instances of it"). The engine is not built
>   (roadmap M5.127).
> - **Opening a person's data by escrow is a security act under this
>   brake.** The owner, voice, the night of 2026-12-18 ("in any case,
>   very important", translated from the German): persons' home keys are escrowed to the project's
>   backup key, and an administrator opens a home only by a signed security
>   act with the brake, a ledger entry and notice to the person (research
>   `storage-design.md` §7.6, roadmap M6.27).

> **Amended 2026-12-22** (brakeanchor; QA's proof that the ledger and its
> anchor disagreed after a publication and a restart): **the count the
> anchor was begun at is recorded in the TPM**, in the ordinary NV index
> `0x01A70004` beside the counter, where a mark in `/run` (`counted-first`)
> held it for one run of the unit. A claim's start of the writer ran the
> unit, which began the counter, and ended before the program; the next run
> of the unit took the mark away, and the next pass -- after a restart, too
> -- read the ledger, still anchored at the begin, as a copy put back, and
> began an epoch. The record outlives every restart: the begin resets it
> unwritten before the first count and writes the count after it, and no
> raise comes before it is read written. Passes read and keep the ledger
> under an exclusive lock. The protocol is one module
> (`atomos_update::anchor`), held by a model check of every interleaving of
> the unit's steps, two writers' passes, restarts and the attacks
> (`crates/atomos-update/tests/anchor.rs`). The threat model is unchanged:
> whoever writes the record holds the counter's authorization already, and
> reaches with it no more than taking the counter away reaches ("Whoever
> writes the TPM's indices", below).

> **Amended 2026-12-23** ([decision 0307](0307-atomos-ledger-the-one-log-engine.md);
> the owner, 2026-12-22 21:53: "one verifier for everything"): **the
> brake's ledger moves onto the one log engine, `atomos-ledger`.** Its own
> chain of SHA-256 between lines (below, "A chained ledger per executor")
> becomes the leaves of a log of that engine -- a decision an entry, the
> log's checkpoint signed by RFC 10073's composite, its proofs RFC 9162's
> -- and the brake's executors read their counts from it as from the
> chain. No reader of the chain's format stays (decision 0082). The move
> is a later block's; until it lands the chain below stands as written.
> The anchor's protocol already is the engine's: the module
> `atomos_ledger::anchor`, its model check
> `crates/atomos-ledger/tests/anchor.rs`, where 2026-12-22's amendment
> names `atomos_update::anchor`; the machine's reading of the brake unit's
> files is its first `Anchor`.
>
> **Amended 2026-12-25** (roadmap M4.178, block brakeledger; [decision
> 0307](0307-atomos-ledger-the-one-log-engine.md), [decision
> 0160](0160-three-retention-classes.md), the coordinator's ruling of
> 2026-12-23 on foldk's finding): **the move is built, and the ledger is
> kept for the security evidence's period.** Below, "A chained ledger per
> executor" and "It keeps 1024 entries, letting go only those a day old"
> are replaced by this:
>
> - The ledger is a log of `atomos-ledger` on the ESP, `EFI/atomos/brake`:
>   a decision an entry, an entry a leaf (its clocks, then its record), a
>   pass's entries one checkpoint, its last anchor the checkpoint's
>   `anchored` line, a log behind its counter begun anew with the epoch as
>   its first entry. The chain of SHA-256 and its reader are gone (decision
>   0082). The checkpoint's key is a composite whose seed lies on the ESP
>   beside the log until the TPM signs (roadmap M18.4): it binds the log to
>   itself, not to whoever wrote it, as the chain did -- what binds content
>   stays M4.78.
> - Every hour a keeper, `atomos-update brake keep <days>`, keeps it for
>   the project's `retention.security_evidence`: it closes the open tile of
>   256 leaves with padding once its first entry is a tenth of the period
>   old, carries forward the last decision of each statement still
>   blocked, and takes away, under the
>   minimum the engine signs first, every entry past the period **by
>   authenticated time** -- the wall clock NTS set both when the entry or a
>   later one was made and now -- and past every window by the brake's own
>   three clocks, so that no count changes -- save two: an epoch dates
>   every entry before it at itself for its first day, the ones taken away
>   among them, while every act is held whatever the counts; and a wall
>   clock set back past the period dates them now, which only a lying clock
>   does and which counts more than its other clocks say, never less.
>   Without authenticated time
>   nothing is taken away; the round says what the wall clock alone would
>   take and fails its unit until the clock is set (decision 0295's rule:
>   detect and warn, never act by a clock nobody authenticated). No entry
>   outlives its period by more than a tenth of it and two rounds.
> - **Room never costs evidence**: an ESP without room for a pass's entries
>   fails the pass, said, and nothing is taken away to make room; no act
>   passes that the brake cannot record. No hold can name the brake's
>   records today: decision 0160 as built lets a hold freeze personal detail
>   alone.
> - The project's record beside its file is `<machine>.record`, the same
>   entries a line each under the first line `atomos-brake-record` and over
>   a last line, `sha256` and the SHA-256 of every line above it, so that a
>   record changed by hand reads as such: advice, no log of the engine.
>
> **Amended 2026-12-26** (the coordinator's rulings on the review of block
> brakeledger; roadmap M4.178):
> - **The co-signer a fresh epoch excludes.** While an epoch is a day old
>   or less it dates every entry before it at itself, so the whole history
>   would exclude, as granted by an actor within the day, a co-signer whom
>   an entry past the period by authenticated time granted, and which the
>   keeper took away: the kept log accepts that co-signer. Authenticated
>   time proves the grant old, so that is right; it is the one place where
>   the kept log lets through what the whole history would not, and the
>   property over histories holds it to that alone.
> - **No publish is carried.** The ruling that the keeper carry the
>   publish of every version the ESP keeps by an update served the cause
>   `lost` alone, which the amendment of 2026-12-23 below dropped: no
>   reader asks the ledger who published a version the ESP keeps, so the
>   coordinator withdrew it on 2026-12-27, and only the last decision of a
>   statement still blocked is carried.
> - **Each log put aside is kept apart**, under the SHA-256 of its head that
>   its epoch names, with the verifier key it was held to -- a second one
>   never takes the first one's place, and each stays checkable -- and is
>   taken away once the keeper takes away anything of the log begun after
>   it, which is younger than it, as past the period by authenticated time.
> - **Where nothing can set the clock** (decision 0207), `validate` holds
>   `brake-evidence-without-end` until acknowledged, and the keeper keeps
>   every entry, says so and succeeds: exit 4 is for a machine that can set
>   its clock and has not.
> - A reader whose head a keeper's round pruned past between its opening
>   and its read reads once more from the head in place.
>
> **Amended 2026-12-23** (the owner, voice, 02:48; roadmap M4.83, Q-617):
> **one owner is judged by proportion.** One person controlling everything
> is appropriate for one person, a household, or a handful of people or
> machines, and raises nothing there; it is a finding only for a large
> infrastructure, by the risk analysis -- its impact and its scale -- and
> never by a fixed rule. The former fixed rule (more than ten machines, or
> any machine that serves a network or hosts services) is gone, and with
> it the finding of every home router. The finding is
> `sole-owner-at-organisation-scale`
> ([its page](../warnings/sole-owner-at-organisation-scale.md)): the
> project's scale is the people of its sites together and its machines --
> a pair's two members two, a class's devices counted as people -- the
> greater of the two in the tiers of the European Commission's
> Recommendation 2003/361/EC (micro fewer than 10, small fewer than 50,
> medium-sized fewer than 250, large); a finding's severity is a risk
> matrix after NIST SP 800-30 Rev. 1 (Appendix I, Table I-2) of impact and
> tier; the sole owner's impact is fixed at high, the whole
> administration, so the finding is raised where the severity is high or
> above -- from 50 people or machines, critical from 250. One machine's
> data or exposure never raises it: it is the project's, raised at its
> `administrators` line and acknowledged once in the project's file. Who
> is counted is unchanged: the owners, who hold `full`.
>
> **Amended 2026-12-23** (the coordinator's first and fourth rulings on
> the owner's decision D-20261223-0641-3; [decision
> 0078](0078-the-tpm-anchored-minimum-version.md) as amended that day,
> roadmap M9.76):
> - **The ledger's cause `lost` is dropped**: the epoch begun where the
>   ledger did not hold the publish of the version that runs
>   (`Cause::Lost`, with `braked::Ran` and `Ledger::holds`), and that
>   publish carried forward when the ledger is compacted. It asked whether
>   the version that runs was one an update wrote, which the manifest
>   beside its UKI proved; that manifest is removed, and the version the
>   signed image says is what runs, not how it came there. An epoch is
>   begun where the ledger does not read, is behind its anchor in the TPM,
>   or is under a TPM clock gone back: a ledger taken away, emptied or put
>   back is caught by the anchor, and every supported machine has a TPM
>   (Q-343).
> - **The declaration cannot understate, now before the version starts.**
>   Check 6 of decision 0078 is removed with the proof. The build writes
>   the SHA-256 of the project's declaration lines -- the administrators,
>   the recovery key and the limits
>   (`atomos_brake::declaration::Declaration`) -- into the image's
>   `os-release` as `ATOMOS_DECLARATION_SHA256`, so into the UKI's signed
>   `.osrel`; the writer, with the UKI staged and before it is put in
>   place, holds what the update's manifest declares to it and refuses
>   where they differ, or where the UKI carries none
>   (`atomos_update::written::Error::Understated`), the slot cleared. Such a version never
>   starts, where before it ran once, on trial, until its proof failed.
>   `atomos publish` holds each version it keeps the same way before it
>   signs, to the declaration that version's build recorded -- each its
>   own, so that a key renewed since never strands a machine behind a
>   barrier (decision 0078, amended 2026-12-24). Where the text below says
>   "check 6 of decision 0078", the writer's comparison is meant.

> **Amended 2026-12-25** (workloadcore, roadmap M5.87 part 2; research
> `platform-services.md` §4.1 item 2): **the machine counts deletions
> too.** An entry that keeps a workload's data -- a database cluster, a
> database, a key-value store that does not evict, a bucket, a volume -- is
> written on lines of its own, and taking it out of the project is a
> destructive act: the version without it withdraws the object that holds
> its data. Where it takes effect is the machine of the site's cluster that
> runs that version, so the machine's updater is an executor of
> `deletions` beside the backup hubs (`Class::counted_by`), and the class
> is enforced from this amendment on. Every image carries the entries it
> keeps (`/etc/atomos/entries`, `atomos_brake::kept`) and every manifest
> declares them (`entry <kind> <name>` lines after the limits), lines of
> the declaration whose digest the build stamps into the signed `.osrel`
> (`atomos_brake::declaration`); before the updater writes a byte it counts each entry the running image keeps and
> the update does not as a deletion, weighed by how many go, consent
> `counted`, under the existing approval path -- nothing in the actor's
> own command line, which only forecasts it. A workload taken out or
> renamed keeps every entry and counts nothing -- but for a workload that
> mounts a volume: until the CSI driver retains each volume apart from the
> namespace of the workload that claims it (roadmap M19.29; decision 0148
> as amended 2026-12-25), each mount is kept as `mount <workload>/<volume>`,
> and taking that workload out or renaming it is counted. The class's
> limits are unchanged, 10/20.

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325): **the brake is judged before
> an act of the admission register is logged**, by the register's writer
> over the register's own entries. Full administrators are never blocked by a
> hard limit -- their acts past a limit are logged and raise the alarm and
> the warning (the owner, D-20261224-1452) -- while an act of a signer
> without `full` past its limit is not logged unless a second
> administrator co-signs it. An act counts once, by its id; lock then
> revoke of one subject counts once; the authority's consequences of an
> act count not at all.

> **Amended 2026-12-25** by [decision
> 0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
> (roadmap M5.121; the owner's F8, voice, 2026-12-20 about 02:50; research
> `stateless-ha.md` §4.7): **an instance of a VM set in atomos's own
> cluster keeps no ledger and no anchor.** It runs no updater -- it is
> replaced, never updated in place -- and its vTPM is gone with it, so a
> count there would be lost at its replacement. The rule that acts are
> counted where they take effect stands, and for what touches an instance
> they take effect elsewhere: in the orchestrator that deploys its image,
> the CA that certifies it and the Management Server. The CA and the
> Management Server are executors named below, each keeping its own
> ledger as it is built; the orchestrator joins them as an executor of
> its own, as it is built (`stateless-ha.md` §4.7).

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912: "let us drop it completely and
> simply go by permission", translated from the German): **no act wants a
> second administrator; every act takes effect on its actor's permission
> alone.**
> - **The consents go.** The consent of four eyes is withdrawn wherever
>   this record names it -- a version published where several
>   administrators are trusted, an administrator added where one or several
>   are, another's key replaced, extended, removed or cut, a limit of the
>   brake raised, the recovery key replaced, added or removed, a statement
>   once blocked -- and with it the co-signer, the rule that a co-signer be
>   neither the actor nor an administrator the actor added in the last day
>   (the 2026-12-26 amendment's "co-signer a fresh epoch excludes" with it),
>   and the recovery key's signature for a second administrator. Each such
>   act is counted in its class and takes effect on the signature of one
>   administrator who holds the right it uses.
> - **Nobody releases another's act.** A holder of `full` is never blocked
>   (D-20261224-1452): their acts past a limit, or under an epoch's first
>   day, are counted, recorded, alarmed and warned. An act of an
>   administrator without `full` past its limit is refused; a holder of
>   `full` does it, if it is to be done, as an act of their own. Whether
>   such an actor stays blocked until a holder of `full` lifts it (Q-481)
>   is unchanged. The 2026-12-25 amendment's "unless a second administrator
>   co-signs it" goes. With nothing left to approve, the approval form, its
>   namespace `atomos-brake-approval`, `atomos approve`, `atomos publish
>   --planned` and the plan of known bulk work go, nothing of them kept
>   (decision 0082).
> - **An exceeded act is closed by one holder of `full`**, the actor too,
>   by a signed word naming what was found and why; closing ends the
>   reminder, never the delivery: every other administrator is told of the
>   act, closed or not, with who closed it and why.
> - **What stays:** every act counted where it takes effect, recorded in
>   the ledger and alerted at half a limit; the hard block for every actor
>   without `full`; responses counted and never blocked; no waiting time
>   anywhere.
> - **`sole-owner-at-organisation-scale` is the warning of too few owners**
>   for continuity and notice, no longer of a missing second pair of eyes:
>   raised where fewer than two different persons -- the list's entries
>   holding `full`, one per mail address, never keys -- hold `full` in a
>   project of the large tier, 250 people or machines and more; held until
>   acknowledged, critical by the matrix. Where the amendment of
>   2026-12-23 above says "from 50 people or machines, critical from 250",
>   the large tier alone holds, as the coordinator ruled that day on
>   M4.83 and as the text below and the code say.
> - The gap the machine's brake cannot close, a changed image, now stands
>   for every project, as it stood for a lone administrator: only attested
>   reproducible builds or an executor off the machine close it.
>
> The passages this covers: the Context's release "by four eyes"; the
> Decision's table of consents and the paragraphs after it, "Every
> publication wants four eyes" and "Once blocked, a statement wants four
> eyes at least"; "One approval form for a release and a plan, naming
> acts"; a limit raised "as a weakening wanting four eyes"; the warning's
> paragraph and its "second administrator of narrower rights"; the
> publisher's holding back, `--planned` and `atomos approve`; the
> Alternatives on four eyes and co-signers; the Consequences' "until two
> people -- or the one, or the recovery key" and the co-signer's right.
> The code follows with the removal block onepermbrake (roadmap M4.56's
> note); until it lands, the machine's updater asks the consents below.

> **Amended 2026-12-31** (the coordinator's ruling of 2026-12-31 07:22 on
> the review of block onepermbrake2, decision (a) of finding 2, kept in
> the lane's rulings; roadmap
> M4.56, R10-1): **the project's record is no longer advice in one
> property: whether it holds the publication a machine says it took
> last.** Where it does not, another administrator published since the
> project was read, and `atomos publish` refuses before anything is
> built, saying who published which version and when, and what to do --
> read the project again where its administrators share it, compare,
> publish. The way out where the record is lost, or was never shared (a
> second clone, a CI runner), is acknowledged, never silent: `atomos
> publish --following <SHA-256>`, naming the publication the refusal
> named, replaces it, and says whose publication is replaced and when it
> was made; it is refused where the machine took another, or holds none.
> Everything else the record says stays advice, as above. The machine
> holds the same line on its own side, by the publication each manifest
> follows; until roadmap M4.322 it cannot once its ledger holds none.

> **Amended 2026-12-31** (onepermbrake, part one of three, roadmap M4.56;
> the coordinator's addendum acts-r6 D1 and ruling of 2026-12-27 20:45):
> **one function judges every act.** `atomos_brake::decision::verdict`
> computes the verdict from its inputs alone -- the limits, the prior acts
> each with its own time, the blocks and lifts among them, the act and its
> time -- and reads no clock. The machine's ledger calls it with its
> records' times; the register (decision 0379, items 4 and 11) is to call
> it with each entry's `logged` time, its writer and acceptors alike
> (02-onepermlimits, with the limits act, the refusal entry and the lift;
> 47-registerstream's addendum D1), so that no second count stands
> anywhere.
> - **Its stages:** passed; alerted at half a limit; exceeded -- an act of
>   a holder of `full` past a limit, or under an epoch's first day, done,
>   recorded as `exceeded` in the ledger and said at the highest priority;
>   blocked -- an act of anyone else there.
> - **A block holds until it is lifted** (Q-481, as the coordinator ruled
>   at 20:45): an actor without `full` once blocked for their own count in
>   a class stays blocked in it until a holder of `full` lifts the block; a
>   window sliding on lifts nothing.
> - **Closing:** one holder of `full`, the actor too, closes an exceeded
>   act with `atomos admin confirm --statement <statement> --because
>   <why>`, a signed word kept in the project's brake record beside the
>   machine's: the namespace `atomos-brake-confirmation`, over the
>   machine, the statement, the confirming owner's name and the reason
>   (`atomos_brake::ledger::Confirmed`). It ends the reminder `atomos`
>   gives, never the record or the telling of the other administrators:
>   each administrator's computer says the closed act as a note, with who
>   closed it and why, at its next `atomos` run, once -- it keeps the
>   closings it has said beside the person's atomos state, as no time a
>   closing names is the others' to trust; a use of the recovery key
>   confirmed is said alike, as `recovery-key-use-confirmed`. (onepermbrake's
>   second review recommended a bounded window of telling, a week; the
>   review of its changes found the window evadable -- a use's `on`
>   backdated, a confirmation written by a clock set back -- and
>   recommended this list instead; the coordinator ruled the list,
>   2026-12-31 17:1x.)
> - **On the machine** every signer is an owner, who holds `full`, so
>   nothing there is blocked for a count; the removal of an actor the
>   machine blocked, a response before, is no longer one, and its
>   responses are one's own key revoked and a containment.
> - **Epochs** keep the causes the ledger names: a ledger taken away or
>   emptied stands behind its anchor's count and so begins one; no third
>   cause is promised.

## Context

A stolen administrator key, a script gone wrong or an administrator acting
against the project all look alike to a machine: every act is signed by a
key the project admits. Signatures say *who*; they cannot say *how much is
too much*. What turns a stolen key into a disaster is volume and speed —
fifty administrators added in a minute, every backup deleted, every device
locked out — and what makes it recoverable is that something stops the
burst before it completes.

The owner's design (`research/velocity-brake.md`, 2026-12-16) and its
amendments of the same day set the frame: a single act never brakes;
counting is per actor and per class of act, over a sliding hour and a
sliding day, weighted by effect; half a limit alerts, the limit blocks; a
block is released only through the command line, by four eyes where the
project has several administrators; known bulk work is approved before as
a signed plan; **no waiting time anywhere in atomos** — a block is released
by people, never by time; defaults are absolute and realistic, a project may
lower them at once and raise them only as an acknowledged weakening; the
counting happens where an act takes effect, never in the actor's own
command line.

## Decision

**One mechanism, `atomos-brake`, executed by every party where an act takes
effect.** The crate holds no I/O: the catalogue of classes, the limits, the
clocks, the ledger, the approvals and the decision. Each executor — the
machine's updater today; the CA, the Management Server, the backup hubs,
Identity and the containment engine as they are built — keeps its own
ledger and asks the same function.

- **Fourteen classes** (`Class::ALL`): administrator grants and removals,
  publications, device admissions and locks, certificate revocations,
  shell access, secret reads and changes, deletions, backup reductions
  (backups deleted, retention cut, a target taken away, a deletion lock
  lifted), weakenings, identity changes and containment. Each names the
  executors that count it (`Class::counted_by`) and has a default limit an
  hour and a day for one actor: 3/5 for administrator grants -- the lowest,
  as each is a door a key opens for itself; 5/10 for removals, weakenings
  and containment; 5/20 for publications; 50/100 for devices and
  identities; 20/50 for revocations, shells and secret changes; 50/200 for
  secret reads; 10/20 for deletions; 2/3 for backup reductions.
- **Two scopes.** Each act is counted twice: against its actor's limit, and
  against the project's -- every actor's acts of the class together, twice
  one actor's by default. Acts spread over many names, or over a name
  renamed, are counted all the same (the coordinator, 2026-12-16).
- **Weighted by effect.** A publish that adds fifty administrators is fifty
  grants. The weight is what the act does at the executor, computed there.
- **Two stages, and consents.** At half a limit or more, in either window
  or scope, an act passes and is said as a warning. Past a limit it is
  blocked: not executed, recorded as blocked, and so at every later pass
  whatever the count has become — waiting is no release. The design's
  "slow down" stage is dropped: a slow-down is a waiting time. Some acts
  want more than their count (`Consent`), whatever it is:

  | Act | Consent |
  | --- | --- |
  | a version published, where several administrators are trusted | four eyes (the coordinator, 2026-12-16) |
  | a version published, where one is | counted |
  | an administrator added, where one is trusted | the recovery key: four eyes begin there |
  | an administrator added, where several are | four eyes |
  | another's key replaced or its days extended (a grant), another removed or their days cut (a removal), with several | four eyes |
  | one's own key replaced or its days extended (Q-389) | counted |
  | one's own key revoked; an actor this executor blocked by their own count in the last day removed; any containment | a **response**: counted and alerted, never blocked |
  | a limit of the brake raised — `backup_reductions` as any other (the coordinator, 2026-12-16) | four eyes, counted as a weakening |
  | the recovery key replaced, added or removed | as an administrator added |

  **Four eyes** are two administrators of the executor's trust, of whom one
  at least is a **co-signer**: not the actor, and no administrator the actor
  added in the last day — the door a key made for itself never opens a
  second pair of eyes. **The recovery key** (Q-384) gives every consent
  alone, and releases any block; every use is said. A project of one
  administrator approves alone what wants four eyes, and the risk analysis
  says so (`sole-owner-at-organisation-scale`, judged by proportion since
  the amendment of 2026-12-23). **Every publication wants four eyes
  where several administrators are trusted**: an administrator's key signs
  a whole image, and an image is its own executor, so a version is never
  written on one administrator's signature where a second is there to read
  what it is. A response a version carries — one's own key revoked —
  stays a response, and the version carrying it still wants its four eyes,
  as the image could carry anything; the recovery key gives them alone.
  So the removal of an actor this machine stopped is signed by someone
  other than whoever removes them, or by the recovery key. **Only a block
  by the actor's own count stops the actor**: a block for a consent — the
  four eyes every publication wants where several are trusted, an approval
  wanted past the project's count, which every administrator's acts fill,
  or past an epoch — says nothing of what the actor did, and their removal
  stays four eyes (the security review of 2026-12-16, finding 1). **Once
  blocked, a statement wants four eyes at least**, whatever its counts have
  become — the one administrator where there is one — and an approval that
  carries no signature of an administrator the machine trusts or of the
  recovery key releases nothing (finding 2).
- **A chained ledger per executor.** Every decision is a line: its place,
  the SHA-256 of the line before, the clocks, the class, the actor, the
  weight, the objects — the administrators added or removed, the version
  published, the limits raised — the statement acted on and the outcome:
  executed, responded, planned or released by whom, or blocked by count or
  for a consent. Every act done counts, an approved one too; a blocked one
  does not. An entry is appended only where its line reads back as the
  entry it is — an approval recorded with nobody who signed it, a weight of
  nought or a name that is none is refused before it is kept, never written
  as a line the next pass cannot read (finding 4). **The ledger is
  never taken for one with nothing in it**: one that does not read, one
  that lost the publish of the version that runs (dropped 2026-12-23,
  above), one behind its anchor in
  the TPM, and one under a TPM clock that went back each begin an epoch —
  an entry naming why — and for a day every act but a response is blocked,
  every entry before it counting as made then. It keeps 1024 entries,
  letting go only those a day old, and carries forward the last decision
  of a statement still blocked, the publish of the version that runs and
  the last anchor (since 2026-12-23 the blocked statement and the anchor
  alone).
- **Elapsed time is the least of three clocks.** The wall clock, the boot's
  monotonic clock (`CLOCK_BOOTTIME`, where both readings are of one boot)
  and the TPM's clock. A clock set forward ends no window early; a restart
  resets nothing, as the TPM's clock carries over and the ledger is on
  disk; a machine powered off counts that time as not passed. Where
  neither the boot's clock nor the TPM's is shared by two readings, the wall
  clock counts only where NTS set it both times; otherwise, how long the
  boot that reads has run, as an entry of another boot was made before it
  began. A TPM clock gone back — reset by a firmware update or
  `TPM2_Clear`, or back further than a shutdown it was not told of loses —
  begins an epoch.
- **One approval form for a release and a plan, naming acts.** An approval
  names the project, a reason in one sentence, and for each statement — the
  SHA-256 of a manifest — its signer and **every act it makes**: the class,
  the weight and the objects. The co-signer is shown exactly that before
  signing, and signs exactly that. An executor takes the approval only where
  every act it counts itself is among those named — a machine that missed
  an earlier version and finds more is not covered. Signatures carry the
  namespace `atomos-brake-approval`; one that does not hold is passed over
  and said, never a veto. A release is an approval made after a block; a
  plan is the same approval made before the work is published. Nothing
  approves everything: the command names each statement or machine.
- **Limits in one `brake` block of the project file**, each class a list of
  rates, `[5/h, 10/d]` — the rate type gains the unit `d` — and the
  project's under `project:`. A machine judges each publish by the lower
  of the limits the running image carries and those the publish declares:
  **lowering takes effect at once**, with the publish that lowers; a limit
  raised takes effect only once the publish raising it was itself admitted
  under the old limits, as a weakening wanting four eyes. Raising above the
  default is also the build warning `brake-raised`. Nothing is ever
  `unlimited`: bulk work is a plan.
- **One administrator is warned of only where the project is large**
  (amended 2026-12-23, the owner by voice at 02:48: "only where the
  infrastructure is large"; its line ruled by the coordinator the same day
  on the review of roadmap M4.83): a project of one owner whose sites'
  people or machines number 250 or more -- large, as the European
  Commission's Recommendation 2003/361/EC draws the line -- raises
  `sole-owner-at-organisation-scale`, a build error until acknowledged,
  critical by the risk analysis's matrix; a household, a handful of people
  or machines or an enterprise short of large raises nothing, and one
  machine's data or exposure never does.
  Since [decision 0096](0096-the-administrators-rights.md) the
  administrators a machine trusts are the project's owners, who hold
  `full`: they alone sign what it takes and approve what its brake blocks,
  so the warning counts them, and a second administrator of narrower rights
  brings no second pair of eyes a machine verifies.

**On a machine (built now).** The device's updater is the executor of what
a publish does to the machine's trust. A manifest declares what its version
carries that decides whom the machine trusts and how it brakes: the
administrators (`administrator <name> <made> <expires> <key>`), the recovery
key's public half (`recovery <key>`) and the brake's limits
(`brake <class> <hour> <day> <project hour> <project day>`). The writer
compares them with what the running image carries, before a byte is
written: the version is a publication; each administrator added, re-keyed,
extended, removed or cut is a grant or a removal by the signer; a limit
raised is a weakening; each wanting its consent. Where something blocks,
it asks whoever hands it the version for `approval.<SHA-256 of the
manifest>` -- `atomos publish` on the push of decision 0098, an empty answer
being none. The ledger
is on the ESP (`EFI/atomos/brake-ledger`, written whole and renamed into
place); the limits are `/etc/atomos/brake`, the recovery key
`/etc/atomos/recovery`, written by the build. The declaration cannot
understate: a version whose image carries other administrators, another
recovery key or other limits than its manifest declared proves nothing once
it runs (check 6 of decision 0078), and the machine falls back. *Amended
2026-12-23* (above): the writer refuses it before its UKI is put in
place, by the digest in the UKI's signed `.osrel`.

`atomos-update-brake-clock.service`, before each writer's pass, reads the
boot's identifier and the TPM's clock into `/run/atomos-brake/sensed`, as
the writer reaches no TPM, and keeps the ledger's **anchor in the TPM**: the
NV counter `0x01A70003`, beside the minimum's `0x01A70001` and `0x01A70002`
reserved for the state model's record of the last version marked good, defined
and counted by `tpm2-tools` as the minimum's is (decision 0078) — a counter
defined again starts above every count the TPM ever had. It is read where
it exists, never defined by a read; begun — defined and counted once —
only when a ledger asks for it (`anchored 0`); and raised one count after
each pass that added to the ledger, which records the count it asked for.
Beside it, the ordinary NV index `0x01A70004` records the count it was
begun at: 8 bytes, `TPMA_NV_AUTHWRITE | TPMA_NV_AUTHREAD | TPMA_NV_NO_DA`
(`0x02040004`), read and written by its own empty authorization value as
the counter is counted, and not `TPMA_NV_ORDERLY`, whose value a TPM keeps
in RAM until an orderly shutdown. The run that begins the counter resets
the record -- takes away an earlier begin's and defines it unwritten --
before the first count, and writes the count it read after it; a raise
waits until the record was read written, or found absent. So the counter
holds the count it was begun at while the record holds that count or
nothing yet, across any restart, and the next pass that adds to the ledger
anchors it one count above, whenever it comes. Each step is safe to cut
off: before or within the reset the counter is not counted, and the next
run begins again; between the first count and the record's write the
record is unwritten over the first count; after it, it holds it. The unit
leaves the record for the pass after the counter's files, and the mark
`first-absent` where the TPM holds none at its handle: a pass that reads
between the two knows the anchor as unknown, not as a counter without a
record. The record is written once a begin -- a machine's first ledger,
the TPM cleared, the counter taken away -- defined and taken away at most
once each with it in a run, and written once more after each reset by
someone else: three NV writes a begin, and nothing a pass does writes it
-- a handful in a TPM's life, where the counter beside it is counted once
for every pass that adds to the ledger. A ledger with no anchor under a
counter that exists, one anchored at the begin under a counter raised past
its record -- a copy made before the begin, put back (finding 3) -- one
anchored over a counter that is gone or begun anew, and one whose last
anchor is neither the count nor the one above it begin an epoch; a restart
anywhere begins none. Without a TPM, a ledger that lacks the publish of
the version that runs — which an update wrote — begins one. (*Dropped
2026-12-23*, above: no machine without a TPM is supported, and the anchor
is the one check of a ledger put back.)

Amended 2026-12-26 (roadmap M18.4, the block tpmnv; [decision
0094](0094-one-state-model.md) as amended the same day): both indices are
defined by atomos Setup, unwritten, as it installs the machine, and nothing
at run time defines, resets or takes either away. The unit's anchor step
runs `atomos-update brake anchor` -- no shell, no `-`, no `tpm2-tools` -- which
reads both through `atomos-tpm`, each held to its Name: a counter never
counted is the anchor a ledger may ask to begin, and the begin counts it
once and writes the count it reads into the record, over whatever the
record held -- one written before the begin would otherwise stand beside
the first count, and every pass after it begin an epoch (the model check,
`crates/atomos-ledger/tests/anchor.rs`, finds it so); a record found
unwritten under a counted counter -- a begin cut off between the two -- is
filled with the count read, as no raise comes before it is written; a raise
asked while the record does not read written is refused, and the unit
fails. What an earlier run left is taken away as a run begins, and what it
holds at its end is left in
`/run/atomos-brake/anchor` for the pass. A missing index, one of another
program's, or a TPM that refuses fails the unit, the cause said with the
TPM's response code, and the writer, which requires it, takes no pass. The
reset above has no place any more: the begin's write takes its part.

`atomos publish` (decision 0098) declares what the build's own signed
manifest declares (since 2026-12-23: what the project declares, which each
kept version's `.osrel` digest is held to), counts each hop as the machine will against the version
published before, says each act and its counts, and records it in the
project's record (`atomos.project.brake/<machine>.record`, amended
2026-12-25); `--planned`
holds the hop's manifest back in the versions kept of the machine, nothing
pushed, and a publication whose acts want more than their count — four
eyes, as every publication does where several administrators are trusted,
or the recovery key — is held back without it: a publication the machine
would block is approved before it counts it, and a routine second pair of
eyes never alerts. A publication blocked by its count alone is pushed, so
that the machine blocks it and says so. `atomos approve <statement>` or
`--machine` shows each act, signs — or co-signs, or `--recovery` signs with
the recovery key — and, complete, puts a held-back manifest in place, the
approval beside it; `atomos publish` run again pushes that manifest
unchanged, so the approval's statement still names it, and hands the
approval to the writer as it asks. `atomos brake show` shows
the record; **every `atomos` run says its alerts first**. On the machine,
`atomos-update brake` shows the ledger and `brake metrics` exposes it as
OpenMetrics, reading and never writing.

> **Amended 2026-12-23** ([decision 0324](0324-io-systemd-metrics-the-one-way-metrics-are-read.md),
> roadmap M7.2): `brake metrics` answers `io.systemd.Metrics` on the
> connection its socket hands it -- an instance for each reading of
> `atomos-node`'s, at `/run/systemd/report/de.ts13.atomos.Brake` -- not
> OpenMetrics, and no timer of its own runs it. Its families are named
> under `de.ts13.atomos.Brake` (`Enforced`, `Limit`, `Counted`, `Alerting`,
> `ProjectAlerting`, `Decisions`, `Blocked`, `LedgerEntries`,
> `LedgerSound`, `LedgerAnchored`, `ClockAnchored`); the count by acting
> administrator is gone, as personal data no alarm needs: `Alerting`
> raises the alarm, and who acted is the ledger's, the audit log's and
> the journal's to say.

**Existing brakes are instances.** The containment engine's (F25), the
hubs' deletion brake (decision 0058, M10.12) and SCIM's mass-change brake
(M6.18) are classes of this one — containment, deletions and backup
reductions, identity changes — counted by their executors with this crate,
released by this approval. Containment is a response: counted, never
blocked (the owner, 2026-12-16). Q-036's rate limits stay its sister on the
data plane: they count packets, this counts administrators' acts.

**No waiting time.** Decision 0058's grace period on a copy's deletions is
withdrawn: what is deleted beyond the policy is counted, and blocked at the
limit until released by people.

## Alternatives

- **Counting in the command line.** The actor's own program is the one a
  thief runs or rewrites; the count would be advice. Rejected by the
  owner's amendment. The project's record is that advice, said as such.
- **A cooling-off period instead of a block.** A thief waits; a person in a
  hurry cannot. Rejected: no waiting time anywhere.
- **Backup reductions that cannot be raised at all.** The design held the
  class that takes away the way back to lowering alone. Rejected (the
  coordinator, 2026-12-16): a hub that thins more than three copies a day
  by design is a real environment, and a raise is already a weakening —
  four eyes, counted, and the build warning `brake-raised`. One rule for
  every limit.
- **`atomos brake plan` and `atomos brake release`.** Two commands for one
  approval form, and "plan" is taken by the publish plan of Q-358, another
  thing with another digest. One command, `atomos approve` (L-12, confirmed
  by the coordinator, 2026-12-16).
- **A publication counted alone where several administrators are.** It
  leaves a changed image to one key. Rejected: four eyes on every
  publication there (the coordinator, 2026-12-16).
- **A plan as a separate format.** Two forms to sign, verify and test, for
  one meaning. One form.
- **Approvals naming manifests alone.** A co-signer would sign a digest
  and a sentence, and a machine that missed versions would pass more than
  anyone read. Rejected: an approval names every act.
- **Four eyes from any two administrators.** A key that adds a second key
  of its own co-signs with it. Rejected: the co-signer is neither the actor
  nor added by them in the last day, and going from one administrator to
  two needs the recovery key.
- **A ledger on a pool, or in the state model's directory.** A machine
  without a pool has none; the state model is not built yet. The ESP is on
  every machine that takes updates and only the writer writes it.
- **Defining the anchor at the first read**, as the minimum's counter is.
  A ledger taken away and a new machine would then read alike. The anchor
  is begun only when a ledger asks for it.

## Consequences

- A burst is stopped at the first executor it reaches, and stays stopped
  until two people — or the one, or the recovery key — say why it may go.
- **What the machine's brake cannot hold: a changed image.** An
  administrator's key signs whole images; the image is the executor. A
  rogue administrator who builds from changed sources publishes an updater
  without a brake, or a unit that rewrites the ledger, as one publication;
  from the version after it, the brake on that machine is what that image
  makes it. Neither check 6 nor any reading of the new image by the old one
  closes this: any root process in the new image can write the slots. Four
  eyes on every publication (the coordinator, 2026-12-16) close it where
  several administrators are trusted, as far as the co-signer reads what
  they sign: the co-signer approves the version's acts, not its sources.
  A lone administrator's publication is counted and passes; against them,
  and against a co-signer who signs unread, only what the actor does not
  control holds: attested reproducible builds the machine checks, or
  executors off the machine — the Management Server's push hook.
- Whoever is root on a machine can rewrite its ledger, its anchor's index
  (the owner's authorization is empty) and the TPM's clock (`TPM2_ClockSet`
  forward, open to every member of `tss`), and can write a slot past the
  writer: the brake counts administrators' signatures, not root's acts on
  the machine it runs on. A ledger deleted, emptied or put back is caught —
  an epoch, a day of every act held — where the anchor or the history
  shows it (since 2026-12-23 the anchor alone).
- **Whoever writes the TPM's indices** -- the counter and the record each
  by its own empty authorization value, defined and taken away under the
  owner's, also empty -- can take the counter away, and so hide a copy of
  the ledger made before the begin, put back: the ledger asks for a begin,
  as a new machine's does. With the record they reach that and nothing
  more, which the model check asserts: a record reset unwritten, or
  written with the counter's count, reads the counter as begun, and hides
  a copy from before the begin as taking the counter away does -- a copy
  anchored at any later count is behind either way; a record written with
  any other count, or taken away, reads the counter as counted, which
  begins an epoch where the ledger is still anchored at the begin -- a
  denial, as every epoch is -- until a raise brings the counter to the
  count written, the first case again; a reset holds the next raise back
  no longer than the unit's read, which writes the record again in the
  same run. None holds the brake for ever or loses an act.
- **The anchor binds the ledger's count, not its content.** The TPM's
  counter holds how many passes added to the ledger; the chain of SHA-256
  between its entries is unkeyed. Whoever writes the ESP — root here, or a
  writer with the machine offline, another system started or the disk
  taken out, whom the index's empty owner authorization does not stop
  either — can rewrite the entries, the chain recomputed and the count
  kept, and so take back acts counted in the last day; the machine reads
  that ledger as its own. What closes it is the chain's head kept beside
  the count, in an index written only under a policy bound to the signed
  image's measurements, as the vault's seal is, compared at every pass —
  not built yet (the follow-up "Brake ledger: bind content, not only its
  count").
- The co-signer's right — "holds the right used, or is an owner" — waits
  for role-based rights.
- Without a Management Server, alerts go to each executor's journal and
  metrics, and to the project's record, which every `atomos` run says
  first; a push to every administrator waits for the Management Server.
- What the trial boot of a version that understated what it declares
  grants, it grants until the proof fails and the machine falls back.
  *Closed 2026-12-23* (above): such a version is refused before its UKI
  is put in place, and has no trial boot.
