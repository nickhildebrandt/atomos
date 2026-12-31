# 0418 -- Every act on its actor's permission alone: no second administrator

**Date:** 2026-12-27 · **Status:** amended; accepted; the owner, voice, 2026-12-27
about 19:12 (D-20261227-1912); the warning's reading of "too few",
the closing of an alarm and the removals' details the study
onepermission's; recorded 2026-12-29 (block onepermrecord); not built:
the removals are the blocks onepermbrake, onepermregister and
onepermlines and item 3 of adminidentity, their work named in the notes
of 2026-12-27 on roadmap M4.56, M18.8 and M4.83 · **Amended by:** D-20261229-2100-5 (Web Push struck: an
administrator is told by mail alone), 2026-12-31 · **Paragraphs:** §12 · **Amends:**
[0079](0079-a-guest-s-vault-key-in-two-halves.md) (its kept
`out-of-service` on one signature; its state stays superseded),
[0060](0060-the-administrators-keys.md) (a recovery key's use confirmed
without independence),
[0083](0083-the-incident-assistant.md) (an incident closed by one
administrator), [0096](0096-the-administrators-rights.md) (no co-signer;
an unlock a full administrator's act, as Q-486 as amended says),
[0097](0097-the-velocity-brake.md) (no consent of four eyes, no approval
form, no acknowledgement by a second person; the warning's reason),
[0154](0154-one-taxonomy-of-findings.md) (no approval between
administrators in operation),
[0276](0276-conflicts-one-judgement-over-claimed-objects.md) (CD-F4 (a)'s
four eyes on an acknowledgement),
[0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md)
(`out-of-service` on one signature),
[0378](0378-a-workload-keeps-durable-state-only-in-a-platform-service-or-an-acknowledged-volume.md)
(a start from a copy on one signature),
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(item 3's four eyes, item 11's co-signature) · **Research:** the
coordination's study report `onepermission-report.md` (sections 4 to 7)
and its maps `onepermission/{docs-map,code-map,briefs-map}.md`

## Context

Since 2026-12-16 (Q-480) a project with two or more administrators wanted
a second administrator's signature for every publication and every
weakening -- shortening retention, removing a backup target, lifting a
lock, acknowledging a weakening in force, changing the administrator list
-- and every machine refused a version that lacked it (`atomos-update`'s
`braked`). The velocity brake's blocks were released by four eyes (0097),
a use of the recovery key was confirmed by another administrator admitted
independently of it (Q-353, Q-384), an emergency act was to be approved by
a second administrator through `atomos approve` (D-20261227-0747-4), and
sites lost for ever were to be declared by two full administrators
(D-20261227-1526-36). Each area asked again who the second person is when
none is reachable, how a second key of one person counts
(D-20261223-0248, D-20261224-1353), and how a co-signer the actor added
yesterday is told apart.

The owner ended it on 2026-12-27 at about 19:12 (translated from the
German): "Let us drop it completely and simply go by permission ... only
warn when somebody has too few administrators, or has only one, and
really should have several because the infrastructure is large. But with
several -- that we leave out completely. It only leads to problems."

It ends the four eyes of Q-480, Q-481, Q-352, Q-353, Q-358, Q-384, Q-435,
Q-483, Q-486, Q-487, Q-488, Q-587 and Q-622, and the register's
D-20261224-1353, D-20261224-1355 (its four eyes), D-20261224-1452 (its last
clause), D-20261227-0747-4 and D-20261227-1526-36.

## Decision

1. **No act of atomos needs the approval, co-signature, release or
   confirmation of a second person.** Whoever holds the right an act asks
   ([0096](0096-the-administrators-rights.md)) does it alone, under their
   own signature: a publication, every weakening, a change of the
   administrator list (a second administrator added without the recovery
   key), an unlock (a full administrator's act, Q-486 as amended), a lift,
   a release of a suspension, a revocation or wipe of an infrastructure
   machine, a machine put out of service, sites declared lost
   (D-20261227-1912-4, D-20261227-1930). There is no mode "with several
   administrators".
2. **An act carries its actor's signature and no administrator's
   beside it**; a second administrator's signature on an act is refused
   where the act is read, so that the old form cannot be written again.
   Signatures that are not an administrator's consent stay: the device
   owner's where an act's kind asks it, the witnesses' and the majority's
   of the register (0379), the second signature scheme of a composite
   signature.
3. **The brake blocks no holder of `full`** (D-20261224-1452), on the
   machine as in the register: their acts past a limit are counted,
   recorded and alarmed (the machine's `exceeded`). An act of an
   administrator without `full` past its limit is refused and not logged;
   an administrator who holds `full` does it, if it is to be done, as an
   act of their own -- nobody releases another's act. Whether such an
   actor stays blocked until a holder of `full` lifts it (Q-481: "waiting
   releases nothing") is not changed by this record. The approval form of
   0097, its signature namespace `atomos-brake-approval`, `atomos approve`
   and `atomos publish --planned` have no use and are removed.
4. **A use of the recovery key, an emergency access, a tampering alarm and
   an act of a full administrator past a limit stay open until one
   administrator who holds `full` closes them**, by a signed word naming
   what was found and why; the actor, or the administrator a use admitted,
   may be that one. No independence is asked. **Closing ends the reminder,
   never the delivery:** every other administrator is told of the event,
   closed or not, with who closed it and why, so that nobody closes the
   alarm about their own act unseen.
5. **What protects instead of a second person stands unchanged:** every
   act signed and logged before it counts (0379, 0307); the five rights;
   the brake's counts, alarms and hard block for everyone without `full`;
   the alarm and the record of every security-critical act; Object Lock
   for backups (Q-467); the one recovery key (Q-384), the project's
   emergency sheet, which enters, replaces or stops a holder of `full` by
   a *succession* alone -- one act that grants the person it enters
   `full` and suspends, naming each, every admitted key that holds `full`,
   removing none -- never by a removal, a suspension or a renewal; any
   other administrator's key it removes, suspends or renews only where no
   key holding `full` stands admitted; it releases a suspension whatever
   stands, the way back in where a stolen key or a succession suspended
   every holder of `full`; for 30 days from a succession's logged time the
   administrator it entered cannot remove, narrow or renew away a key that
   held `full` before it, nor name another recovery key, so that the sheet
   stays the way back -- 0379's ground that it "counts as four eyes" is
   struck; at least two administrator keys on record (Q-645, M18.49),
   which serve getting back in and approve nothing; any full administrator
   suspending another's key at once and alone (D-20261224-1452-2); no
   delay before a security-relevant change takes effect (Q-480's own
   rule), but for the announced window before a succession takes effect,
   a condition of 1.0 (10-absencefence; until it lands a succession takes
   effect at once). *Amended 2026-12-31* (D-20261231-0245,
   D-20261229-2152-18 as amended; block onepermregister; decisions-r59
   R59-1): before, the recovery key here only released a suspension, and
   no delay stood before any act. The window departs from Q-480's rule;
   that is put to the owner (open question d59-1 and the root-1 addendum
   of 2026-12-31 02:27) and recorded here as D-20261231-0245 rules it.
6. **One warning on their number, `sole-owner-at-organisation-scale`:**
   raised where fewer than two different persons hold `full` in a project
   of the large tier -- 250 people or machines and more, Recommendation
   2003/361/EC, the coordinator's ruling of 2026-12-23 on roadmap M4.83 --
   held until acknowledged; its severity the risk matrix's (impact high
   against the large tier: critical). It counts persons -- the list's
   entries holding `full`, one per mail address -- never keys. "Too few"
   is read as fewer than the published guidance asks. Its reason is no
   longer a missing second signature but the two things one owner leaves
   without a second: nobody else notices what the one owner does, and
   nobody else can act when that owner is away or their key is lost (the
   rationale of control 1.1.3 of the CIS Microsoft 365 Foundations
   Benchmark, "between two and four global admins"; Google Workspace and
   Microsoft Entra likewise ask at least two such administrators). No
   standard asks more than two by size, so none is asked here. Its other
   side, too many holders of `full`, is D-20261225-0852's warning, built
   on the same count of persons (04-adminidentity).
7. **Nothing is kept for compatibility** ([0082](0082-no-compatibility-before-1-0.md)):
   the commands `atomos approve` and `atomos publish --planned`, the
   approval form, and every configuration key that names a second signer
   or an independence (`recovery.used[].confirmed`'s independence is
   dropped, the key stays) are removed; a removed key in a project file is
   refused at its line with an error naming this decision.

## Alternatives

| | Why not |
| --- | --- |
| Four eyes kept for publications alone | The owner: "with several -- we leave that out completely"; a publication is the act a second person was most often unreachable for |
| A delay before a weakening takes effect, in a second person's place | Q-480 forbids every delay before a security-relevant change takes effect; unchanged |
| A full administrator releasing another's blocked act | A release is a second person's approval of the act under another name |
| `atomos approve` kept as the actor's own release of their block | D-20261224-1452 blocks no holder of `full`, and only holders of `full` sign versions: nothing on a machine would ask it |
| A required hardware token for `full` | Rejected by the owner on 2026-12-12 (0057: "we have no FIDO2 keys"); planned as an option, never required; a warning for large projects is put to him (onepermission's report) |
| Three owners asked from the large tier, so that one away still leaves two | No published guidance asks it; CIS, Google and Microsoft ask two |
| The recovery key kept for the step from one administrator to two | Its only stated reason was "four eyes begin there" (0097, Q-480) |

## Consequences

- One stolen key of a full administrator, with its passphrase, does alone
  what needed two people: publish a version every machine accepts,
  shorten retention, remove a backup target, lift a lock, change the
  administrator list. What bounds it: the act is signed and logged before
  it counts and cannot be hidden; every other administrator is alarmed (at
  their next `atomos` run today, by mail once the alert bundler, roadmap
  M9.29, lands -- amended 2026-12-31: no Web Push, D-20261229-2100-5); any
  other full administrator suspends the key at once; the recovery key
  releases whoever the key suspended, and where the stolen key is the last
  that holds `full`, a succession by the recovery key suspends it and
  enters a new administrator, who for 30 days cannot remove the keys it
  suspended (amended 2026-12-31, D-20261231-0245: before, the recovery key
  re-admitted whoever the key removed); backups already in an Object Lock
  copy (M10.14, M10.25, not yet built) cannot be deleted before their time
  by anyone. Until that copy exists, retention shortened by such a key
  thins older backups away.
- A project of one person loses nothing; a project of several gains acts
  that never wait for a person who is not there.
- Until the removal blocks land, the code on develop still asks the
  consents this record ends (`atomos-brake`'s four eyes, `atomos approve`,
  the register's `Need::Four`); the records, the questions, the roadmap,
  the specification and the manual say this record's rule from its
  recording on, and each removal block names it.
- Reversing it would bring back a second signature on every act this
  record lists, and the questions of reachability it ended.
