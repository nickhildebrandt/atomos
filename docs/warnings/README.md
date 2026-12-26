# Findings

Every finding an atomos command raises is one entry of one catalogue
(CONTRIBUTING §6a, the owner's rule of 2026-10-18;
[decision 0154](../decisions/0154-one-taxonomy-of-findings.md), which
succeeds [decision 0042](../decisions/0042-the-warnings-catalogue.md)): an
identifier, a category, a kind, and a page here that says what it says, why
it is raised and what to do. A command says each with its identifier --

```
warning[clients-not-isolated]: the clients of "lan" reach each other unfiltered (networks.isolation, line 9): it carries every device it hands an address to, ...
```

-- all of them together at the end of what it says, and the build's record
keeps them, each with its subject ([the record](../build/manifest.md)). A
finding without an entry, or an entry nothing raises, is a defect the `docs`
stage refuses.

## Four kinds

Every finding is of exactly one kind (the owner, 2026-12-20, 22:38 to
23:12):

**Amended 2026-12-28** (the coordinator's ruling on devicekeypassphrase):
one held entry is said without holding where its facts hold nothing --
[`unbuilt-tpm-staging`](unbuilt-tpm-staging.md) holds the build of a
machine its TPM opens, and is said alone, holding nothing, where a
passphrase or the hypervisor opens the vault, which no installer takes
either until 06-setupseals ends both. Such a finding is said as
`warning[<id>]`, recorded so (`said_alone` in [the record](../build/manifest.md)),
and acknowledged by nothing: an acknowledgement of it is refused as
[`acknowledged-but-not-raised`](acknowledged-but-not-raised.md).

| Kind | Stops the command | Acknowledged | Said as |
| --- | --- | --- | --- |
| **Held until acknowledged** | `validate` and `build` -- and the installer, for the hardware -- until the configuration acknowledges it | in the configuration, with a reason, bound to its subject | `warning[<id>]`, grey once acknowledged |
| **Operational** | never by itself | never: it is recorded with the run, signed where its record is, and shown | `warning[<id>]` |
| **Information** | never | never | `note[<id>]` |
| **Refused** | always: an error at its line | never | `error[<id>]` |

1. **Held until acknowledged** -- a finding about the configuration's
   described desired state: everything about security, everything unclear,
   everything that does not work, everything that leaves the machine less
   reliable or less correct than it could be. The command stops until the
   file whose line raised it acknowledges it with a reason
   ([below](#acknowledging-a-finding)). There is no tier of recommendations
   that lets a security point pass: a security recommendation is a held
   finding.
2. **Operational** -- what the operation met rather than what the
   configuration describes: one build's archive answer, the cache, a key's
   days, the vault's entries, a use of the recovery key, a test that could
   not run, a scan that could not assess. An acknowledgement is for the
   described desired state alone, so none answers it: it is recorded with
   the run -- the build's record, which the build signs with its image where
   it signs one -- and shown by the command that met it; `atomos doctor`
   and the monitoring show them once they read the records (roadmap
   M3.113). Where two administrators confirm each other in operation -- a
   use of the recovery key confirmed by another one admitted independently
   of it -- they do so in the operation itself, never by an
   acknowledgement; with one administrator, nothing blocks.
3. **Information** -- what has no bearing on security, reliability or
   correctness: a very small group, said as `note[<id>]`.
4. **Refused** -- what cannot work: an error at its line, never
   acknowledged, said as `error[<id>]`. The configuration's errors are
   entries here, as every error of a command is to be (roadmap M3.114,
   [decision 0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)'s
   E1): a file that does not fit the schema
   ([`schema-mismatch`](schema-mismatch.md)), a value refused on its own
   terms ([`value-refused`](value-refused.md)), declarations that
   contradict each other ([`contradiction`](contradiction.md)), a choice
   not written ([`choice-not-written`](choice-not-written.md)), a held
   finding no acknowledgement answers
   ([`finding-not-acknowledged`](finding-not-acknowledged.md)), an
   acknowledgement that answers nothing
   ([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)), and
   the hardware's refusals that `atomos doctor` says one per shortfall
   ([`below-image-minimum`](below-image-minimum.md),
   [`secure-boot-not-enforced`](secure-boot-not-enforced.md)).

Errors and information are entries of the catalogue as warnings are, each
with its page, and said with its identifier -- `error[<id>]`,
`note[<id>]` -- so that a person can look it up.

**What a running machine says** is no finding of this catalogue but a
message of the journal's ([decision
0256](../decisions/0256-one-standard-of-logging-and-diagnosis.md)): found
by its `MESSAGE_ID`, explained by `journalctl -x`, and described in the
form of these pages on [the journal's messages](journal/README.md). A name
is used once among both; where a message sees the state a finding here
says, it names the finding instead of explaining it again.

**The risk analysis decides whether a finding exists and how it is worded,
never that an existing one stops being held.** A weakening the file writes
-- root over SSH, `dnssec: false`, `tls_name: none`, `external: true` -- is
held on every machine that writes it. A finding about a circumstance exists
where the analysis requires what it misses
([the risk analysis](../schema/rules.md)): a pool's redundancy where others
depend on the machine (`pool-without-integrity`; a machine nobody else
depends on needs no mirror, Q-337), a backup where it keeps data
(`data-without-backup`), a second owner where the project is large,
250 people or machines or more (`sole-owner-at-organisation-scale`; for a
household, a handful of people or an enterprise short of large, one owner
is appropriate and nothing is said), no more owners than four at any
scale (`too-many-owners`; where every administrator of three or more
holds `full`, a hint, `every-administrator-an-owner`), the Management
Plane off the perimeter where a machine of the project stands off it
(`plane-on-the-perimeter`), a test of its behaviour for each application
of the project's own where the machine's risk is elevated (`medium`) or
above (`application-without-tests`; decision 0277 §9), a second power
feed and a second switch where machines others depend on share one and
the project's scale makes it severe (`single-power-feed`,
`single-switch`; Q-613 -- one finding for the place they share, naming
each machine). The hardware is
judged by the places that know it alone -- the installer and `atomos
doctor` -- never by a build.

Nothing is of two kinds, and one root cause is one finding. The catalogue
was audited for findings that overlap or mean the same (2026-12-11, and
2026-12-20 for the kinds): those the services and apps left with were
removed with them, `service-on-the-internet` became
`reached-from-the-internet` (M3.28), and of the ones that look alike each
answers another situation with another remedy -- `archive-not-asked` (an
earlier answer stood in), `archive-never-answered` (there was none),
`packages-not-checked` (no module said where it installs from),
`indexes-unread` (the indexes could not be read) and `lock-behind-archive`
(the archive answered, with a state newer than the lock list's) are raised
by exclusive states of one build, and `mirror-passed-over` (a mirror's answer
was refused and Debian's network answered in its place) and `mirror-behind` (the
named mirror is more than a week behind) beside any of them;
`not-tested` (no test could run) and `prober-doubts-itself` (a test ran, and
the machine that asks did not hold its own claims) by a test that did not
run and one that did; `pool-without-integrity` (one copy of a pool's
blocks) and `data-without-backup` (no copy of its data elsewhere) by two
missing copies, each with its own remedy; `data-without-backup` (a machine's
pools with no hub that pulls them) and `not-backed-up` (an entry of the
project its own line writes out of the backup) by a missing hub and a line
that declines it; and `clients-isolated-on-a-wire` (clients kept apart only
as far as the switch keeps its ports apart) and `single-switch` (machines
others depend on lost with one switch) by two things a switch does, its
separation and its staying up.

## The categories

| Category | What it is about |
| --- | --- |
| security | The machine is less safe than it could be, or than it looks |
| reliability | The machine or its data survives less than it could: a fault, a lost disk, a lost site |
| configuration sense | The configuration says something it likely does not mean, or that the machine cannot keep |
| not built yet | What the configuration says and nothing builds yet |
| the run | What a command met on the machine it ran on, or did on its own: the archive, the cache, the files beside the configuration |
| the hardware | A machine's hardware below what its image recommends, or a finding of a rule of the hardware's ([the requirements](../requirements.md)): raised where the hardware is known -- by `atomos install`, `atomos doctor` and, for the dimensions, the machine before an update -- never by a build, and only on facts read where they are authoritative; `atomos install` writes nothing until it is acknowledged. Below the image's minimum, or with Secure Boot not enforced, it is refused |
| the test | What a test could not show |
| the scan | What a vulnerability scan could not show: a verdict it does not hold on all of an image |

## Severity

Every held finding carries a severity -- low, medium, high or critical,
the qualitative words of CVSS v4.0 -- weighed by the risk analysis (Q-617,
roadmap M4.83). It is a property of the finding, so that the order a
person sees says what to mend first; three things make it, every one a
known fact and none a role a machine is said to have (the owner's
decisions of 2026-12-23, 08:28 and 08:52):

- **Its own impact**: what the finding puts at stake on the machine by
  itself, its entry's -- the table below, in the steps of NIST SP 800-30
  Rev. 1 (Appendix H: limited, serious, severe, catastrophic) -- so that an
  SSH port the internet reaches stands above a resolver that checks no
  signatures on the same machine.
- **The machine's exposure**: how the internet reaches it, the traffic of
  other machines it carries, the data it keeps
  ([the risk analysis](../schema/rules.md)). Where that comes to high or
  more, it raises every finding of the machine one step, critical at most
  -- the order of its findings stays theirs.
- **The scale** of its project: the people of all its sites together and
  its machines -- a pair's two members two, a class's devices counted as
  its people -- the greater of the two in the tiers of the European
  Commission's Recommendation 2003/361/EC: micro (fewer than 10), small
  (fewer than 50), medium-sized (fewer than 250), large.

The severity is the impact, so raised, against the tier, in one risk
matrix after NIST SP 800-30 Rev. 1 (Appendix I, Table I-2):

| Impact | Micro | Small | Medium-sized | Large |
| --- | --- | --- | --- | --- |
| low | low | low | medium | medium |
| medium | low | medium | medium | high |
| high | medium | medium | high | critical |
| critical | high | high | critical | critical |

A finding about the project as a whole is weighed by the project alone, so
that every machine says it with one severity: its owners' impact against
the project's tier, which no machine's exposure raises
([`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md),
[`too-many-owners`](too-many-owners.md)).
A finding of a place's single point of failure is weighed by the most
exposed of the machines it names, so that each says it with one severity
too ([`single-power-feed`](single-power-feed.md)).
What an operation met -- an archive, a key's days, a test -- carries none;
a vulnerability's own rating is mapped onto the same four words by one
table ([the scan](../build/scan.md)), and weighed by the software-advisory
step as an entry's impact is: its rating's severity -- critical for an
urgent one -- raised by the machine's exposure, against its project's tier
([the step's levels](../build/scan.md#the-software-advisory-step)).

**A severity never changes a finding's kind, nor whether it holds**
([decision 0154](../decisions/0154-one-taxonomy-of-findings.md), Q-479):
a low held finding stops the command as a critical one does. The stop
says it beside each finding (`= severity: high`), and `--json` carries it.

Each held entry's own impact:

| Entry | Own impact |
| --- | --- |
| [`clients-not-isolated`](clients-not-isolated.md) | medium |
| [`external-administrator`](external-administrator.md) | high |
| [`brake-raised`](brake-raised.md) | medium |
| [`passwords-below-standard`](passwords-below-standard.md) | medium |
| [`session-opens-unasked`](session-opens-unasked.md) | high |
| [`plane-on-the-perimeter`](plane-on-the-perimeter.md) | high |
| [`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md) | high |
| [`too-many-owners`](too-many-owners.md) | medium |
| [`root-over-ssh`](root-over-ssh.md) | high |
| [`service-granted`](service-granted.md) | medium |
| [`service-as-root`](service-as-root.md) | critical |
| [`updates-by-stick-alone`](updates-by-stick-alone.md) | high |
| [`brake-evidence-without-end`](brake-evidence-without-end.md) | low |
| [`reached-from-the-internet`](reached-from-the-internet.md) | critical |
| [`pool-on-external-disks`](pool-on-external-disks.md) | medium |
| [`dns-without-dnssec`](dns-without-dnssec.md) | low |
| [`dns-in-the-clear`](dns-in-the-clear.md) | medium |
| [`older-cryptography-excepted`](older-cryptography-excepted.md) | medium |
| [`pppoe-password-in-the-clear`](pppoe-password-in-the-clear.md) | medium |
| [`threat-feed-left-out`](threat-feed-left-out.md) | low |
| [`state-in-memory`](state-in-memory.md) | low |
| [`receiver-outside-retention`](receiver-outside-retention.md) | low |
| [`pool-without-integrity`](pool-without-integrity.md) | high |
| [`pool-redundancy-lowered`](pool-redundancy-lowered.md) | high |
| [`pool-headroom-lowered`](pool-headroom-lowered.md) | medium |
| [`dataset-metadata-less-redundant`](dataset-metadata-less-redundant.md) | low |
| [`data-without-backup`](data-without-backup.md) | high |
| [`backups-held-once`](backups-held-once.md) | medium |
| [`local-state`](local-state.md) | medium |
| [`database-migrates-at-start`](database-migrates-at-start.md) | medium |
| [`database-password`](database-password.md) | medium |
| [`secret-in-environment`](secret-in-environment.md) | medium |
| [`secret-in-public-variable`](secret-in-public-variable.md) | high |
| [`not-backed-up`](not-backed-up.md) | high |
| [`metrics-bypasses-login`](metrics-bypasses-login.md) | high |
| [`metrics-bearer-token`](metrics-bearer-token.md) | medium |
| [`metrics-series-limit-raised`](metrics-series-limit-raised.md) | low |
| [`unlock-key-without-escrow`](unlock-key-without-escrow.md) | high |
| [`application-without-tests`](application-without-tests.md) | medium |
| [`single-power-feed`](single-power-feed.md) | medium |
| [`single-switch`](single-switch.md) | medium |
| [`state-set-again-at-start`](state-set-again-at-start.md) | low |
| [`location-on-google-maps-only`](location-on-google-maps-only.md) | low |
| [`dns-server-answered-here`](dns-server-answered-here.md) | low |
| [`contact-named-like-a-person`](contact-named-like-a-person.md) | low |
| [`conflict-displacement`](conflict-displacement.md) | medium |
| [`conflict-unknown`](conflict-unknown.md) | medium |
| [`dataset-uncompressed`](dataset-uncompressed.md) | low |
| [`unbuilt-tpm-staging`](unbuilt-tpm-staging.md) | high |
| [`unbuilt-receiver`](unbuilt-receiver.md) | high |
| [`unbuilt-telemetry`](unbuilt-telemetry.md) | low |
| [`unbuilt-password-policy`](unbuilt-password-policy.md) | medium |
| [`unbuilt-workloads`](unbuilt-workloads.md) | medium |
| [`unbuilt-roles`](unbuilt-roles.md) | low |
| [`unbuilt-encrypted-home`](unbuilt-encrypted-home.md) | medium |
| [`unbuilt-observation`](unbuilt-observation.md) | low |
| [`below-recommended-memory`](below-recommended-memory.md) | medium |
| [`below-recommended-processors`](below-recommended-processors.md) | low |
| [`below-recommended-capabilities`](below-recommended-capabilities.md) | medium |
| [`below-recommended-disks`](below-recommended-disks.md) | medium |
| [`below-recommended-ports`](below-recommended-ports.md) | low |
| [`known-vulnerability`](known-vulnerability.md) | critical, as every urgent finding weighs |
| [`vulnerable-package`](vulnerable-package.md) | high, where nothing weighed it; the step weighs it as its most severe vulnerability's rating on the machine, a weight `risk::judged` keeps |
| [`software-against-principles`](software-against-principles.md) | medium |
| [`browser-behind`](browser-behind.md) | high, critical where a release it lacks is due at once, as every urgent finding weighs |
| [`processor-vulnerable`](processor-vulnerable.md) | high |
| [`memory-readable-after-reset`](memory-readable-after-reset.md) | medium |
| [`graphics-refused-by-memory-encryption`](graphics-refused-by-memory-encryption.md) | medium |
| [`supplier-document-unassessed`](supplier-document-unassessed.md) | high |
| [`scanner-results-open`](scanner-results-open.md) | high |
| [`device-without-driver`](device-without-driver.md) | medium |

## Acknowledging a finding

A held finding is acknowledged in the configuration: by its identifier,
only with a reason beside it (Q-225), and -- where its entry raises one for
each of several things on a machine, a pool, a network, an account --
naming the one it answers as its `subject`, the catalogue's last column.
The acknowledgement is one for every producer of findings -- the
configuration's, a conflict's, a vulnerability's statement (roadmap
M3.114, M4.83) -- and may be bound to the facts it was given for and to a
time:

```yaml
acknowledge:
  - warning: clients-not-isolated
    subject: lan
    digest: dc5411759ef9840eecf76151abecea530c73a4544994635c4d2223b4185e42f3
    because: the desk phones send their calls to each other directly
    expires: 2027-06-30
```

- `digest`, required of every finding of the configuration: SHA-256 of the
  finding named by its parts, in atomos's one framing of such a name
  (CONTRIBUTING.md §13: each part length-prefixed, after the domain
  `"atomos finding facts"`) -- its identifier, its subject and its facts,
  what its producer names it raised for, the ports, the setting, the
  accounts, never its wording or its line; for a finding raised at a line
  of the project's file, the project's name among them, so that an
  acknowledgement copied with a project's file into another project
  answers nothing there -- as 64 lower-case hexadecimal
  digits, which the refusal
  [`finding-not-acknowledged`](finding-not-acknowledged.md) prints to copy
  as `digest: <hex>`. The acknowledgement answers those facts alone, and
  lapses the day they change: a port added to a service, another owner,
  another feed left out. One without a digest answers nothing, and the
  stop names the digest to write (evening item 3.4 (a)). A finding of the
  hardware is acknowledged for no facts: its record keeps the reason
  alone, and a digest there is refused.
- `expires`, optional: its last day, `YYYY-MM-DD`. From the day after,
  the finding holds again.

A lapsed acknowledgement answers nothing, and the command stops at the
finding again, saying why: `its acknowledgement answers it no more: it
names no digest of the facts it answers ...`, `... the facts it was given
for have changed: ...`, or `... it expired on 2027-06-30`. A digest that is
not 64 lower-case hexadecimal digits, and an `expires` that is no day, are
refused at their line. Who signed an acknowledgement, and a supplier's
signed statement that proposed one, are the project's ledger's to record,
never written in a file.

`because` is required, and is a sentence -- three words at the least; an
acknowledgement without one is refused, and so is one of a finding that is
not held, one of an identifier that is no finding at all, one without the
subject its entry has, one with a subject its entry has not, and a second
one of the same finding and subject. An acknowledgement answers its own
subject's finding alone: one pool's reason never silences another pool's,
nor one added later. An acknowledged finding is not said as a warning any
more: the command says it grey, as acknowledged, with its reason --
`warning[<id>] acknowledged: <because>` -- so that what is deliberate stays
in sight without standing where what is not stands, and the record keeps
both. One that nothing raises is refused,
[`acknowledged-but-not-raised`](acknowledged-but-not-raised.md), by the
first command that knows every finding of its entry: each entry says where
its findings are first known -- the configuration, which `validate` and
`build` read alike, so both refuse it on one path; the tree the build
assembles, so only the build can (none is held today); the finished image
held to the advisory feeds, so only the software-advisory step can
(`known-vulnerability`, `vulnerable-package`,
`software-against-principles`, `browser-behind`, [decision
0162](../decisions/0162-one-software-advisory-step.md)), and only where it
assessed every image against today's feeds -- an
acknowledgement of it changes nothing of the image, and the step alone runs
again; or the hardware, which only a place that knows the machine's
hardware raises, and neither `validate` nor a build ever does.

A held finding not acknowledged stops the command, every one at once, each
with the acknowledgement to copy:

```
error[finding-not-acknowledged]: gw.atomos.yaml: warning[pool-without-integrity] holds the build until it is acknowledged
 --> gw.atomos.yaml, line 12, pools.disks
  = the pool "data" is one disk (pools.disks, line 12), which finds its checksum errors and does not repair them ...
  = severity: high -- what is at stake on the machine, against its project's scale
  = mend it -- docs/warnings/pool-without-integrity.md says how -- or acknowledge it in the machine's file, with why it is right anyway:
      acknowledge:
        - warning: pool-without-integrity
          subject: data
          digest: 3f9a...c1
          because: <why it is right anyway>
```

`validate` and `build` stop at what the configuration raises by itself,
before anything is built; the build stops again, before anything is packed,
at what only its tree shows -- an account's id the image held -- and at an
acknowledgement that answered nothing.

**Each file acknowledges what is raised at its own lines.** The project's
file has an `acknowledge` of its own, held to the same rules: it answers a
finding raised at one of its lines -- `clients-not-isolated` at a
network's `isolation`, for every machine that provides the network -- and
nothing a machine's own lines raise, which that machine's file
acknowledges. A machine's file may acknowledge for itself what the project's
lines raise in its build. A machine's acknowledgement that answers nothing is
refused by `validate` and the build alike, as the paragraph before says;
the project's, by `atomos validate` of the whole project, which knows every
machine's -- one machine of it cannot say what the others raise.

A finding that went with what it was about is **raised no more**, and an
acknowledgement of it is refused saying why, so that the line is taken out
rather than left to answer nothing:

| Identifier | Raised no more because |
| --- | --- |
| `large-boot-image` | No boot image carries its system: there is no network boot (Q-404, [decision 0063](../decisions/0063-one-machine-type.md)), and every machine reads its system from its slot |
| `databases-in-memory` | No machine runs a PostgreSQL of its own: PostgreSQL runs only through CloudNativePG in k3s (Q-362, the owner's decision of 2026-12-16; [roadmap M5.9](../planning/roadmap.md)) |

## Findings for code scanning

`atomos validate`, `atomos build` and `atomos test` write the findings they
say as SARIF 2.1.0 where `--report sarif=<file>` asks, so that a forge's code
scanning shows each on the line of the file that raised it
([decision 0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
R9; roadmap M4.106) -- whether the configuration holds or not:

```
atomos validate --report sarif=findings.sarif
```

- **Each finding a result, each entry a rule**: the rule's identifier is the
  entry's, the name of its page here, and its description the entry's
  title; a finding of security carries the tag `security`. Its level is
  the word the command labels it with -- `error` for a refusal and for a
  finding the command stopped at, `warning` for what is held or met,
  `note` for information -- and its severity, where the risk analysis
  weighed one, a property beside it. A finding said and then stopped at is
  one result, an error.
- **At its line**: the file a person edits -- the machine's, or the
  project's for a value the machine takes from it -- by a path relative to
  the folder the command ran in (`%SRCROOT%`, written as that folder's
  `file:` URI), its line and column counted in characters, and the field
  that raised it. A forge reads the paths from the repository's root: run
  the command there. A finding of no line is shown at its file's first, as
  GitHub takes no result without one; a choice not written at the line it
  goes after.
- **One identity across runs**: the file, the entry and the subject -- what
  an acknowledgement answers; of an entry without subjects the field that
  raised it, else its words -- never the line, so that a line added above
  it is still the same finding (`partialFingerprints`,
  `atomosFinding/v1`).
- **An acknowledged finding is suppressed**, `external`, with the
  configuration's reason as its justification; one an acknowledgement
  answers no more says why, and is not.
- **The most severe first**: errors, then warnings by severity, then notes;
  GitHub keeps the first 5,000 results of a run.
- **A need of a module no machine meets** refuses the project as a finding
  it stopped at does: the run ended as asked, and the need, which has no
  line, is an error beside the run (`toolExecutionNotifications`).
- **A run that failed otherwise** -- a disk full, a claim of a test that did
  not hold -- after it judged every machine it read lists all it found and
  says that it failed (`executionSuccessful: false`, and why). One that
  failed before has not found all there is: it writes no report, leaves an
  earlier one as it was, and says so, so that a forge closes nothing it did
  not look at again.
- **One category per command and what it was asked** (the word atomos,
  a space, then the command and what it was asked:
  `build/machines/gw.atomos.yaml/` for the build of that machine,
  `validate/` for the folder it runs in): a forge keeps the last upload of each category, so that the
  reports of two machines or two projects, each a job of its own, never
  take each other's place, and the findings of `validate` and `build` of
  one project are shown side by side.

`atomos scan` writes none: decision 0281's R9 asks SARIF of `validate`,
`build` and `test` alone. Whether the software-advisory step writes the
findings of a finished image as SARIF too is open until the step runs after
every build (roadmap M0.34).

## Below the recommendation

Five held findings say that a machine has less of one part than its image
recommends, and each says what the image recommends and what the machine
has: [its capabilities](below-recommended-capabilities.md), [its
disks](below-recommended-disks.md), [its memory](below-recommended-memory.md),
[its network ports](below-recommended-ports.md) and [its
processors](below-recommended-processors.md). What they share is said here.

They are raised where the machine's hardware is known: by `atomos install`
before it writes anything, by `atomos doctor`, and on the machine before an
update is written -- never by a build, which knows no machine's hardware
([the requirements](../requirements.md), [decision
0099](../decisions/0099-hardware-requirements-per-image.md)).

Below the image's *minimum* none of them is raised: the installer refuses
the machine, and the machine refuses an update that needs more than the
version it runs, as the image would not run there.

Each is acknowledged in the machine's file, with why this machine is right
anyway. `atomos install` writes nothing until it is. The build's record
carries the acknowledgement, so `atomos doctor` says it as the installer
does. On the machine, an update below the recommended level is written all
the same and each shortfall said in the journal -- unacknowledged where the
new version raises its recommended level, since the acknowledgements are
those of the configuration the machine was installed from.

## What a running machine checks

A running machine judges itself by entries of the same catalogue, each an
operational finding with its check: the item of the machine's status it
belongs to, the bounds or states it is judged by, and what to do at each verdict
(roadmap M7.18,
[decision 0302](../decisions/0302-what-a-machine-says-of-itself.md)). Their
pages, generated from the catalogue with the one table of thresholds, are
[the runtime checks](runtime/README.md); their identifiers share the one
space of the identifiers here.

## The catalogue

| Identifier | Category | What it says | Kind | Subject |
| --- | --- | --- | --- | --- |
| [`clients-not-isolated`](clients-not-isolated.md) | security | A network's clients reach each other unfiltered | held until acknowledged | network |
| [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md) | security | Clients kept apart on a wire depend on the switch | operational | -- |
| [`control-plane-at-the-switch`](control-plane-at-the-switch.md) | security | A served network's link is guarded by the switch | operational | -- |
| [`instance-root-not-made`](instance-root-not-made.md) | security | The project's machines are to trust a root that is not made yet | operational | -- |
| [`ca-root-ending`](ca-root-ending.md) | security | The project's CA root ends within two months, or has ended | operational | -- |
| [`issuing-intermediate-ending`](issuing-intermediate-ending.md) | security | A machine's issuing intermediate ends within thirty days | operational | -- |
| [`issuing-intermediate-ended`](issuing-intermediate-ended.md) | security | A machine's issuing intermediate has ended | operational | -- |
| [`vault-entry-unused`](vault-entry-unused.md) | security | The project's vault holds an entry no machine refers to | operational | -- |
| [`zfs-device-open`](zfs-device-open.md) | security | ZFS's device stays open to every account where the backup acts on the pools | operational | -- |
| [`external-administrator`](external-administrator.md) | security | An administrator is none of the organisation's staff | held until acknowledged | administrator |
| [`brake-raised`](brake-raised.md) | security | A limit of the velocity brake is raised above atomos's default | held until acknowledged | limit, by its field and window -- `brake.deletions per hour` |
| [`passwords-below-standard`](passwords-below-standard.md) | security | A person's password may be shorter than the standard's fifteen characters | held until acknowledged | -- |
| [`session-opens-unasked`](session-opens-unasked.md) | security | A person's desktop session opens at boot with nothing asked | held until acknowledged | -- |
| [`plane-on-the-perimeter`](plane-on-the-perimeter.md) | security | The Management Plane runs on the perimeter, where another machine could carry it | held until acknowledged | -- |
| [`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md) | security | Fewer than two owners administer a large project | held until acknowledged | -- |
| [`too-many-owners`](too-many-owners.md) | security | More than four owners administer the project | held until acknowledged | -- |
| [`every-administrator-an-owner`](every-administrator-an-owner.md) | security | Every administrator of the project holds `full` | information | -- |
| [`administrator-not-admitted`](administrator-not-admitted.md) | security | An administrator's entry is not admitted and is not in force | operational | -- |
| [`administrator-key-expiring`](administrator-key-expiring.md) | security | An administrator's key expires within a month | operational | -- |
| [`administrator-key-expired`](administrator-key-expired.md) | security | An administrator's key has expired and signs nothing new | operational | -- |
| [`own-administrator-key-expiring`](own-administrator-key-expiring.md) | security | Your own administrator key expires within a month, or has expired | operational | -- |
| [`recovery-key-used`](recovery-key-used.md) | security | The recovery key was used, and no owner has confirmed it | operational | -- |
| [`emergency-sheet-outdated`](emergency-sheet-outdated.md) | security | The emergency sheet says what the project no longer is | operational | -- |
| [`register-right-unknown`](register-right-unknown.md) | security | The admission register grants a right this version does not know | operational | -- |
| [`ssh-host-certificate-ending`](ssh-host-certificate-ending.md) | security | A machine's SSH host certificate ends within two months, or it ships none | operational | -- |
| [`vault-not-opened`](vault-not-opened.md) | security | The machine's vault did not open: it runs without its secrets | operational | -- |
| [`authority-ending`](authority-ending.md) | security | An organisation's authority the project names ends within two months | operational | -- |
| [`root-over-ssh`](root-over-ssh.md) | security | Root may log in over SSH, by key | held until acknowledged | -- |
| [`service-granted`](service-granted.md) | security | A service of the project's is granted more than the baseline | held until acknowledged | service and grant -- `tunnel CAP_NET_ADMIN` |
| [`service-as-root`](service-as-root.md) | security | A service of the project's runs as root, an administrator of the machine | held until acknowledged | service |
| [`updates-by-stick-alone`](updates-by-stick-alone.md) | security | Versions reach the machine by an installer stick alone | held until acknowledged | -- |
| [`brake-evidence-without-end`](brake-evidence-without-end.md) | security | The velocity brake's evidence is kept without end, as nothing sets the clock | held until acknowledged | -- |
| [`reached-from-the-internet`](reached-from-the-internet.md) | security | The internet reaches something that has no business there | held until acknowledged | thing the internet reaches -- `ssh`, `updates`, or a service, `service web` |
| [`pool-on-external-disks`](pool-on-external-disks.md) | security | A pool's disks may be ones anybody can take out | held until acknowledged | pool |
| [`dns-without-dnssec`](dns-without-dnssec.md) | security | Names are passed on without their signatures checked | held until acknowledged | -- |
| [`dns-in-the-clear`](dns-in-the-clear.md) | security | The resolvers upstream are asked in the clear | held until acknowledged | -- |
| [`older-cryptography-excepted`](older-cryptography-excepted.md) | security | A server or a site is let in without a post-quantum key exchange | held until acknowledged | server or site, by its name -- `s3.storage.example.net` |
| [`pppoe-password-in-the-clear`](pppoe-password-in-the-clear.md) | security | A PPPoE session may send its password in the clear | held until acknowledged | network |
| [`threat-feed-left-out`](threat-feed-left-out.md) | security | A free threat feed is left out of the project's threats | held until acknowledged | -- |
| [`state-in-memory`](state-in-memory.md) | security | What the machine keeps is in memory, and lost at every reboot | held until acknowledged | -- |
| [`receiver-outside-retention`](receiver-outside-retention.md) | security | The security receiver keeps what it is sent beyond the project's retention | held until acknowledged | -- |
| [`archive-not-asked`](archive-not-asked.md) | security | The archive could not be asked: security updates since may be missing | operational | -- |
| [`archive-never-answered`](archive-never-answered.md) | security | The archive has never answered on this machine | operational | -- |
| [`packages-not-checked`](packages-not-checked.md) | security | Packages from the cache were not checked against the archive | operational | -- |
| [`packages-without-checksum`](packages-without-checksum.md) | security | Installed packages are recorded without a checksum | operational | -- |
| [`lock-behind-archive`](lock-behind-archive.md) | security | The lock list is behind the archive: updates published since are not in the image | operational | -- |
| [`mirror-behind`](mirror-behind.md) | security | The mirror of Debian's archive the build machine names is more than a week behind | operational | -- |
| [`mirror-passed-over`](mirror-passed-over.md) | security | A mirror of Debian's archive gave an answer the build did not take | operational | -- |
| [`write-foreign`](write-foreign.md) | security | A file under a name atomos writes was not written by atomos for this user | operational | -- |
| [`pool-without-integrity`](pool-without-integrity.md) | reliability | A pool finds its checksum errors and does not repair them | held until acknowledged | pool |
| [`pool-redundancy-lowered`](pool-redundancy-lowered.md) | reliability | A pool survives fewer failed disks than the standard | held until acknowledged | pool |
| [`pool-headroom-lowered`](pool-headroom-lowered.md) | reliability | A pool keeps a written share of itself free, not its medium's | held until acknowledged | pool |
| [`dataset-metadata-less-redundant`](dataset-metadata-less-redundant.md) | reliability | A dataset keeps only some of its metadata twice | held until acknowledged | dataset, as ZFS names it -- `data/odd` |
| [`data-without-backup`](data-without-backup.md) | reliability | The machine keeps data, and nothing backs it up | held until acknowledged | -- |
| [`backups-held-once`](backups-held-once.md) | reliability | The site's backups are held in one copy, here | held until acknowledged | -- |
| [`local-state`](local-state.md) | reliability | A workload keeps its state on a local volume and runs once | held until acknowledged | workload |
| [`database-migrates-at-start`](database-migrates-at-start.md) | security | A workload migrates its database itself, as the database's owner | held until acknowledged | workload |
| [`database-password`](database-password.md) | security | A database takes a password from an outside system | held until acknowledged | database |
| [`secret-in-environment`](secret-in-environment.md) | security | A workload's variable holds a secret's value | held until acknowledged | workload |
| [`secret-in-public-variable`](secret-in-public-variable.md) | security | A workload's secret goes under a name its framework makes public | held until acknowledged | workload |
| [`not-backed-up`](not-backed-up.md) | reliability | An entry that keeps data is written out of the backup | held until acknowledged | entry |
| [`metrics-bypasses-login`](metrics-bypasses-login.md) | security | A workload's metrics are read past its login | held until acknowledged | workload |
| [`metrics-bearer-token`](metrics-bearer-token.md) | security | A workload's metrics are read with a bearer token | held until acknowledged | workload |
| [`metrics-series-limit-raised`](metrics-series-limit-raised.md) | reliability | A workload may keep more series than the standard | held until acknowledged | workload |
| [`unlock-key-without-escrow`](unlock-key-without-escrow.md) | reliability | The machine's unlock key is escrowed nowhere: its TPM alone holds it | held until acknowledged | -- |
| [`application-without-tests`](application-without-tests.md) | reliability | An application of the project's own has no test of its behaviour | held until acknowledged | service |
| [`single-power-feed`](single-power-feed.md) | reliability | Machines others depend on draw from one power feed | held until acknowledged | place -- a site, `site berlin`, or a room of one, `room berlin/server-room` |
| [`single-switch`](single-switch.md) | reliability | Machines others depend on reach their networks through one switch | held until acknowledged | place -- a site, `site berlin`, or a room of one, `room berlin/server-room` |
| [`state-set-again-at-start`](state-set-again-at-start.md) | reliability | A person's own file or service sets a persistent place's state at every start | held until acknowledged | file |
| [`acknowledged-but-not-raised`](acknowledged-but-not-raised.md) | configuration sense | A finding is acknowledged that nothing raises | refused | -- |
| [`schema-mismatch`](schema-mismatch.md) | configuration sense | A file does not fit the configuration's schema | refused | -- |
| [`value-refused`](value-refused.md) | configuration sense | A value is refused on its own terms | refused | -- |
| [`contradiction`](contradiction.md) | configuration sense | Declarations contradict each other | refused | -- |
| [`choice-not-written`](choice-not-written.md) | configuration sense | A choice the configuration has to make is not written | refused | -- |
| [`finding-not-acknowledged`](finding-not-acknowledged.md) | configuration sense | A held finding is not acknowledged | refused | -- |
| [`another-machine-refused`](another-machine-refused.md) | configuration sense | Another machine's file is refused, and tells this one nothing | operational | -- |
| [`location-on-google-maps-only`](location-on-google-maps-only.md) | configuration sense | Google's terms allow the positions it finds on Google's maps alone | held until acknowledged | -- |
| [`dns-server-answered-here`](dns-server-answered-here.md) | configuration sense | A DNS server a route reaches is answered for by this machine | held until acknowledged | route, by its networks -- `lan->dmz` |
| [`contact-named-like-a-person`](contact-named-like-a-person.md) | configuration sense | An emergency contact reads like a person's name | held until acknowledged | emergency contact, by its duty or mail address |
| [`test-repeats-a-claim`](test-repeats-a-claim.md) | configuration sense | A test asks exactly what a claim atomos derives asks | information | -- |
| [`retention-outlived`](retention-outlived.md) | configuration sense | A consumer reads data further back than its class keeps it | refused | -- |
| [`workload-tasks-beyond-its-bound`](workload-tasks-beyond-its-bound.md) | configuration sense | The workload's units declare more tasks than its bound holds | refused | -- |
| [`unit-tasks-below-its-start`](unit-tasks-below-its-start.md) | configuration sense | A unit's task ceiling is below what its start holds | refused | -- |
| [`conflict-displacement`](conflict-displacement.md) | security | An addition and atomos's component meet, and one takes effect over the other | held until acknowledged | object the addition claims, in decision 0275's spelling -- `path:/etc/issue`, `listen:inet:host:udp/53:[::]`, `unit:`, `dbus:`, `control:` |
| [`conflict-unknown`](conflict-unknown.md) | security | An addition may take what atomos holds, and what it takes is not known | held until acknowledged | object the addition claims, in decision 0275's spelling -- `control:clock` |
| [`conflict-dormant`](conflict-dormant.md) | configuration sense | An addition would take what atomos holds, and nothing starts it | information | -- |
| [`dataset-uncompressed`](dataset-uncompressed.md) | configuration sense | A dataset is written uncompressed | held until acknowledged | dataset, as ZFS names it -- `data/odd` |
| [`unbuilt-network-sockets`](unbuilt-network-sockets.md) | not built yet | A network without a socket does not come up | operational | -- |
| [`unbuilt-tpm-staging`](unbuilt-tpm-staging.md) | not built yet | Nothing makes the device's own vault key but atomos Setup, which does not make it yet | held until acknowledged | -- |
| [`unbuilt-receiver`](unbuilt-receiver.md) | not built yet | Versions an administrator pushes do not reach the machine yet | held until acknowledged | -- |
| [`unbuilt-journal-sealing`](unbuilt-journal-sealing.md) | not built yet | The journal is not tamper-evident | operational | -- |

| [`diagnostic-detail-raised`](diagnostic-detail-raised.md) | security | The machine says its components' detail at debug | operational | -- |
| [`diagnostic-detail-past-its-date`](diagnostic-detail-past-its-date.md) | security | The image's raised detail is past the day it expires | operational | -- |
| [`diagnostic-detail-crowds-the-journal`](diagnostic-detail-crowds-the-journal.md) | security | Raised detail leaves the journal fewer days than the security evidence's | operational | -- |
| [`unbuilt-telemetry`](unbuilt-telemetry.md) | not built yet | The machine does not ship its journal to the project's receiver | held until acknowledged | -- |
| [`unbuilt-password-policy`](unbuilt-password-policy.md) | not built yet | The project's password policy is not held on the machine yet | held until acknowledged | -- |
| [`unbuilt-workloads`](unbuilt-workloads.md) | not built yet | What runs the project's workloads and their entries is not all there yet | held until acknowledged | -- |
| [`unbuilt-observation`](unbuilt-observation.md) | not built yet | A service's metrics and dashboards are not observed yet | held until acknowledged | -- |
| [`unbuilt-roles`](unbuilt-roles.md) | not built yet | The project's roles give nobody anything yet | held until acknowledged | -- |
| [`unbuilt-encrypted-home`](unbuilt-encrypted-home.md) | not built yet | A person's home on an encrypted pool stays root's | held until acknowledged | -- |
| [`debian-support-ending`](debian-support-ending.md) | the run | The Debian this atomos builds on nears the end of its security support | operational | -- |
| [`stream-past-the-journal`](stream-past-the-journal.md) | reliability | A service of a package the project adds logs past the journal | operational | -- |
| [`systemd-walls-open`](systemd-walls-open.md) | security | The image's systemd leaves /run writable to the services it confines | operational | -- |
| [`indexes-unread`](indexes-unread.md) | the run | The archive's package indexes could not be read | operational | -- |
| [`zone-unknown-to-the-bundled-tzdata`](zone-unknown-to-the-bundled-tzdata.md) | configuration sense | A timezone is not one the bundled tzdata has | information | -- |
| [`resolver-silent-from-here`](resolver-silent-from-here.md) | the run | A resolver did not answer the machine the check ran on | information | -- |
| [`no-vault-to-check-against`](no-vault-to-check-against.md) | the run | The secrets' names are checked against no vault | information | -- |
| [`project-file-unreferenced`](project-file-unreferenced.md) | the run | A file in the project's directory is read by nothing | information | -- |
| [`waits-for-the-build`](waits-for-the-build.md) | the run | A check waits for a command's value the build runs | information | -- |
| [`sandbox-leftover`](sandbox-leftover.md) | the run | What a killed build left beside the sandbox could not be taken away | operational | -- |
| [`not-kept`](not-kept.md) | the run | Something built was not kept in the cache | information | -- |
| [`not-pruned`](not-pruned.md) | the run | A version the publication store no longer keeps could not be taken away | information | -- |
| [`version-passed-over`](version-passed-over.md) | the run | A version the publication store keeps was passed over: its generation does not read | operational | -- |
| [`install-scripts-off`](install-scripts-off.md) | the run | Packages of the project's lock have install scripts, which stay off | information | -- |
| [`record-of-a-dirty-build`](record-of-a-dirty-build.md) | the run | The record was built by an atomos whose tree was not its commit | operational | -- |
| [`package-unit-disabled`](package-unit-disabled.md) | the run | A package's unit is left disabled: a service runs only through a module | information | -- |
| [`blocked-module-asked-for`](blocked-module-asked-for.md) | the run | A component asks for a kernel module the machine blocks, which stays blocked | information | -- |
| [`command-left-a-process`](command-left-a-process.md) | the run | A program the build ran left a process running, which ended with it | operational | -- |
| [`directory-made-for-a-link`](directory-made-for-a-link.md) | the run | A directory was made where a package's link names nothing | operational | -- |
| [`write-finished`](write-finished.md) | the run | A write of several files that a crash cut short was finished | information | -- |
| [`build-machine-short`](build-machine-short.md) | the run | The machine falls short of what a build needs | operational | -- |
| [`below-image-minimum`](below-image-minimum.md) | the hardware | The machine falls short of its image's minimum | refused | -- |
| [`secure-boot-not-enforced`](secure-boot-not-enforced.md) | the hardware | Secure Boot does not hold the machine to signed images | refused | -- |
| [`erasure-unconfirmed`](erasure-unconfirmed.md) | the hardware | A disk the settings name holds data its erasure was not confirmed for | refused | -- |
| [`below-recommended-memory`](below-recommended-memory.md) | the hardware | The machine has less memory than its image recommends | held until acknowledged | -- |
| [`below-recommended-processors`](below-recommended-processors.md) | the hardware | The machine has fewer processors than its image recommends | held until acknowledged | -- |
| [`below-recommended-capabilities`](below-recommended-capabilities.md) | the hardware | The machine lacks a capability its image recommends | held until acknowledged | -- |
| [`below-recommended-disks`](below-recommended-disks.md) | the hardware | The machine has fewer or smaller disks than its image recommends | held until acknowledged | -- |
| [`below-recommended-ports`](below-recommended-ports.md) | the hardware | The machine has fewer network ports than its image recommends | held until acknowledged | -- |
| [`processor-vulnerable`](processor-vulnerable.md) | the hardware | The processor has a flaw the kernel leaves unmitigated | held until acknowledged | -- |
| [`memory-readable-after-reset`](memory-readable-after-reset.md) | the hardware | The memory is not encrypted where the processor can encrypt it | held until acknowledged | -- |
| [`graphics-refused-by-memory-encryption`](graphics-refused-by-memory-encryption.md) | the hardware | The graphics' driver refuses the GPU while memory is encrypted | held until acknowledged | -- |
| [`device-without-driver`](device-without-driver.md) | the hardware | The image has no driver for a device the machine uses | held until acknowledged | device, by where it sits -- `0000:02:00.0` on PCI, `1-2` on USB |
| [`hardware-unread`](hardware-unread.md) | the hardware | A fact of the machine's hardware could not be read | operational | -- |
| [`hardware-selection-not-detected`](hardware-selection-not-detected.md) | the hardware | The hardware selection was not detected on the machine that installs it | operational | -- |
| [`not-tested`](not-tested.md) | the test | The image was built and not tested | operational | -- |
| [`field-version-not-kept`](field-version-not-kept.md) | the test | The version a machine runs in the field is not kept whole here | operational | -- |
| [`prober-doubts-itself`](prober-doubts-itself.md) | the test | The prober's claims about itself did not all hold | operational | -- |
| [`not-assessed`](not-assessed.md) | the scan | Part of an image could not be assessed for vulnerabilities | operational | -- |
| [`feeds-out-of-date`](feeds-out-of-date.md) | the scan | The scan's feeds are not current | operational | -- |
| [`feeds-reproduced`](feeds-reproduced.md) | the scan | The scan took the feeds an earlier report names, and fetched none | information | -- |
| [`known-vulnerability`](known-vulnerability.md) | security | The image holds an urgent known vulnerability | held until acknowledged | vulnerability, by its identifier, package and version held -- `CVE-2024-6387 openssh 1:9.2p1-2` |
| [`vulnerable-package`](vulnerable-package.md) | security | A package of the image holds known vulnerabilities | held until acknowledged | package, by its name and the version held -- `openssh 1:9.2p1-2` |
| [`software-against-principles`](software-against-principles.md) | security | The image holds software that runs against atomos's principles | held until acknowledged | package |
| [`malicious-component`](malicious-component.md) | security | The image holds malicious code | refused | -- |
| [`vulnerabilities-of-little-weight`](vulnerabilities-of-little-weight.md) | security | Vulnerabilities the image holds weigh little on this machine | information | -- |
| [`component-unmaintained`](component-unmaintained.md) | security | A component of the image is unmaintained, or its maintainers give notice | information | -- |
| [`browser-behind`](browser-behind.md) | security | The image's browser is behind its maker's newest release | held until acknowledged | browser's package, by its name and the version held -- `chromium 156.0.8078.159-1~deb13u1` |
| [`browser-release-pending`](browser-release-pending.md) | security | The image's browser lacks a release the intake takes within its week | information | -- |
| [`supplier-document-unassessed`](supplier-document-unassessed.md) | security | A supplier's document holds part of the image from the advisory step | held until acknowledged | document, by the copy and where the configuration names it -- `/usr/local/bin/shop vendor/shop.cdx.json` |
| [`scanner-results-open`](scanner-results-open.md) | security | A scanner of the project's own leaves results open in a copy | held until acknowledged | run, by the copy, where the configuration names the log, and the tool -- `/usr/local/bin/shop reports/shop.sarif CodeQL` |
| [`scanner-results-noted`](scanner-results-noted.md) | the scan | A scanner of the project's own leaves results open that bear on neither security nor correctness | information | -- |
