# Findings

Every finding an atomos command raises is one entry of one catalogue
(CONTRIBUTING §6a, the owner's rule of 2026-10-18;
[decision 0154](decisions/0154-one-taxonomy-of-findings.md), which
succeeds [decision 0042](decisions/0042-the-warnings-catalogue.md)): an
identifier, a category, a kind, and its text: what a finding of it says,
why it matters, an example where a run shows one, and what to do. Its page
in [the catalogue](warnings/README.md) is written from the entry, never by
hand -- the same page the manual's Reference shows on the web, which a
finding said names (roadmap M14.8). A command says each
with its identifier --

```
warning[clients-not-isolated]: the clients of "lan" reach each other unfiltered (networks.isolation, line 9): it carries every device it hands an address to, ...
```

-- all of them together at the end of what it says, and the build's record
keeps them, each with its subject ([the record](build/manifest.md)), and
after them the command names the identifiers it said once, with where
each one's page is on the web. A finding is raised as an entry or not at all,
and an entry nothing raises is a defect the `docs` stage refuses.

## Four kinds

Every finding is of exactly one kind (the owner, 2026-12-20, 22:38 to
23:12):

**Amended 2026-12-28** (the coordinator's ruling on devicekeypassphrase):
one held entry is said without holding where its facts hold nothing --
[`unbuilt-tpm-staging`](warnings/unbuilt-tpm-staging.md) holds the build of a
machine its TPM opens, and is said alone, holding nothing, where a
passphrase or the hypervisor opens the vault, which no installer takes
either until 06-setupseals ends both. Such a finding is said as
`warning[<id>]`, recorded so (`said_alone` in [the record](build/manifest.md)),
and acknowledged by nothing: an acknowledgement of it is refused as
[`acknowledged-but-not-raised`](warnings/acknowledged-but-not-raised.md).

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
   [decision 0282](decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)'s
   E1): a file that does not fit the schema
   ([`schema-mismatch`](warnings/schema-mismatch.md)), a value refused on its own
   terms ([`value-refused`](warnings/value-refused.md)), declarations that
   contradict each other ([`contradiction`](warnings/contradiction.md)), a choice
   not written ([`choice-not-written`](warnings/choice-not-written.md)), a held
   finding no acknowledgement answers
   ([`finding-not-acknowledged`](warnings/finding-not-acknowledged.md)), an
   acknowledgement that answers nothing
   ([`acknowledged-but-not-raised`](warnings/acknowledged-but-not-raised.md)), and
   the hardware's refusals that `atomos doctor` says one per shortfall
   ([`below-image-minimum`](warnings/below-image-minimum.md),
   [`secure-boot-not-enforced`](warnings/secure-boot-not-enforced.md)).

Errors and information are entries of the catalogue as warnings are, each
with its page, and said with its identifier -- `error[<id>]`,
`note[<id>]` -- so that a person can look it up.

**What a running machine says** is no finding of this catalogue but a
message of the journal's ([decision
0256](decisions/0256-one-standard-of-logging-and-diagnosis.md)): found
by its `MESSAGE_ID`, explained by `journalctl -x`, and described in the
form of these pages on [the journal's messages](warnings/journal/README.md). A name
is used once among both; where a message sees the state a finding here
says, it names the finding instead of explaining it again.

**The risk analysis decides whether a finding exists and how it is worded,
never that an existing one stops being held.** A weakening the file writes
-- root over SSH, `dnssec: false`, `tls_name: none`, `external: true` -- is
held on every machine that writes it. A finding about a circumstance exists
where the analysis requires what it misses
([the risk analysis](schema/rules.md)): a pool's redundancy where others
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
| the hardware | A machine's hardware below what its image recommends, or a finding of a rule of the hardware's ([the requirements](requirements.md)): raised where the hardware is known -- by `atomos install`, `atomos doctor` and, for the dimensions, the machine before an update -- never by a build, and only on facts read where they are authoritative; `atomos install` writes nothing until it is acknowledged. Below the image's minimum, or with Secure Boot not enforced, it is refused |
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
  itself, its entry's -- the last column of
  [the catalogue](warnings/README.md#the-catalogue), in the steps of NIST SP 800-30
  Rev. 1 (Appendix H: limited, serious, severe, catastrophic) -- so that an
  SSH port the internet reaches stands above a resolver that checks no
  signatures on the same machine.
- **The machine's exposure**: how the internet reaches it, the traffic of
  other machines it carries, the data it keeps
  ([the risk analysis](schema/rules.md)). Where that comes to high or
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
([`sole-owner-at-organisation-scale`](warnings/sole-owner-at-organisation-scale.md),
[`too-many-owners`](warnings/too-many-owners.md)).
A finding of a place's single point of failure is weighed by the most
exposed of the machines it names, so that each says it with one severity
too ([`single-power-feed`](warnings/single-power-feed.md)).
What an operation met -- an archive, a key's days, a test -- carries none;
a vulnerability's own rating is mapped onto the same four words by one
table ([the scan](build/scan.md)), and weighed by the software-advisory
step as an entry's impact is: its rating's severity -- critical for an
urgent one -- raised by the machine's exposure, against its project's tier
([the step's levels](build/scan.md#the-software-advisory-step)).

**A severity never changes a finding's kind, nor whether it holds**
([decision 0154](decisions/0154-one-taxonomy-of-findings.md), Q-479):
a low held finding stops the command as a critical one does. The stop
says it beside each finding (`= severity: high`), and `--json` carries it.

Each held entry's own impact is the last column of [the catalogue](warnings/README.md#the-catalogue).

## Acknowledging a finding

A held finding is acknowledged in the configuration: by its identifier,
only with a reason beside it (Q-225), and -- where its entry raises one for
each of several things on a machine, a pool, a network, an account --
naming the one it answers as its `subject`, the catalogue's fifth column.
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
  [`finding-not-acknowledged`](warnings/finding-not-acknowledged.md) prints to copy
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
not 64 lower-case hexadecimal digits answers nothing the same way, and the
stop names the finding's own digest to copy in its place: one edit mends
it. An `expires` that is no day is refused at its line. Who signed an
acknowledgement, and a supplier's signed statement that proposed one, are
the project's ledger's to record, never written in a file.

`because` is required, and is a sentence -- three words at the least; an
acknowledgement without one is refused, and so is one whose `because` or
`expires` is still the placeholder the block to copy proposes, `<why it is
right anyway>` or `<last day as YYYY-MM-DD>`, refused at its line as `a
placeholder atomos proposed, left in`; and so is one of a finding that is
not held, one of an identifier that is no finding at all, one without the
subject its entry has, one with a subject its entry has not, and a second
one of the same finding and subject. An acknowledgement answers its own
subject's finding alone: one pool's reason never silences another pool's,
nor one added later. An acknowledged finding is not said as a warning any
more: the command says it grey, as acknowledged, with its reason --
`warning[<id>] acknowledged: <because>` -- so that what is deliberate stays
in sight without standing where what is not stands, and the record keeps
both. One that nothing raises is refused,
[`acknowledged-but-not-raised`](warnings/acknowledged-but-not-raised.md), by the
first command that knows every finding of its entry: each entry says where
its findings are first known -- the configuration, which `validate` and
`build` read alike, so both refuse it on one path; the tree the build
assembles, so only the build can (none is held today); the finished image
held to the advisory feeds, so only the software-advisory step can
(`known-vulnerability`, `vulnerable-package`,
`software-against-principles`, `browser-behind`, [decision
0162](decisions/0162-one-software-advisory-step.md)), and only where it
assessed every image against today's feeds -- an
acknowledgement of it changes nothing of the image, and the step alone runs
again; or the hardware, which only a place that knows the machine's
hardware raises, and neither `validate` nor a build ever does.

A held finding not acknowledged stops the command, every one at once, each
said whole; below the last of each file's, one block acknowledges them all,
one item for each finding -- a finding of the project's file once, whichever
machines of the run raised it. Into a file that writes an `acknowledge:`
list already, the stop says the lines to add its items to, and the block
holds the items alone, indented as that list's. A list written in
brackets, `[{...}]`, the block takes the place of whole, at the lines the
stop names, writing its items again among the new. An item that renews an
acknowledgement that lapsed goes in its place, with every key it was
written with: its reason as written, and a last day to write again where it
expired, or where its entry is answered for a time at the most
(`older-cryptography-excepted`, a year: Q-412). Each placeholder, `<why it
is right anyway>` and `<last day as YYYY-MM-DD>`, is for your own words:
left in, it is refused at its line.

```
error[finding-not-acknowledged]: ./intranet.atomos.yaml: warning[data-without-backup] holds the build until it is acknowledged
 --> ./intranet.atomos.yaml, line 11, pools
  = it keeps the pool data, and nothing backs it up: a disk lost, a theft, a mistake or ransomware takes what is on it for good -- a pool of another machine of its site that `holds: [backups]` makes that machine the site's hub, which pulls this one
  = severity: medium -- what is at stake on the machine, against its project's scale
  = mend it, or acknowledge it in the machine's file, by the block below
  = one block acknowledges the finding above: write it into the machine's file, each `because:` a sentence of why it is right anyway
  = an item may say until when it answers, `expires: YYYY-MM-DD`: from the day after, its finding holds again
      acknowledge:
        - warning: data-without-backup
          digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
          because: <why it is right anyway>
error: refused: 1 refusal above
```

-- `atomos validate intranet` in the manual's office,
`manual/listings/refused/office-unacknowledged`, as the manual's test runs
it.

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

A finding that went with what it was about is **raised no more**: its
identifier is never given to another, its page stays, saying why, and an
acknowledgement of it is refused saying why, so that the line is taken out
rather than left to answer nothing ([the list](warnings/README.md#raised-no-more)).

## Findings for code scanning

`atomos validate`, `atomos build` and `atomos test` write the findings they
say as SARIF 2.1.0 where `--report sarif=<file>` asks, so that a forge's code
scanning shows each on the line of the file that raised it
([decision 0281](decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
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
has: [its capabilities](warnings/below-recommended-capabilities.md), [its
disks](warnings/below-recommended-disks.md), [its memory](warnings/below-recommended-memory.md),
[its network ports](warnings/below-recommended-ports.md) and [its
processors](warnings/below-recommended-processors.md). What they share is said here.

They are raised where the machine's hardware is known: by `atomos install`
before it writes anything, by `atomos doctor`, and on the machine before an
update is written -- never by a build, which knows no machine's hardware
([the requirements](requirements.md), [decision
0099](decisions/0099-hardware-requirements-per-image.md)).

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
[decision 0302](decisions/0302-what-a-machine-says-of-itself.md)). Their
pages, generated from the catalogue with the one table of thresholds, are
[the runtime checks](warnings/runtime/README.md); their identifiers share the one
space of the identifiers here.
