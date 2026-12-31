# 0449 -- The update path: machines fetch and write what the plane offers, switch at a restart, and judge their own deadline

**Date:** 2026-12-30 · **Status:** accepted; the owner's words of
2026-12-29 21:52 (D-20261229-2152-4, -2152-22, -2152-23, -2152-29), his
answer of 23:58 (D-20261229-2358-4) and the coordinator's rulings under
his delegation and since (D-20261229-2152-3, D-20261229-2100-2,
D-20261229-2100-6, D-20261229-2350-5, D-20261229-2350-6,
D-20261230-0028, D-20261230-0121, D-20261230-0623-5 and his rulings of
2026-12-29 23:36 and 2026-12-30 00:10, 01:21 and 09:25), on the study
updatestrategy (2026-12-29); not built (roadmap M9.2, M9.20, M9.22, M9.63,
M5.62, M16.3 and the rows the Consequences name) · **Paragraphs:** §5,
§11d, §11e, §12 · **Supersedes in part:**
[0098](0098-versions-pushed-without-a-management-server.md) (the push to a
machine of a project with a management plane; the push's receiver there) ·
**Amends:** [0067](0067-atomos-writes-its-own-updates.md) (a version
reaches the writer by its assignment, fetched, or by the stick),
[0359](0359-the-wave-plan-as-data.md) (items 6 to 9: the profile and the frame from the class, halts from reports,
the course carried out by assignments, `restart_within(_exploited)` the
`restart` block),
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(item 7: the stream carries a second, unlogged record kind, the
assignment),
[0412](0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
(its quote of D-20261224-0130-2: the rehearsal is the project's test) ·
**Research:** the coordination's study report
`updatestrategy-report.md` (sections 4 to 7 and 12, two fresh readers'
findings taken)

## Context

Until this record a version reached a machine by a push: `atomos publish`
handed it over mutual TLS to the receiver of decision 0098, and on a
machine of a project with a management plane the plane would push in the
same way (decision 0098, Q-462, Q-471's "two ways"). Nothing marked a
version as a security update, every update restarted its machine at once
(`crates/atomos-modules/src/updates/units/mod.rs`), and the queued deadline work enforced a
restart on every update with `maintenance:` windows beside it (M9.63).

The owner, 2026-12-29 21:52 (D-20261229-2152-4, his words): "A restart
that interrupts others happens outside the site's working hours, where the
project gives them. Downloading a new version and writing it into the
other slot happen in the background, unnoticed; only the restart switches
over, and migrations run at the new image's first start. An update marked
security-critical enforces its restart within a standard time frame that
can be changed; switching that off needs an acknowledgement, and it can be
made stricter so that every update enforces its restart. Other updates
wait for the next restart. The management plane calculates the order
across the infrastructure." The same evening: atomos builds, tests and
simulates the whole infrastructure first and then rolls out by itself in
stages, a few switches in the YAML steering it (D-20261229-2152-29); "der
Administrator muss also nicht eingreifen"; failure reports stay in the
project's management and nowhere else (D-20261229-2152-23); a release every
7 to 14 days, security fixes faster (D-20261229-2152-22). He delegated
pull against push to the coordinator, who ruled that machines fetch and the
plane answers (D-20261229-2152-3).

The study updatestrategy read ten other systems (Windows' deadlines and
grace, Apple's declarations, ChromeOS, Android, Ubuntu's phased updates,
bootc, Talos, SUSE MicroOS, Fedora CoreOS, Flatcar), the standards (the
CRA's Annex I and Article 14, ETSI EN 304 623, 304 626 and 304 627 in
draft, NIST SP 800-40r4 and 800-53 SI-2, ISO/IEC 27002:2022, NIS2's
implementing regulation, BSI OPS.1.1.3, IEC 62443-4-1 SUM-5, TUF 1.0.37,
CISA BOD 26-04) and every decision before; two fresh readers attacked it
(36 and 37 findings, every one taken). Its section 6.2 the coordinator
registered as his (D-20261229-2350-5, items 1 to 17), its section 6.1 as
his reading of the owner's words (D-20261229-2350-6); its one question,
where a project without a plane fetches, the owner answered
(D-20261229-2358-4). This record writes the whole path once.

## Decision

Each item names its source. "The coordinator's" marks a ruling of his,
registered with its date; the owner may overturn any.

**1. Machines fetch; the plane answers; nothing is pushed to a machine
of a project with a plane** (D-20261229-2152-3, the coordinator's by the
owner's delegation of 2026-12-29 21:52). The answer travels as one more
record on the outbound stream every device already keeps to its project
(decision 0379 item 7): authenticated by the attested link, its staleness
seen, carried by the site's router where the plane is far. With a plane no
machine listens for updates (D-20261230-0028): the receiver of decision
0098 and `updates.reachable_from` go on such machines. A timer polling an
endpoint and a second update connection were weighed and refused
(Alternatives).

**2. The assignment** (the coordinator's, D-20261229-2350-5 item 2). One
record per machine and version, a kind of 02-onestatement's
`atomos-statement`, the one signed-record format, never a new one:

```
assignment <machine> <version> <manifest digest>
  offer        <moment>                     # may fetch and write the free slot from now
  activate     <moment> | held | withdrawn  # judged again, its entry placed: switches at its next restart from now
  quiet        <from> <to> ...              # the moments the plan gives an unattended restart
  restart_by   <moment>                     # the plan's view, shown to persons
  expires      <moment>                     # 7 days, renewed with each answer (a starting value)
  risk_quorum                               # an administrator-signed assignment only
```

- **Its signer:** the plane, under its administrator-admitted delegation
  (Q-472); an administrator, with their own key, in a project without a
  plane and on the manual path (items 13 and 14).
- **`risk_quorum`** (REQ-UPDATE-234; decisions 0098 and 0148) is valid
  only in an administrator-signed assignment and refused in the plane's
  (the coordinator's, 2026-12-30 00:10, a10's point 13): a capability those
  decisions grant stays, and a plane cannot take a cluster's quorum away.
- **An assignment is not a register entry** (the coordinator's, 00:10,
  a10's point 4). Decision 0379 says that nothing takes effect before it is
  logged, and the register's stream carries logged entries; an assignment
  is per machine and version and is not logged. It is a second, unlogged
  record kind with its own `expires`, carried on the same stream and never
  a register entry (decision 0379 item 7, amended by this record).
- **Its reader is fuzzed**: the assignment is a kind of the statement
  format 02-onestatement brings (not on this record's base), read by that
  format's one reader and fuzzed by its one target; 04-updateanswer adds
  the kind with its corpus entries, never a second reader or target.
- **The plane schedules; it never vouches.** What decides safety is
  checked or computed on the device from signed facts the plane only
  carries (item 9). The assignment keeps its figures -- `quiet` and
  `restart_by` -- so that the device compares them with its own: that is
  its guard against a plane taken over (the coordinator's ruling of
  2026-12-30 09:25, simpler-r28 point 5, not its (b)). The plane carries
  the owner-signed release index to the device on the same stream
  (04-updateanswer).

**3. The device's proof upward, with a plane** (the coordinator's, 00:10,
a10's point 5). The device proves itself over the stream's attested link
(decision 0379 item 7's node channel), at each fetch and each report;
nothing else is asked of it. 04-planeproof builds it. **Without a plane**
a device proves itself to the administrator's command line only at its own
contacts -- the hand-in (item 13 (iv)) and the stick -- never at a fetch,
since the project's store is public (D-20261230-0423, the coordinator's,
2026-12-30 04:23; recorded here by his ruling of 09:25, simpler-r28 point
1 (d)). The command line records the act in the project store's register
and issues the certificate for exactly the host key Setup handed back at
the installation, which the device fetches in the publication for it
alone; a lapsed certificate falls back to the same recorded key, which
changes no identity. A machine without a certificate yet is shown as known
by its recorded key, with what brings one, and is no error; a lapse is
said before it happens, at the same places. The first hand-in to such a
machine trusts exactly that host key until its certificate is delivered,
never a key first met; with neither, the command refuses before it sends
anything and names the ways left, the store and the live Setup
(D-20261230-0225-2, in what holds the receiver's form of
D-20261230-1813-11).

**4. Fetched and written at the offer, switched at activation** (uo-1,
D-20261229-2152-4: "Downloading a new version and writing it into the
other slot happen in the background, unnoticed; only the restart switches
over"; D-20261229-2358-4 for a project without a plane; D-20261229-2350-5
item 3 as the coordinator amended it on 2026-12-30 09:25, simpler-r28
point 3: one design for every machine, with a plane or without).
- **At the offer** (the rehearsal passed, item 11) every present machine
  fetches the runs its running slot lacks (06-pieceupdate's unit) -- from
  its site's relay (Q-614), which mirrors the tree 05-publishstore's writer
  lays for the plane as for a store (the coordinator's ruling of 09:25,
  simpler-r28 point 7 (a)), from the plane where none, from the project's
  store without a plane -- and the writer of decision 0067 writes them into the
  free slot in the background. A power cut loses nothing: the free slot's
  kernel image and verity top block are cleared before any byte, and the
  write resumes from its verified prefix.
- **At activation** the version is judged once more -- the owner's
  withdrawal in the index the device holds, the manifest's expiry, the TPM
  floor -- as the writer judges a version before it writes, and only then
  does the boot set's one writer place its entry (D-20261229-2100-6). The
  next restart starts it. Activation takes seconds; nothing is written
  then.
- **A withdrawn activation** un-places the entry before the next restart;
  the written slot is overwritten by a later version.
- **What is lost from the offer on** (the coordinator's ruling of 09:25,
  said with it): the version before the running one is overwritten in the
  free slot, and with it, where it is of the same day and so still
  startable above the floor, the boot menu's choice of it and its Setup
  profile; a machine whose running root then fails keeps the installer
  stick. An offer that arrives during a trial waits out the trial, since
  the free slot holds the trial's fallback. A version superseded before
  activation costs a second write of the slot. The running version, the
  fallback of every update (BSI OPS.1.1.3 A1), is never touched. Whether a
  proven version that later fails should start the one before once (rg-1)
  has not been asked of the owner; if it is, and he wants that version
  kept, this item comes back.
- **No forced restart without a written slot.** If the write has not
  happened by `restart_by` (a metered or battery wait, a full disk), the
  machine does not restart into the old version: it says so as a finding,
  writes when it can, and only then restarts, with the 15-minute notice.
- **Metered networks** wait, except where the machine's own class is
  `exploited` or its `restart_by` is less than a day away. **Battery:**
  fetching and writing wait below 20 % unless charging, and within the
  last day before `restart_by` go on above 10 % (starting values;
  D-20261229-2350-5 item 4).
- **Fetches on a site's network** are spread over the offer window by a
  hash of the machine's name: a seed that spreads load and selects
  nothing.

**5. The order binds activation** (D-20261229-1147-9, D-20261229-2100-2;
the updateorder study). A machine whose restart interrupts others goes
after the machines it serves; a consumer that requires a provider's new
version goes after that provider. A provider is activated once its level's
canary has restarted into the version and stayed good, and then restarts
at its own quiet moment; it never waits for every consumer's own restart.
The plane's admission service goes first and the plane's hosts last, but
where a version requires what only the new version of a plane's host
brings, that host goes first, alone, as its own canary (D-20261229-2100-2,
the coordinator's, confirmed after the study, rulings of 2026-12-29 23:50
point 4). A plan that does not fit its restart frame is offered with
REQ-UPDATE-173's alarm naming the waves and machines that do not fit, and
nothing is refused (the coordinator's, 00:10, a10's point 2): those
machines are bound by `activation + G` (item 7). **Before 1.0** N/N-1 is
not promised (decision 0082): a version that changes a wire format between
machines fails the rehearsal's mixed state (item 11); the rehearsal then
plans once more with requirement edges from the failing pair -- the
provider first, alone, at its quiet moment -- and runs again. That plan, if
it passes, is the one signed; if not, the publication is refused with both
failures named: two plans, each with its own verdict, never a rerun until
green.

**6. Migrations at the first start** (uo-1; Q-506). Phase 1, before
`boot-complete.target`: a checkpoint (a ZFS snapshot of the datasets it
touches), then the platform state the version needs to boot; a fallback
restores the checkpoint. A voter's etcd data where a cluster has several
voters is never restored by the snapshot: the old version removes the
member and joins it again, synced from the quorum; a single voter is
restored with the rest (D-20261229-2350-5 item 15). Phase 2, after the
mark: a snapshot, then the data of people and applications. Contract steps
wait for the project's finalisation (Q-582). On a machine with a person's
session phase 1 is bounded by a written number, a starting value of 60 s
beyond a normal start that the rehearsal measures; a version whose phase 1
measures longer is refused at publication, naming the step.

**7. The enforced frame: one block, three numbers, written by `atomos
init`** (uo-1; decision 0100; M9.63's 7 d and 2 d, the owner's fleet Q5 of
2026-12-18):

```yaml
updates:
  restart:
    exploited: 2d
    security: 7d
    ordinary: none
```

- **Shorter** values, and a duration on `ordinary` (every update
  enforced, "stricter"), need nothing.
- **Longer** values need nothing up to a ceiling of 30 days for
  `security` and 7 days for `exploited` (starting values). **`none`, or a
  value past its ceiling,** counts as switching off: the finding
  `restart-not-enforced` holds the administrators' publication until it is
  acknowledged with its `because` and, if wanted, its `expires` (decision
  0154; the coordinator's, D-20261229-2350-5 item 6). Such a weakening is
  counted at the publication, by the project's register, never by the
  machine or the brake (the coordinator's ruling of 2026-12-30 09:25,
  simpler-r28 point 8 (c)).
- **An expired acknowledgement never refuses a publication or a
  recomposition that carries a security fix**: the administrators are
  alerted daily, and their next publication without one is refused until
  they renew or remove it (D-20261229-2350-5 item 7).
- **When a machine must have restarted:** `restart_by = max(published +
  D, activation + G)`, D the class's number, G the grace of 1 day for
  `exploited` and 2 days for `security` (D-20261229-2350-5 item 5).
  `published` is the moment the owner-signed release index gives the
  release that brought the fix, or the administrator-signed moment of a
  project version they raised; the plane's clock never counts. Counting
  from activation, a halt, a lost site or an absence never yields a
  `restart_by` already past without notices.
- **Canaries** get a shorter frame, `activation + 2 d` for `security` and
  `activation + 4 h` for `exploited`, signed in their assignment and taken
  by the device only within that bound; their persons are told why
  (D-20261229-2350-5 item 7a).
- **What happens by the moments a machine has** (facts of the project,
  never a kind of machine, D-20261223-0828). A session is never restarted
  by an update before its `restart_by`: the person's own restart or
  shutdown (D-20261227-1526-19 governs that act) or the deadline ends it.
  With a session open, a security version brings notices at activation,
  one day and one hour before `restart_by`, then fifteen minutes without
  postponement; at `restart_by` programs are asked to save and close within
  a bounded wait, then the machine restarts (Q-486 and M9.63 cap every
  postponement and inhibitor at the deadline). An **ordinary** update on a
  machine whose restart interrupts people restarts it only at a quiet
  moment outside the `hours` of every site whose people it interrupts, and
  otherwise waits (D-20261229-2350-5 item 8). **Machines that interrupt
  nobody** -- a desktop left at the login screen, a pair member as backup
  with a healthy partner, a cluster member its group spares -- restart at
  their turn for every update (item 9 there). A security version on an
  interrupting machine takes its quiet moment before `restart_by`, else the
  moment interrupting the fewest people; one that fixes an actually
  exploited flaw may restart it at its turn, announced (the owner's
  exception of 2026-12-18). An absent machine is activated on its return,
  `restart_by` then at least `activation + G`.
- **A machine whose vault needs a person at every start** (a PIN) is
  never restarted unattended (REQ-UPDATE-50). With a session open it is
  treated as any session; with none, the login screen offers the restart
  at the next sign-in, and past `restart_by` it restarts before the session
  opens, the person being there.
- **A version that supersedes one in flight** inherits the earliest
  deadline of every version its machine has not yet run, never earlier
  than `activation + G`, and prefers machines on a halted version as its
  canary. **A machine that never restarts** takes nothing ordinary; at its
  next restart or security deadline it goes to the newest version, crossing
  every barrier one restart per hop (decision 0098), all within the one
  `restart_by`.
- **Working hours** are `init`'s written choice for every site whose
  machines interrupt people (decision 0100; the coordinator's, 00:10,
  a10's point 10); `always` is a valid answer whose consequence `init`
  states: ordinary updates wait for a restart. `maintenance:` goes (uo-1
  (a)).
- **Records:** every postponement, forced restart and acknowledgement is
  reported over the stream and kept in the project's management
  (D-20261229-2152-23).

**8. The class is computed per machine from signed facts, never chosen
per release** (D-20261229-2350-5 items 7b, 11 and 12).
- **The owner signs the facts:** each release index carries, per image
  line, the vulnerabilities each package version fixes, their CVSS base
  where one exists, their exploitation state at signing (KEV-listed or
  noted exploited) and the image's VEX (04-releaseindex, 02-securityvex).
- **`security`:** the version fixes at least one vulnerability that
  affects the machine's image (VEX affected or unknown), of any severity,
  scored or not -- the owner's "where an update closes security holes" (his words of 2026-12-29 21:52, in English). **`exploited`**, in two kinds: *actually exploited*
  (KEV-listed or noted exploited; only this kind may restart an
  interrupting machine at its turn) and *reachable and critical* (CVSS 9.0
  or more, or unscored, on a machine reachable from the internet; it
  restarts at its quiet moment within the 2 days). **`ordinary`:** it fixes
  nothing that affects the machine.
- **Reachable from the internet** is a fact of the machine, derived over
  the whole project -- its own internet-facing interfaces, the router's
  forwarded ports, the reverse proxies and published services that lead to
  it -- and recomputed on the device from its administrator-signed
  configuration by the same function the build uses.
- **The class moves only with signed facts:** a flaw listed in KEV after
  the release promotes the class only when the owner signs an updated index
  or an administrator raises it (`atomos publish --urgency
  security|exploited`, raise only, signed with the version). A promotion
  never makes `restart_by` earlier than `now + G`. A missing fact is a
  finding, never a guess of `ordinary`.
- **Out of the class:** k3s workloads and virtual machines, the project's
  content; their flaws go to the administrators as findings
  (D-20261229-1913-2).
- **One function, three callers:** the device (authoritative for itself),
  the plane (to plan) and `atomos publish`. Since the class is computed,
  no profile is chosen from an intake item (04-patchpipeline's emergency
  profile goes), and a plan carries no urgency or deadline of its own
  (04-updatewaves2's items 1 and 2 are struck); atomos-migrate's schedule
  takes the per-machine frame, `quiet::next` and the actually-exploited
  kind from the same place (05-ordermigrate), so that one schedule and one
  shortage alarm serve REQ-UPDATE-173 (the coordinator's ruling of
  2026-12-30 09:25, simpler-r28 point 5 (a), (c), (d)).
- **Which atomos release an image is built on** is one signed field: the
  build writes it into the image's signed `.osrel`, beside
  `IMAGE_VERSION`, and one reader function serves the class, the restart
  rule, the guards and the store (05-updateclass; the same ruling, point 2
  (e)); the manifest's format does not change.

**9. The device's guards against a misbehaving plane** (D-20261229-2350-5
item 2; the coordinator's rulings of 00:10, a10's points 9, 15 and 19).
- A recomposed image is taken only with its inclusion in the transparency
  log (Q-472), above the TPM floor (decision 0078) and the barrier
  (decision 0098).
- **A version absent from, or withdrawn in, the owner-signed index the
  device holds is refused** (point 9): his signature (D-20261229-1147-8) is
  checked on every machine, and his withdrawal stops a bad release in a
  project already past its phase.
- **The owner's index is the one signed object a withholding plane cannot
  renew** (point 15; 30 days, D-20261227-2253-10); a finding from 14 days
  without a newer one (the coordinator's ruling of 2026-12-29 14:41). The
  manifest's own expiry (decision 0067) stays until the owner answers
  **mx-1**, open at this writing: whether a version is still taken after
  its own 30 days while the owner's index and the project's index still
  list it (the coordinator's ruling of 00:10, point 15, and of 09:25,
  simpler-r28 point 6).
- **Whether a machine without a plane also reads atomos's own release
  address** once a day for the owner's index -- so that his withdrawal
  reaches a quiet project and the index's 30 days are renewed without its
  administrator publishing again -- is the owner's question **idx-1**, open
  at this writing (the coordinator's ruling of 09:25, simpler-r28 point 2
  (a): every such machine would show atomos its address once a day,
  against "nothing is sent to atomos by itself", D-20261229-2152-23). Until
  he answers, such a machine holds the copy of the owner's index its
  project's store, its file or its stick lays beside the version, and
  judges against the newest unexpired copy it holds, whichever way brought
  it.
- The device computes its own class and `restart_by`; a difference from
  the plane's view is a finding. If no activation arrives by its own
  `restart_by - G`, it tells its administrators it is "held back from a
  security version", naming the plane's signed halt where one was given;
  its persons are told only past `restart_by`.
- **Restarts are bounded on the device:** a pair member restarts for an
  update only as backup with a healthy partner, a cluster voter only with
  the etcd turn, an interrupting machine only at a moment its own
  `quiet::next` allows, fallback included, unless the version fixes an
  actually exploited flaw. A compromised plane cannot restart every router
  at noon.
- **The plane's silence** is said by `atomos validate`'s risk line for a
  one-server project, with the time it takes to be seen, and each machine
  shows the plane's last answer; no second signal is built (point 19;
  Q-514 refuses a dead man's switch).
- **A wrong clock** forces nothing: forced restarts wait for an
  authenticated clock, and expiry is judged by the latest time the device
  can prove has passed (decision 0078's clocks).

**10. Two marks of good, never mixed** (Q-383; D-20261229-2100-6;
D-20261229-2350-5 item 14).
- **The machine's mark:** systemd judges -- three counted tries,
  `boot-complete.target` after the boot-critical checks -- and the boot
  set's one writer renames the entry to good; `systemd-bless-boot` is not
  used (D-20261229-2100-6, bb-1, the coordinator's, confirmed after the
  study, rulings of 2026-12-29 23:50 point 4). The fifteen-minute trial
  passes first (REQ-UPDATE-63); the floor rises after it (decision 0078).
  Added: **what the machine serves, checked on the machine** -- a router
  answers DHCP on each served interface and its resolver a local name, both
  asked from a namespace on the machine, and its loaded firewall ruleset is
  the one built; a k3s server is `Ready`; a machine with a desktop has its
  display manager's unit ready. No network check of the outside
  (D-20261223-0809-2).
- **The project's mark:** the plane marks a version final for a group once
  its last member runs it, every halt is answered and the window passed
  (Q-582); the contract steps follow.

**11. Every publication is rehearsed, inside `atomos test`**
(D-20261229-2152-29; D-20261229-2350-5 item 16). `atomos test` on a
project with a published version always plays the update from the field
versions to the version under test -- assignments, fetch from a relay,
write of the free slot at the offer, the judgement at activation, restarts at the planned moments on the virtual clock,
both phases of the first start on restored data, trial and serving checks,
the waves, finalisation -- with faults held to their declared consequence
(a power cut during the write and during phase 1, the router's new version
not serving, the line cut, the plane absent, a forced fallback). No new
command and no new option. The plane and `atomos publish` refuse to offer a
version whose plan digest has no passed rehearsal. A machine absent beyond
one release is left out of the rehearsal's mix and named, and the new
image's Setup profile is started once per rehearsal (the coordinator's,
00:10, a10's points 11 and 12). **The rehearsal is the project's test**: the
plane takes every release of its line once the rehearsal passes, with no
administrator act (D-20261229-2350-6, the coordinator's reading of the
owner's "der Administrator muss also nicht eingreifen", which amends
D-20261224-0130-2's "then the person tests it" and Q-381's "newer atomos
patch version", now "newer version of its line"). What stays a person's: a
version that needs a new binding, secret or pool or a stop-and-convert
step (REQ-MIGRATIONS-62), a foreign application's written strategy
(Q-603), and new versions of a project's own foreign images
(D-20261229-1913-2).

**12. Stages, halts and phases.** Inside a project the updateorder
study's rules: the canary in use, covering every image, model, module and
generation step, then site by site, the machines others need at their
quiet moments, the plane last; a halt at every deviation, resumed by a
person with the `rollout` right. **Failure reports are the halt signal**
and stay in the project (D-20261229-2152-23): a fallback is reported over
the stream. Security and exploited versions are proven by the canaries'
shorter frame; an **ordinary version is proven by natural restarts**, cover
by cover (D-20261229-2350-5 item 10). Across projects, **phases in the
owner-signed index** (D-20261229-2350-5 item 13): each plane computes its
place from a hash of its project and the version; ordinary releases reach
10 %, then 15 % more every 6 hours, all after 36 hours; a release with
security fixes all after 6 hours; one fixing a KEV-listed flaw 10 % for an
hour, then all (starting values). The owner halts by signing an index that
holds the share.

**13. A project without a plane** (the owner, 2026-12-29 23:58,
D-20261229-2358-4, his answer to ust-1). Without a management plane a
version comes in one of four ways, never as a downgrade by any of them, an
administrator's tool and nothing in Settings:
- **(i) from an online store the project sets up**, fetched at once,
  installed in the background and applied with the next restart,
  migrations included, so that an atomos desktop can be published for
  everyone without infrastructure of their own. The release index and the
  chunks are public; whatever the store holds for one machine -- its
  assignment signed by an administrator -- is wrapped so that no machine
  reads another's; without a plane a machine writes its update report in
  the same form as with one and keeps it, read by `atomos status` and
  Settings, and sending reports is the plane's alone (D-20261230-0121, the
  coordinator's reading at 01:21 of his ruling 18 of 00:10);
- **(ii) from the live Setup**, which carries the newer version;
- **(iii) by an administrator's command on the machine, from a file**;
- **(iv) handed from the administrator's project by the command line over
  the network.** How: over atomos's own mutual TLS to the machine's
  receiver, where the project switches it on, never over SSH
  (D-20261230-1813-11, settling the coordinator's D-20261230-0623-5 and
  his correction of the earlier "over SSH with the administrator's short
  certificate" of D-20261230-0028): on a machine without a plane the
  receiver of decision 0098 is not removed and stands only where the
  project switches that way on. D-20261230-0028's "no machine listens for
  updates" holds for machines with a plane. The read door gets the same
  switch, so that such a machine has one door for reading and handing in,
  not two; the coordinator's recommendation to the owner is atomos's own
  door with mutual TLS, not SSH. A machine so switched takes a
  version handed to the receiver only where it already holds an unexpired
  owner's index brought by the store, a file or the stick; the receiver's
  wire carries none, and its answer names the refusal and how to bring the
  index (the coordinator's ruling of 09:25, simpler-r28 point 2 (b)).
- **A manifest stays per machine** (decision 0067): in the store it is
  wrapped with that machine's assignment, and the public index shows how
  many machines a version has, never which (the same ruling, point 2
  (c)).

Q-471 stands: without a plane a new version originates only in the
administrator's `atomos publish`, whichever of the four ways carries it, and only a plane makes updates automatic;
every command shows a pending security version.

**14. The manual path** (REQ-UPDATE-168: an outage of the plane never
blocks a security update). An administrator signs an assignment with their
own key and places it where the machine already fetches (its relay) or on
the stick -- never handed in through a listener (D-20261229-2152-3 as
amended at 23:58; D-20261230-0028). An assignment already received is
carried out to its moments until it expires; nothing new is offered or
activated without the plane (REQ-FLEET-119).

**15. Keys and identity around the path** (the coordinator's rulings of
00:10, a10's points 7 and 14, and of 01:21). The receiver's key
(`receiver_<machine>`, its derivation, pin, rotation and the `update:`
principal) goes with the push on machines with a plane, in the commit that
brings the fetching (04-updatefetch); on a machine without a plane it
stays while its receiver stands (item 13 (iv)). Ruling 7's "one identity per machine, its TPM-born key"
is withdrawn (01:21, with 04-hostkeytpm1): the SSH host key stays the kept
one, sealed (D-20261230-0055), and a TPM-born key serves only as the
machine's proof beside it. A new plane instance's key is admitted by a
holder of `full` by a register act, as Uptane's offline root changes the
director's keys (point 14).

**16. Where the receiver goes** (the coordinator's ruling of 2026-12-29
23:36, acts-r7's point 1). On machines with a plane the receiver goes with
04-updatefetch, in the commit that brings the fetching, so that there is
never a machine with neither. Until it lands the receiver runs as measured,
and its open finding holds the 1.0 release.

**17. A machine is away while it restarts into a version** (the owner,
2026-12-25 04:14, D-20261225-0414, Q-665): a router update without an
interruption on a single machine is not built, whole images only; whoever
needs none runs several routers; atomos keeps the interruption as short as
it can. A pair's canary is the member that serves after the switchover; a
switchover that drops connection state or re-dials a line is done at the
quiet moment.

## Alternatives

- **A timer polling an update endpoint** (bootc, MicroOS, CoreOS):
  refused where an event exists, and slow for an exploited fix. The two
  polls that stay are named as heartbeats where no event exists: the
  stream's ask after 90 seconds of silence (decision 0379 item 7) and the
  plane's daily look for its line (Q-390).
- **A separate update connection:** a second channel, a second
  authentication and a second freshness rule beside the stream. Threat
  lists that reach routers in waves (05-feedwaves) ride the same
  assignments (04-updateanswer), not a channel of their own (the
  coordinator's ruling of 09:25, simpler-r28 point 8 (d)).
- **The push kept with a plane** (decision 0098, Q-462): the owner
  delegated the choice, and the coordinator ruled the fetch
  (D-20261229-2152-3).
- **A cache at the offer, the slot written at activation** (the study's
  refinement, D-20261229-2350-5 item 3 until 2026-12-30 09:25): it kept
  the version before startable until activation, but gave machines with a
  plane a second design beside the store's, a cache dataset with a fixed
  quota on every pool (about 860 MB on the laptop's image), every fetched
  byte written and read twice, and no place at all on a machine without a
  data pool. The coordinator ruled one design, the owner's words for both
  (simpler-r28 point 3).
- **`restart_by` from receipt:** a halt or a lost site would leave
  machines past their deadline without notices (finding 12).
- **A class chosen per release, or by CVSS 7 and above:** narrows the
  owner's rule, which counts every closed vulnerability (finding 3); a
  class from an unsigned feed lets a plane move deadlines (finding 7).
- **A deadline on every update** (M9.63 as written, the queued deadline
  block): against uo-1, which enforces only security updates.
- **Phasing inside a project by hash** (Ubuntu): inside, atomos knows and
  covers every machine; phasing serves only across projects, where nothing
  reports back.
- **Uploaded reports in the plane-less store, later machines waiting for a
  canary's report:** a machine would read another's; ruled out by
  D-20261230-0121. Such a project has no staging between its machines, the
  price of having no management, said in Consequences.

## Consequences

- **Removed by this record, in the blocks that carry each:** on machines
  with a plane the push receiver, `updates.reachable_from` and `atomos
  publish`'s push sender for them (04-updatefetch), the receiver and the
  sender staying for a machine without a plane while item 13 (iv) waits; `maintenance:` and its crate's
  part (05-updatequiet, 05-restartrule); the queued deadline work's
  two-level urgency (05-restartrule over 00-updatedeadlines3, which keeps
  its waiting for the person, the inhibitor and the fifteen-minute
  notice); `systemd-bless-boot` (63-espwriter). Three names of one
  deadline -- `updates.deadline`, `restart_within`, `restart` -- become the
  one `restart` block.
- **Built by:** 04-updateanswer (the plane's assignments on the stream,
  withdrawal, lost-site holding, halts from reports; a new plane
  instance's key admitted by `full`), 04-updatefetch (the fetcher and the
  write at the offer, the judgement again at activation, metered and
  battery; the receiver's key
  and the plane-less store's wrapping and kept reports), 05-updateclass,
  05-restartrule, 05-updateguard (points 9, 15 and 19 of item 9),
  05-firststart, 05-trialserving, 05-releasephases, 05-siterelay,
  05-updateorder1 (item 5's alarm), 05-updatequiet (working hours),
  47-rehearsal (item 11), 04-planeproof (item 3), 01-readdoor and
  04-deviceproof (the door's ephemeral key a proof binds).
- **The boot approval downward is not written here.** The approval of
  PCR 2, 4 and 7 for the version a machine will activate travels beside its
  assignment; the record of one device identity it rests on is not on the
  base this record was written on, and this part waits for it (the lane's
  report says so).
- **A plane-less project keeps two gaps:** nothing reads KEV for it daily,
  so a new listing reaches it only through an owner-signed index or the
  administrator's next command; and it has no staging between its machines,
  so a bad version is stopped by the administrator, not by a canary's
  report.
- **The owner's signature is on the path of every exploited fix and every
  KEV promotion** (D-20261229-1147-8): the release process shows the time
  from intake to signature.
- **0078's floor rises after every good boot,** where EN 304 623 4.1.1.2
  (draft) lets it rise only for boot-chain vulnerabilities: named for
  0078's owner, not resolved here.
- **Reversing** the fetch would bring back a listener on every machine
  and a second channel; reversing the per-machine class would hand the
  deadline to the plane.
