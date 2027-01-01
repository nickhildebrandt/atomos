# 0379 -- One admission register of signed acts: kept by the certificate authority, certified by the majority, applied at once wherever it arrives

**Date:** 2026-12-25 · **Status:** amended (2026-12-28 by 0420 among others; 2026-12-31 by
01-wireguardpeers, and by the block 47-registeranswer for the coordinator's rulings of
2026-12-28 02:55 and 03:15 and D-20261230-0023; 2027-01-01 for D-20261227-1912 and
D-20261230-0015-4; below); accepted; the coordinator's ruling of
2026-12-25 13:25 (D-20261225-1325) under the owner's delegation of
2026-12-24 about 01:23 (D-20261224-0123: admission and revocation
"designed afresh for all of atomos ... the coordinator decides on the
study and tells him the final decision"), on the study revocationway
(2026-12-24, its section 9) with four changes, each from a later word of
the owner; the owner told by the coordinator; not built (roadmap M18.8,
M18.15, M18.38) · **Paragraphs:** §11d, §11e, §12, §12f ·
**Supersedes in part:**
[0268](0268-ssh-host-certificates-from-the-project-s-vault.md) (its
revocation part: `revoked_host_keys`, the key revocation list in every
image, `@revoked` and `@cert-authority` lines for the project's own names) ·
**Amends:** [0057](0057-the-administrators-trust-model.md) (the revocation
list for image signatures: the register),
[0060](0060-the-administrators-keys.md) (acts signed in the register's
namespaces), [0067](0067-atomos-writes-its-own-updates.md) (the
administrator list on a machine of a project with a plane: from the
register), [0078](0078-the-tpm-anchored-minimum-version.md) (a removed
administrator reaches older images through the register),
[0096](0096-the-administrators-rights.md) (`sshd` takes administrators'
keys from the register, not from key files),
[0097](0097-the-velocity-brake.md) (the brake judged before an act is
logged), [0161](0161-graded-containment.md) (containment stays outside the
register), [0349](0349-the-project-ledger.md) (2026-12-27, block
ledgeronregister: the project ledger keeps no administrators, recovery key
or directory of its own, and asks the register who may sign each entry at
the head it names), [0375](0375-the-project-store-s-objects.md)
(2026-12-30, block projectstoreonledger: the register's directory beside
the project's file is withheld from every version, as the ledger's replica
is) · **Amended by:**
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27
(item 3's four eyes, item 11's co-signature, the recovery key's act and a
renewal beyond its days each one holder's of `full`);
[0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
(2026-12-28: item 4, the acceptor on the site's router; item 12, a
declaration against a continued line, and two declarations; item 13, the
owner's answer where the majority is lost for good); block onestatement,
2026-12-31 (item 1: an act is a statement of the one form, the project
ledger's decision as amended that day, roadmap M9.109); the block
01-wireguardpeers (2026-12-31: a foreign device the project's file writes
by `atomos vpn add`, items 1, 2 and 9, D-20261229-2152-19); onepermbrake,
2026-12-31 (items 4 and 11: the brake is one verdict function of the log
alone) · **Research:** the coordination's study reports
`revocationway-report.md` (sections 3 to 9; its lab runs in section 5) and
`siteconcept2-report.md` (section 1.2, the one mechanism of every global
record) · **Amended by:**
[0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
(2026-12-30: item 7: the stream carries a second, unlogged record kind,
the assignment, never a register entry);
[0456](0456-who-may-do-what-on-a-device-as-one-model.md) (2026-12-31: item
1's grants carry the catalogue's rights on their scopes, an `administer`
grant naming an infrastructure machine refused)

> **Amended 2026-12-31** (onepermbrake, roadmap M4.56; the coordinator's
> addendum acts-r6 D1, ruling D1 (a) of 2026-12-29 19:13, and the ruling
> of 2026-12-27 20:45). **Items 4 and 11:** the brake is one function,
> `atomos_brake::decision::verdict`, that computes its verdict from its
> inputs alone -- the limits in force, the prior acts each with its own
> time, the blocks and lifts among them, the act and its time -- and
> reads no clock, so that the writer and every acceptor reach the same
> verdict over the same log, and an act the brake refuses is no act
> withheld. The machine's ledger calls it with its records' times; the
> register is to call it with each entry's `logged` time and keep no
> count of its own. This part builds the function; the register's writer
> and acceptors calling it -- with the limits act, the refusal entry and
> the lift -- are 02-onepermlimits' and 47-registerstream's (its addendum
> D1). An act of a signer without `full` past its limit is logged as a
> refusal naming the rule, never as done, and no co-signer lets it
> through (decision 0418); its signer stays blocked for that class -- a
> window sliding on lifts nothing -- until a holder of `full` lifts the
> block by an act of their own. An act of a holder of `full` past a limit
> is logged as exceeded and raises the alarm, open until one holder of
> `full`, its actor too, closes it by a signed word with its reason.

> **Amended 2026-12-28** by
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
> (the owner, D-20261227-1930, -1930-3 and -1912; the coordinator's rulings
> SC-3 and SC-5 at the intake of the study siteconcept3). **Item 4:** each
> site's acceptor sits on the site's router (SC-5); the takeover by the
> majority's standing is the one 0420 makes for every global record.
> **Item 12:** besides a theft, two lines can part by a person's declaration.
> *A declaration against a continued line:* at contact the fork rule
> compares the lines at their last common voter set; a line its majority
> certified after the closing point is kept and the declaration's is set
> aside (SC-3); where the named sites certified nothing after it, the
> declaration's line is kept. The losing line is set aside whole, never
> merged; its restrictions stay in force -- every party that holds one, an
> administrator's command line or a relying party that applied it, offers
> it to the kept line's writer, which logs it on its own signatures -- and
> its growths are listed, never taken over. *Two declarations*
> (D-20261227-1930-3): one person with `full` chooses the line that is
> kept, whole, as one decision
> of the acceptors by ballots; nothing is taken over from the other line;
> a relying party keeps applying a restriction it applied, and the choice
> lists the other line's restrictions, which the choosing person re-signs
> as new acts on the kept line where they are to stay. **Item 13:** the
> owner's open question is answered: where the majority is lost for good,
> one person with `full` declares the gone sites out of service
> (D-20261227-1930, -1912) -- where no administrator is left, the one the
> emergency sheet or a gone administrator's recovery key entered first
> (D-20261229-2152-17, -18; a recovery key itself gives no power in the
> register, D-20261229-2334-2) -- and every remaining site's acceptor countersigns only
> while it has heard none of them for the standing's bound; the remaining
> sites are then the voter set and the register's writer continues there.

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912): **no act of the register wants a
> second administrator.**
> - **Item 3:** the acts it gives "four eyes, two different people" -- an
>   infrastructure machine's revoke, every unlock and lift, a plane
>   instance's release and revoke, the administrator list's grants, scope
>   changes and removals, a wipe of an infrastructure machine -- are each
>   signed by one holder of `full`, and a suspension is released by one
>   holder of `full` or by the recovery key -- the way back in where a
>   stolen key suspended every holder of `full` (0418 item 5), no longer
>   because it "counts as four eyes". "A
>   lone administrator acts alone" is no exception any more but the rule
>   of every project. "A second key of the same person never counts"
>   (D-20261224-1353) loses its object here; persons, never keys, are what
>   the warning of too few owners counts (0418 item 6). A second
>   administrator's signature on an act is refused where the act is read
>   (0418 item 2).
> - **Item 1 as amended 2026-12-25:** the act naming the recovery key is
>   signed by one holder of `full`, and a renewal beyond its key's own days
>   -- another person, a right more or less, a key suspended, removed or
>   past its grace -- by one holder of `full`, no longer by four eyes.
> - **Item 11:** an act of a signer without `full` past its limit is not
>   logged, and nobody releases it for its signer: a holder of `full` does
>   it, if it is to be done, as an act of their own. Whether the signer
>   stays blocked until a holder of `full` lifts it (Q-481, "waiting
>   releases nothing") is not changed by this note. An act of a `full`
>   administrator past a limit is logged with the alarm and the warning, as
>   before, and stays open until one holder of `full` -- its actor too --
>   closes it by a signed word naming what was found and why; every other
>   administrator is told of it, closed or not.
> - **What stays:** the register's majority of sites (D-20261225-0437), one
>   writer, every act signed and logged before it counts, any `full`
>   administrator suspending another's key alone (D-20261224-1452-2), the
>   auditor's cosignature of a single-site checkpoint (item 6: an
>   administrator's command line as witness, no second person), and item
>   15 and item 1's last sentences on a project without a plane as they
>   stand.

> **Amended 2026-12-31** by [decision
> 0456](0456-who-may-do-what-on-a-device-as-one-model.md) (D-20261229-2236,
> D-20261229-2358-5, D-20261230-0023). **Item 1's grants** carry the
> catalogue's rights as 0456's section 1 has them -- `administer` among
> them, built by 01-administerright -- each on the project or on named
> sites, images or machines (`administer` only on what is named), and each
> with its `until`; a grant names a person's key, and a group of Identity
> is the act's label, never a holder of a right. **The register refuses a
> grant of `administer`** whose `machines` scope names a machine admitted
> with the role `infrastructure`, or a plane instance, as `validate` does
> (D-20261230-1104-5); a `sites` or `images` scope stands, and the
> infrastructure machines in it are left out of the root it gives, judged
> by the role at each reader. What 0456 settles beside this is written
> elsewhere, never twice: item 3's lost report and erasure by 47-lostdevice
> (D-20261229-2306-8); how a machine judges an administrator, with no grant
> and no list read there, in item 15's dated line of D-20261230-0023 by
> 02-registeranswer (or by 03-adminlistsgone or 44-sshadmincert, whichever
> lands first).

## Context

Until 2026-12-24 atomos planned a way of its own for each use to take a
device or a key out of use -- ten by the study's count: a key revocation
list for `sshd` in every image (0268), a certificate revocation list cached
by RADIUS, the plane instances' own list, an administrators' key revocation
list (roadmap M18.22), a list for image signatures (0057, M18.27), the
minimum-version epoch where a plane exists (M9.69), the WireGuard peers'
accumulated sets with a seven-day freshness bound, three artefacts pushed
with every version, the administrator list as image content (0067), and
revocation by short certificate lifetimes (Q-485). The owner ruled that one revocation holds for all of atomos -- "das
muss dann auch global sein" (D-20261224-0115) -- and ordered the whole
designed afresh, aiming at a central query and no distribution through
updates, the decision delegated (D-20261224-0123). The study revocationway
measured the alternatives on the build machines (asking the authority at
every use, kept lists, short certificates, acts travelling in images and
pushes) and proposed a register of signed acts kept by the certificate
authority and asked, streamed and carried everywhere.

Four words of the owner came after the study and change it:

- "Four eyes means two different people: a second key of the same person
  never counts as the second pair of eyes, wherever it lies"
  (D-20261224-1353).
- "One global rule: a system works locally (agrees with nobody) or
  globally over the sites ...; a global one has one writer, and a site that
  cannot reach enough others only reads. Nothing is written at two sites
  and merged later" (D-20261225-0432).
- "No exception for blocking at a cut-off site: blocks and wipes, like
  every global change, need the majority. The rule local or global holds
  everywhere" (D-20261225-0437, typed).
- Several administrators exist only with the control plane and Identity;
  "without the control plane a project has exactly one administrator, who
  may do everything" (D-20261225-0852). *Changed 2026-12-28* (adminidentity):
  administrators follow groups, from Identity or without it from the
  project's file, several either way (D-20261227-1526-31), and a new one
  is in force once an existing one has signed (D-20261228-0305-4).
  *Changed 2026-12-30* (planelessone; the owner, D-20261229-2152-16):
  "several either way" holds with a plane alone; without one a project has
  one administrator again.

The study's acts that took effect before any log held them (its "pending"
acts, carried from device to device while the plane was unreachable) are
what the third ends. The first ends its question Q2 (a second key of one
person in separate custody). The second and third place the register among
the global records of the one mechanism the study siteconcept2 designs for
every site (a standing that names one writer, a write that counts once a
majority of the sites holds it), which this record follows and does not
duplicate.

## Decision

**1. One register per project.** Every decision on whether a subject is
admitted is an act in one append-only log per project, the admission
register, on the one log engine
([decision 0307](0307-atomos-ledger-the-one-log-engine.md), roadmap M9.33).
Its acts: admit (with the subject's key hashes, owner and class from its
`enrol`-signed act), supersede, lock, unlock, revoke, lift (the end of a
revoke), wipe, the suspension of an administrator's key or of a plane
instance and its release (the end of a suspension), and the administrator
list's grants, scopes and removals. Its subjects: atomos
devices (by their TPM), guests, foreign devices (Q-487), administrators'
keys, plane instances, issuing authorities and service certificates. Every
act is signed in a namespace of its kind (`atomos-register-<kind>`, the
signatures of [decision 0060](0060-the-administrators-keys.md)), names its
project, kind, subject and a unique id, and has bounded sizes. Persons'
names and mail are never in it. It replaces the approval list (roadmap
M18.8), the device directory's decisions (Q-486) and the administrator
list's grants (Q-491); Identity shows it.

> **Amended 2026-12-31** (block onestatement, roadmap M9.109): an act is
> a statement of the one form every signed text of atomos keeps
> ([decision 0349](0349-the-project-ledger.md) as amended that day): its
> namespace `atomos-register/<kind>` is its second line and the namespace
> of its signatures, in place of `atomos-register-<kind>` and a `kind`
> line; it names its project, unique id and subject in its fields; its
> bounds are the form's, 65,535 bytes and 8 signatures, held before any
> signature is checked; and every name it carries follows the one grammar
> of names (`atomos_brake::kept::is_name`), so that the register takes no
> name `validate` refuses. No compatibility (decision 0082).

> **Amended 2026-12-31** (01-wireguardpeers; D-20261229-2152-19, the
> coordinator's ruling of 2026-12-31 06:45): a foreign device let in the
> fixed way is written in the project's file by `atomos vpn add`, its
> public key and its preshared key's entry its own (decision 0066).
> Dynamic access is a person's own profile alone (46-runtimekinds), and no
> person sponsors another device's access. A device's revocation holds for
> all of atomos, WireGuard included (the owner's D-20261224-0115), so the
> register's revoke refuses a device's project peer at once on every
> router; that is the block's item 4, not built: it waits on
> 47-registeranswer and the coordinator's word.

> **Amended 2026-12-25** (the coordinator's rulings on the review of the
> block register, its findings 2 and 3): two acts more. **The recovery
> key** (Q-384) is named by an act of the register's own -- at its
> founding, and in place of the one before at every replacement -- so that
> the history replays from the log alone, whatever key the project's file
> names later; four eyes holding `full` sign it (the lone administrator, or
> the recovery key before), and the brake counts it as an administrator
> added (0097's table of consent). **A renewal** (Q-389) is one act: the
> same person's new key, with the same rights, granted and the key it
> replaces removed together, signed by that key alone while it is admitted
> and within the days it renews itself in (its expiry and the 30 days of
> grace after); anything beyond -- another person, a right more or less, a
> key suspended, removed or past its grace -- is four eyes'. Every grant
> names the day its key expires on, as the administrator's entry does. A
> project without a plane has exactly one administrator (D-20261225-0852):
> its register takes no grant of another person, the recovery key's path
> included; the one administrator's second key is the same person's.
> *Changed 2026-12-28* (adminidentity; D-20261227-1526-31,
> D-20261228-0305-4): a project without a plane has as many administrators
> as its owners admit; `atomos admin add`, by an owner or by the recovery
> key, logs the grant of another person in its register, judged by the
> register's rule of who signs -- which onepermregister makes one holder of
> `full` (D-20261227-1912). Several owners writing the register from their
> own computers keep one log only while they write it one after the other:
> two appends made at once fork its hash chain, which the next read
> refuses rather than merges, until the project's store keeps one register
> for all of them (roadmap M9.38). *Changed 2026-12-30* (planelessone;
> the owner, D-20261229-2152-16): the change of 2026-12-28 is taken back
> for its count -- a project without a plane has one administrator again,
> and an owner's grant of a second person is refused before the register
> is asked (`atomos_config::project::administration::beyond_the_one`); the
> recovery key's grant of a successor where the administrator is gone
> (D-20261229-2152-17) is judged by the register's rule and logged, and
> `atomos validate` refuses the project until it names one administrator,
> or sets up a plane; the register's rule refuses the successor's removal
> of the one gone, which the key it removes or four eyes holding `full`
> sign. One administrator writes the register, so its log does not fork.

> **Amended 2026-12-31** (the coordinator's L2 on simpler-r30, 2026-12-30, and his r29 L4 (b):
> "a lock is an entry of the one list of locked keys, by the key's digest"; written by the block
> 47-registeranswer): **one subject more, a key by its digest** -- a person's SSH key, an
> administrator's key, a backup's client key --, which the register locks and unlocks and which
> names no one: its public identity is the SHA-256 of the key's public encoding in its own form,
> carried in its act's `digest` line. Its lock and its unlock are each signed by one holder of
> `lock` on the whole project or by `full` ([0418](0418-every-act-on-its-actor-s-permission-alone.md): no second signature is asked), and nothing
> else is decided of it. The register has no person among its subjects, and compiles none.
>
> **Amended 2027-01-01** (D-20261230-0015-8; written by foldtrainb66 as it laid the block
> 47-registeranswer): a lock by its digest never takes the last administrator holding `full`:
> where the keys of the administrators who hold `full`, stand admitted and are not locked already
> are all the one key a lock names, that lock is refused. And a key locked by its digest signs no
> act of the register until another administrator unlocks it, its own unlock neither: the lock
> acts at once (D-20261230-0015-4), in the register as in the table of standing.

**2. One identity id per subject**: SHA-256 over the project, the kind and
the subject's public identity (an atomos device: its EK's public area; a
foreign WireGuard device: its key; an administrator: the key). A relying
party checks the id **and that the presented key is the one the register
names for it**; a credential whose key the register does not name is
refused, whoever certified it. *Amended 2026-12-31 (01-wireguardpeers): a
foreign WireGuard device's key is the public key `atomos vpn add` writes
in the project's file; its private half is the device's alone, or shown
once and kept nowhere (D-20261229-2152-19).*

**3. Who signs.** Restricting acts by one holder of the right (`lock`
within its scope, `full`, or a device's owner for that device); an
infrastructure machine is locked only by `full`, after the command line
has shown the sites and devices that depend on it. Revoke by `full`; an
infrastructure machine's revoke, every unlock and lift, a plane
instance's release and revoke, and the administrator list's grants, scope
changes and removals by **four eyes, two different people**
(D-20261224-1353); a second key of the same person never counts. **A lone
administrator acts alone** (Q-480), with the acknowledgement and the
brake's alarm that row names. **Any `full` administrator suspends another
administrator's key alone** (D-20261224-1452-2), and a plane instance
alone; no act signed by a suspended key counts while it is suspended, and
a suspended administrator still counts among the administrators, so that
the others do not become a lone administrator by suspending; a suspension
is released by four eyes or by the recovery key, which counts as four
eyes ([decision 0097](0097-the-velocity-brake.md)). A wipe by `full` or by
the device's owner, only of a subject under a logged lock, by four eyes
for an infrastructure machine. The plane writes no act; Identity's
disabling of a person is a request that ends the person's sessions on the
plane's own services and counts as no eye (Q-483). An act of a kind a
reader does not know takes effect only under `full`, and never on an
administrator's key, a recovery key or a plane instance. *Changed
2026-12-30* (registerunknownright): a right or scope kind a reader does
not know, in a grant, gives nothing, is named, and the rest of the
register is read (the coordinator's ruling on finding unknownright-1,
2026-12-29); a writer logs no act granting one; `full` beside any other
line, a right the reader knows or not, is refused by every reader alike
(0096; the coordinator, 2026-12-31, on the review of
registerunknownright).

**4. Every act counts only once the register has logged it, and the
register logs only what a majority holds** (D-20261225-0437). The register
is one of atomos's global records (D-20261225-0432): its one writer is the
plane's certificate authority instance that holds **the register's
standing** -- the grant of a majority of the project's sites for an
epoch, each site one vote (D-20261224-1414, all sites equal; decision
0081's majority; roadmap M5.30, `atomos-standing`) -- and an entry is
logged only when its checkpoint is accepted by a majority of the sites'
acceptors in the writer's epoch, each acceptor holding every entry up to
it durably and having checked the tree, and each entry's signatures and
signer rule against the register at that entry: a check over the log
alone, which reads no clock. When the writer's site is lost or cut off,
the standing moves to a site of the majority, whose writer continues from
the longest checkpoint of the newest epoch the majority holds; **that is
the takeover**, and it needs no administrator's act where a majority
stands. There is no standby key, no takeover act and no consensus of the
register's own: the standing and the acceptors are the one mechanism every
global record of atomos's own is to use, and the register adds no round
and no vote to it. What that mechanism is in full -- the standing's form,
the acceptor's place, two sites, a majority lost for good -- is the concept of
several sites, which the owner decides as a whole (D-20261224-1452-4;
studied by siteconcept2, section 1.2; roadmap M5.30); this record binds
the register to it and to nothing else. **Nothing takes effect before it
is logged**: there are no pending acts, no act carried from device to
device before the log holds it, and no revert of one. **A writer cannot
withhold an act**: the command line offers every act to the writer and to
each acceptor it reaches, and an acceptor holding a validly signed act
that the writer has not logged within a bound stops renewing that
writer's standing, so that the standing moves; the bound and its place in
the standing's rules are the mechanism's to build (47-registerstream with
47-primarysite1). In a project of one site the writer and the only
acceptor are one site's, and a plane captured there withholds what it
will: said, not hidden.

**5. The store it rests on.** The log is the record: every site's acceptor
keeps the whole register as the log engine's tiles; every other store of
it -- the certificate authority's issuance state, RADIUS's in-process
table, `sshd`'s compiled table, Identity's view -- is a projection built
from logged entries only. The plane's PostgreSQL, which keeps the plane's
state alike at every site (the owner, 2026-12-25, D-20261225-0851-2), may
hold the register's tables as such a projection; an entry's commit never
rests on PostgreSQL's copies across sites, which are asynchronous (the
owner's F10), since a block acknowledged and then lost with the writer's
site would let a stolen device back in; and never on etcd, which never
spans sites (Q-361). *(Amended 2026-12-31, D-20261229-2152-7, roadmap
M5.30: one etcd group does span the sites -- the sites' agreement group
of [decision 0081](0081-the-site-switch-by-majority.md) as amended
2026-12-31, stand-alone, one voting member per site, never part of a
k3s -- and holds the register's acts and its voter set; an entry's commit
still rests on its majority's cosignatures, not on that group's copies.
What never spans sites is a k3s's etcd.)* Within a site, the plane's instances follow 0081's
and 0127's rules as every platform service does. This is how the register
meets the high-availability records the block harecords stages (0376 to
0378, not on develop at this writing): the register is atomos's own
platform service, copied between servers and sites by itself, its writer
chosen by the one majority between sites, never by a cluster or a
database that spans sites.

> **Amended 2026-12-28** (the coordinator's ruling of 2026-12-28 02:55, on 0379 beside decision
> 0415; one reader of standing, D4): RADIUS reads whether a subject is revoked from [decision 0415](0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md)'s
> table of standing, for TLS and non-TLS ports alike. Which port or network a device belongs to
> is another fact. It stays in RADIUS's own projection (item 5's "RADIUS's in-process table"),
> and that projection carries no standing any more.

**6. Applied at once wherever it arrives.** A logged restricting entry is
applied at once by every relying party that receives it, whoever brought
it: the stream from the plane, the site's router, a peer in its contact,
an administrator's device -- any party that has proven itself, since the
entry carries its acts' signatures and the checkpoint its acceptances. A
logged granting entry takes effect at a relying party only in a checkpoint
an administrator's command line has also cosigned as auditor, wherever the
majority that certified it is a single site's (a project of one site); in
a voter set of several sites the certification is that check. A device's
own admission in a project with a plane counts once it is logged; a device
that meets a cut-off site for the first time waits, and is told why.

**7. Kept, streamed, asked, carried.** Every atomos device of a project
with a plane keeps the register as persistent state -- the current state
per identity, the acts of the restrictions in force, the newest certified
checkpoint -- never in its image, and keeps an outbound stream that
delivers each entry as it is logged. A relying party whose last fresh
checkpoint is older than 90 seconds asks again: one ask in flight, a
two-second connect timeout, 30 seconds after a failed ask, never holding
up a use. Freshness comes only from the writer's heartbeat (every 30
seconds), its time strictly increasing and never more than ten minutes
ahead of an authenticated clock; a carried checkpoint brings news, never
freshness; a clock fault is reported and is not staleness.

> **Amended 2026-12-30** ([decision
> 0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
> item 2; the coordinator's ruling of 2026-12-30 00:10, a10's point 4):
> **the stream carries a second, unlogged record kind: the assignment** of
> decision 0449, per machine and version, signed by the plane under its
> delegation or by an administrator, with its own `expires`. It is never a
> register entry, never logged and never counted as an act. "Nothing takes
> effect before it is logged" (item 4) binds the register's entries, and an
> assignment is not one. The stream's block, 47-registerstream (its item
> 4), carries both kinds.

**8. Staleness is reported, never enforced** (Q-511 F11, the owner's
"detect and warn" of 2026-12-23). A relying party with no fresh checkpoint
for fifteen minutes says so in its status and in every contact, keeps its
last answer and keeps working. A cut-off minority site only reads the
register (D-20261225-0432): its ports and its certificate authority go on
for the devices the register held admitted and unlocked when the cut began,
and an act signed there waits on the administrator's device until the
majority is reached again.

> **Amended 2026-12-28** (the coordinator's ruling of 2026-12-28 02:55, on 0379 beside decision
> 0415, D1; the exception of a failed compile his answer 1 of 03:15): "The devices the register
> held admitted and unlocked when the cut began" becomes: A cut-off minority site only reads the
> register (D-20261225-0432). Its ports and its certificate authority answer from the last table
> of standing that reached its router
> ([decision 0415](0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md)
> item 6), for the subjects that table holds admitted and unlocked. That table can be up to 90
> seconds older than the cut (item 7's ask), and this is said, not hidden; the one exception is a
> failed compile, which keeps the last good table: it is said in the status and raised as
> staleness is, with the table's age and the compile's reason (the coordinator, 2026-12-28 03:15).
> An act signed there waits on the administrator's device until the majority is reached again.
>
> **Amended 2027-01-01** (the owner's D-20261230-0015-4 and the coordinator's reading of it,
> D-20261230-0015-8; written by foldtrainb66 as it laid the block 47-registeranswer): the
> sentence before holds for every act but a lock, which acts at once wherever it arrives, even
> where most sites cannot be reached; revoking one device's, one person's or one administrator's
> key is a lock. A wipe, a deletion, every lifting of a lock and the revoking of an authority that
> issues for others, which cuts off all beneath it, still wait for the majority.
>
> **Amended 2026-12-28** (the same ruling, two clocks, D5): [decision 0415](0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md) item 7's late list (its newest
> signed moment more than 36 hours old) is a list: Mozilla's CRLite and OneCRL. It is not the
> table of standing. The table goes stale under items 7 and 8 here (asked again after 90 seconds,
> said after fifteen minutes). Neither is enforced. The table's moment is the time of the last
> register state the machine holds -- the newest checkpoint it compiled from, the time its last
> entry was logged --, never the time of the compile (the coordinator's answer 5 of 03:15).

**9. The enforcing points.** A WireGuard peer is removed on revoke (kept
to the certificate authority's address while a wipe is ordered and
unconfirmed) and filtered to that address on lock; `sshd`, where a project
configures SSH, answers by `AuthorizedKeysCommand` from a table compiled
from the register, written, synced and renamed, never shortened to nothing
(no key files, no `TrustedUserCAKeys`, no principals file: a checked
contract), and `ssh` by `KnownHostsCommand`, printing the host's exact key
and `@revoked` lines; RADIUS, on every router and on the plane (the
owner's D-20261225-0427 and -0429, which answer the study's question Q1
of a site's own RADIUS while cut off: yes, at all times), refuses and sends an RFC 5176 Disconnect-Request per session for every
logged restriction, retried until answered; a restricted key's session ends
by `cgroup.kill` on its scope; a plane instance is dropped from the trust
store on revoke; the updater counts only unrevoked signers; dbx is appended
only when both slots boot without the revoked leaf.

> **Amended 2026-12-28** (the coordinator's ruling R88-5 of 2026-12-27 and his ruling of
> 2026-12-28 02:55, D-20261228-0255; written by the block 47-registeranswer on 2026-12-31): TLS
> is an enforcing point of the register for devices' and service certificates, by the table of
> standing of [decision 0415](0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md) item 6, which every issuer -- the site's certificate authority, a router's
> own leaves included -- reads before it issues or renews, and RADIUS reads for every port.
>
> **Amended 2026-12-31** (simpler-r14's addendum item 2, the coldstart study's K21 as the
> coordinator accepted it, his r29 L4 (b) and D-20261230-0023; the block 47-registeranswer): **one
> table of standing on every machine**, compiled from the register's logged entries and never from
> a list, written, synced and renamed, never shortened to nothing, the last good one kept where a
> new one cannot be installed:
> [decision 0415](0415-one-revocation-list-on-every-machine-and-one-check-for-every-program.md)'s
> file `atomos-revocation-project`. It holds a row for each key of a subject that lives long and
> issues or is asked for -- a device, a guest, a foreign device, a plane instance, an issuing
> authority, a service --, admitted and unlocked, with the subject's kind and role and, for a
> foreign device, its `WireGuard` key; a short-lived leaf stands by its issuer's standing and its
> own validity and is never a row. Beside them, **one list of locked keys**, which grants nothing:
> every key the register withdrew -- each key of such a subject locked, revoked, wiped, suspended
> or superseded, which its issuer would otherwise still vouch for --, the digest of every
> administrator's key suspended or removed and of every key locked by its digest, each with the
> act that last decided it. No administrator's key is ever a row. Every reader named above reads
> this one table and compiles none: the SSH door, the link agent, RADIUS, the certificate
> authority, TLS and the updater. A plane instance suspended or revoked is no row of it: that is
> the trust store's plane instances. The updater counts only unrevoked signers by it: the velocity
> brake's executor refuses a version whose manifest a key it holds locked, suspended or removed
> signed before it judges it, and asks the table of the signer's key alone (D-20261227-1912: no
> act of atomos needs a second administrator's approval). On a machine of a project with a plane,
> an entry handed or carried in is taken as come to a site cut off from the register until the
> stream says otherwise (47-registeranswerstream): what it restricts goes into the next table at
> once, what it grants is kept as received and goes into no table (item 6; D-20261228-0255).

> **Amended 2026-12-31** (01-wireguardpeers): a WireGuard peer the
> project's file writes is removed by a version without it, built and
> installed, whose router then refuses the peer's handshake (the claim
> `wireguard:out`); the removal on revoke at once waits on
> 47-registeranswer's table of standing, which is not built, and the
> times from revoke and from the removal's version to the refused
> handshake are measured with it.

**10. Acknowledgements.** Every relying party signs an acknowledgement of
each restriction once its enforcing point has changed (its TPM usage key
over the checkpoint's size and root and the act's id). The revoking
command line verifies them itself, waits up to 60 seconds and names, among
the relying parties that must enforce the act, those asleep (only by a
closing statement they signed; an infrastructure machine never) and those
connected but silent, which alone raise an alarm, never on the plane's
word.

**11. The brake** ([decision 0097](0097-the-velocity-brake.md), as the
owner set it on 2026-12-24: "full administrators are never blocked by a
hard limit; everyone else is", D-20261224-1452) is judged by the writer
before it logs an act, over the register's own entries: an act of a signer
without `full` past its limit is not logged unless a second administrator
co-signs it; an act of a `full` administrator past a limit -- a second
infrastructure machine locked in one window among them -- is logged and
raises the alarm and the warning. An act counts once by its id; lock then
revoke of one subject once; the authority's consequences not at all.

**12. Theft.** Two certified checkpoints of the register that are not
consistent are a theft of acceptor keys, or an acceptor that voted again
after losing its state: every relying party alarms and grants nothing from
either; it never undoes a restriction it has already applied, applies no
further entry of either until the voter set's change names the keys
stolen (siteconcept2 section 1.2 item 7), and neither log is merged into
the other. Checkpoints of a writer that lost its standing are refused by
every acceptor that promised a newer epoch and never seen by a reader.

**13. Restore.** The register lives at every site's acceptor, so a plane
restored from a backup reads it from the others and is readmitted to the
voter set; nothing of it is rebuilt from a backup. Where the majority is
lost for good, what the survivors may do is the owner's open question on
the concept of sites (siteconcept2, question 4), and nothing is built
ahead of his answer; every administrator's command line keeps the acts it
signed and every relying party the acts of the restrictions in force, so
no restriction is forgotten by any answer.

**14. Validity is a backstop.** Device certificates are valid 30 days and
renewed daily against a fresh quote (M18.9); every channel accepts an
expired one with a fresh quote against the register entry; SSH host
certificates as 0268 says. A relying party the register cannot reach
learns of a revocation at the latest when the certificate ends.

**15. Projects without a plane.** The register lives in the project
store, and the command line of the administrator's own computer writes it
and reads it before every push and every `ssh`; "majority" does not apply,
and a project without the plane has exactly one administrator
(D-20261225-0852), who acts alone -- *changed 2026-12-28* (adminidentity):
as many as its owners admit, each acting alone on their own permission
(D-20261227-1526-31, D-20261227-1912) -- *changed 2026-12-30*
(planelessone): one again, as first decided (D-20261229-2152-16). The
devices' `sshd` table is compiled from the image's administrator list; a change of that list reaches the
devices with the next image, [0078](0078-the-tpm-anchored-minimum-version.md)'s
minimum version holding older images. *Changed 2026-12-31*
(registerbegunsealed; the coordinator's cut of 2026-12-29 and rule on
asking, findings.tsv foldtrainp-0r-4): whether the register was begun
(D-20261225-0413-3) is read from the project's vault opened, its seal
checked, never from its entries' names in the clear, which a name taken
out by hand would leave reading as a register never begun. A command that
signs asks the passphrase of the administrator's key once and reads the
register so; a command that only reads never asks, and where the names
keep no seed it says that it cannot tell a register never begun from a
name taken out, names the command that tells, and never passes as if no
register were kept. Beside the seed the vault keeps the highest checkpoint
of the register its writer logged, kept anew after every act: wherever
the vault is opened the register is read by the key its seed makes and
must extend that checkpoint, and a register put back from before its
newest acts is refused, never read. A register that extends it and is
still shorter than the heads the ledger's entries name stays item 8's lag:
the computer's copy, and the vault beside it, are older than the ledger's
replica. A key without `full` never opens the vault (decision 0096), so
its renewal and its holder's own removal are refused before anything is
written where the register lists it, until an owner logs such an act
(roadmap M18.65; the coordinator's ruling of 2026-12-31 on the review).

> **Amended 2026-12-31** (the coordinator's D-20261230-0023 on the owner's D-20261229-2358-5,
> which names this block's carrier; written by the block 47-registeranswer): **no image and no
> machine carries a list of administrators or their keys**: a machine holds one root of the
> project, a signed act carries its signer's credential with the chain to that root, and the
> machine checks the chain, its validity and the revocation list -- the table of standing's one
> list of locked keys (item 9) --, nothing by name; SSH takes a short certificate issued through
> Identity, or through the vault where Identity is out of reach, and no compiled table. **The
> register's standing reaches the devices in their image**: the command line compiles the table
> of standing (item 9) from the register's logged entries as it builds every image, and the
> image carries the table -- never the register's log, whose grants name the administrators'
> keys --; every start of a machine installs it, never over a table of a later moment, so that
> a suspension or a lock the command line logged is in force with the image that carries it,
> and no stream is needed. The table lies in a place kept across starts -- a dataset of the
> machine's pool, or its ESP where it has none (the coordinator's ruling 1 (a) on the block's
> review, 2026-12-31) --, so that a fallback to an older image keeps the later table; and the
> register is compiled entry by entry, an entry its rule refuses granting nothing, locking its
> subject's keys and named by the build (his ruling 1, item 3), so that one entry never stops
> every image. The image's administrator list and the updater's signer judged by it stand until the
> block that carries D-20261230-0023 for them (03-adminlistsgone) takes them away.

**16. Setup** writes into the bundle encrypted to the administrators
(Q-484) the newest certified checkpoint, the restrictions in force with
their acts and the administrator list, never the device inventory, bound
into the `enrol`-signed act; the new machine's admission counts once
logged, and it takes access peers only after a fresh checkpoint.

**The way of a lock, in a project of three sites:**

```text
admin CLI          writer (CA, holds       acceptors (one per      relying parties
(full or lock)     the register's          site)                   (routers, RADIUS,
                   standing)                                       sshd, link agents)
   |                    |                        |                        |
   |-- lock act ------->|                        |                        |
   |   (signed, id; also offered to the acceptors it reaches)            |
   |                    |-- check signer rule,   |                        |
   |                    |   brake; append        |                        |
   |                    |-- checkpoint (epoch) ->|                        |
   |                    |                        |-- hold entries, check  |
   |                    |                        |   tree and act; sign   |
   |                    |<-- acceptances --------|   acceptance           |
   |                    |   (majority reached:   |                        |
   |                    |    the act is logged)  |                        |
   |<-- position -------|                        |                        |
   |                    |== stream: entry + certified checkpoint ======>|
   |                    |   (or carried by any proven party)            |
   |                    |                        |      apply at once: peer
   |                    |                        |      filtered, table renamed,
   |                    |                        |      Disconnect sent
   |<===================== signed acknowledgements ======================|
   |   (CLI counts: applied / asleep by signed closing / silent -> alarm)
```

A cut-off minority site sees none of this until its link returns; it reads
the register as it stood when the cut began.

> **Amended 2026-12-28** (the coordinator's ruling of 2026-12-28 02:55, on 0379 beside decision
> 0415, D1): the sentence above reads: A cut-off minority site sees none of this until its link
> returns; it answers from the last table of standing that reached its router, up to 90 seconds
> older than the cut, with item 8's one exception, a failed compile (item 8).

## Alternatives

- **Ask the certificate authority at every use** (OCSP): as fast when it
  answers; when it cannot, every use stops or passes unchecked (an
  unreachable responder held clients 134.5 s without a timeout, and
  FreeRADIUS admitted revoked devices under its soft-fail setting:
  revocationway section 5.2). Rejected.
- **A revocation list kept by every relying party, short certificate
  lifetimes, acts travelling in images and pushes**: slow by the list's or
  the certificate's period, a site outage when the plane is down, or blind;
  a key revocation list of 0 bytes reads "nothing revoked" (measured).
  Rejected.
- **Restricting acts taking effect before the log holds them, carried
  device to device while the plane is unreachable** (revocationway's
  section 9 item 7): a block that a cut-off site applies and the majority
  never logs is a second writer; the owner ruled that blocks and wipes need
  the majority (D-20261225-0437). Rejected with its brake at every relying
  party, its revert and its held acts.
- **A sequencer with a standby key taken over by one administrator's act**
  (revocationway's item 5): a second consensus beside the standing, and two
  writers where the old one still signs. Rejected; the standing moves the
  writer.
- **Forks resolved by merging two logs into one** (revocationway's item
  10, by the union of their restrictions): a merge, which the owner's rule
  forbids ("nothing is written at two sites and merged later",
  D-20261225-0432); a certified fork is a theft (item 12).
- **A second key of the same person in separate custody as the second
  eye** (revocationway's question Q2): ended by D-20261224-1353.

## Consequences

- One reader, one rule for who may write, and one log replace ten lists;
  `sshd` needs no key files and no key revocation list; RADIUS needs no
  revocation list cache and gains its Disconnect; certificate lifetimes
  become a backstop. 0268's revocation part goes with the block that builds
  the register's answers (47-registeranswer); its authority, validity and
  certificates stay for clients outside atomos.
- **What a cut costs, said plainly**: at a site cut off from the majority
  no device is admitted and nothing is locked, unlocked, revoked or wiped
  until the link returns; a device locked elsewhere keeps its port and its
  certificate renewals there meanwhile, and the site's authority lists, on
  return, what it issued to devices locked during the cut (siteconcept2
  section 2.2). A project of two sites locks nothing while their link is
  cut; a third site, a router at a third place, ends that (Q-610).
  *Amended 2027-01-01 (D-20261230-0015-4 and -0015-8; foldtrainb66):* a
  lock is the exception -- it acts at once wherever it arrives, at a
  cut-off site and in a project of two sites whose link is cut too;
  unlocks, revokes of an authority that issues for others, wipes and
  deletions still wait for the link.
- **Three of the owner's earlier words now hold where a majority is
  reachable**, by his own later rule (D-20261225-0437): "any full
  administrator may suspend another administrator's key at once and alone"
  (D-20261224-1452-2), Q-480's "no delay before a security-relevant change
  takes effect, anywhere", and "installing or replacing a device changes
  its peers' record by itself" (D-20261222-2218, condition 3). At a site
  cut off from the majority each waits for the link.
  *Amended 2027-01-01 (D-20261230-0015-8; foldtrainb66):* a suspension
  of an administrator's key is a lock, which acts at once there too.
- **In a project of one site the site's acceptor is the whole majority.**
  If its state is lost -- the machine that holds it replaced or restored
  from a backup -- no voter is left to readmit it, and nothing is logged
  until the owner's answer on a majority lost for good is built (item 13).
  Where that acceptor runs, and what keeps its state, is the concept of
  sites' to settle.
- The study's question Q1 (a site's own RADIUS while cut off) is answered
  by the owner's D-20261225-0427, which came before this ruling: admission
  at network ports runs on every router, so the re-authentication period
  is the study's value with a site's RADIUS, 3,600 s.
- A relying party that hears from nobody learns nothing until it does; the
  revoking administrator sees which relying parties have not acknowledged.
- Every device of a managed project can read the fleet's device inventory
  and its lock history from the register (names, classes, administrators'
  keys, never persons' names or mail): said, not hidden.
- To reverse: the register is the one carrier; a later change of the
  commit rule changes the one mechanism of every global record, not this
  register alone.
