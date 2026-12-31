# 0456 -- Who may do what on a device, as one model: rights in the services and never by devices, `administer` on its scope, signing in by roles, one answer, a lost device

**Date:** 2026-12-31 · **Status:** accepted 2026-12-31: the owner's words of
2026-12-29 (21:52, "Rechteverwaltung sicher, vielseitig einstellbar und
eingrenzbar, aber nachvollziehbar und nicht zu verworren"; 22:01,
D-20261229-2201-2; 23:06, D-20261229-2306-4 and -2306-5; 23:58,
D-20261229-2358-5); on the owner's delegation of 21:52 the coordinator's
decisions D-20261229-2236 (adm-1 (a)), D-20261229-2306-8, D-20261229-2325,
D-20261229-2340 and D-20261230-0006-6 (dr9-3); and the coordinator's rulings
D-20261230-0023 and D-20261230-1104-5; on the study devicerights
(2026-12-29, its sections 2, 5, 6.2, 6.3, 6.4 and 8), recorded by the block
devicerightsrecord. This record builds nothing: each part names the block
that builds it, and the catalogue's table says which rights are in the code
· **Paragraphs:** §6b ("The command line speaks one way"), §12 ("The
hardening maxim") · **Evidence:** the study devicerights, its research on
the rights models of seven systems and on lost and stolen devices, and its
fresh reader's attack, kept outside the repository · roadmap M17.33, M17.34
· **Amends:** [0096](0096-the-administrators-rights.md) (the sixth right
`administer`, the scope `images`, a grant's label and its `until`),
[0297](0297-one-protected-dialog-for-every-secret-and-approval.md) (point
6's "no sixth right"; the certificate's "right on this machine" in the
answer to question 7 read as the right that makes root),
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(item 1's grants: the catalogue's rights on the scopes of sections 1 and 2,
and an `administer` grant whose `machines` scope names an infrastructure
machine refused by the register), Q-364 (root by `full`, or by `administer`
on its scope and never on infrastructure; no list of administrators on a
machine) · **Builds on:** [0082](0082-no-compatibility-before-1-0.md),
[0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md),
[0307](0307-atomos-ledger-the-one-log-engine.md),
[0388](0388-atomos-identity-s-directory-model.md),
[0418](0418-every-act-on-its-actor-s-permission-alone.md), Q-356, Q-482,
Q-483, Q-486, D-20261223-0818 as D-20261229-2236 replaces its one clause

## Context

The owner asked on 2026-12-29 at 21:52 that the management of rights be
secure, finely settable and narrowable, and yet traceable and not
tangled; at 22:01 that who may sign in be said by groups, per machine or
group of machines; and that full rights from afar go only to whoever is
entered as administrator for exactly this machine. The answers then lay
in 0096, 0379, 0388, Q-364, Q-486, Q-585, roadmap M17.33 to M17.37 and
briefs not yet started, and nothing said them as one. Root on a machine
was `full`'s alone (Q-364 as changed 2026-12-23), and `full` is the whole
project: a technician who is to repair one branch office's desks had to be
made owner of everything -- publishing, the administrators, the vault.

The study devicerights compared the rights models of Active Directory,
Entra ID, Intune, FreeIPA, Google Workspace, Teleport and Kubernetes, and
read the standards (NIST SP 800-53 Rev. 5 AC-2 and AC-6, ISO/IEC
27001:2022 A 5.18, BSI ORP.4, CIS Controls v8 6.8). It took a grant as
who, right and scope; rights that end by themselves (AC-2(2)); one query
that explains the path of every grant; revocation that ends running
sessions (AC-2(6)); nobody granting what they do not hold; and the
device's user no administrator by default. It avoided, each for its
documented failure: rights on single objects (Active Directory); an empty
scope read as everything and permissions merged across scopes (Intune's
scope tags); a device administrator's role that cannot be scoped and is
revoked late (Entra ID); nested groups on paths to privilege; approval
workflows that lock everyone out; an allow-all default (FreeIPA's
`allow_all`). For lost devices it read Apple's managed lost mode (the
sessions ended, the organisation's message shown, ended by the
administrator alone), NIST SP 800-88 Rev. 2 (a cryptographic erase is a
purge only where every copy of the key is destroyed) and NIST SP 800-124
Rev. 2 §4.3.3 ("remote wipe is a fundamentally unreliable security
control"), so a lost mode must hold without one.

The owner and, on the owner's delegation, the coordinator then settled
what the study had left open: every device belongs to the project and
holding one gives no right (own-1, D-20261229-2242-2, -2306-5);
`administer` (adm-1, D-20261229-2236); the erasure after a lost report
(D-20261229-2306-8); and no list of administrators on any machine (r95-q1,
D-20261229-2358-5, D-20261230-0023).

## Decision

**Said first: rights are given in the services, finely, never by
devices, and holding one -- as a person, a group or a place -- gives no
right of any kind and no sign-in, so that what stays are the fixed rights
of administration and their scopes, a scope saying where an
administrator's right applies and being no right a device gives** (the
owner, D-20261229-2306-5; D-20261229-2242-2, D-20261229-2325; the
coordinator's reading of 2026-12-29 23:08).

**1. The catalogue.** atomos defines the rights and a project grants them,
never defining one (0096, Q-482). Each permits what its row says, where
its row says, and nothing else. The last column says whether the right is
in the code's catalogue, `Right::ALL` of
`atomos_vault::administrator::rights`, or decided and not yet built, with
the block that builds it; a test of that module holds the column to
`Right::ALL`.

| Right | What it permits | Where it is enforced | Scope | In `Right::ALL` |
| --- | --- | --- | --- | --- |
| `full` | Everything but acting for persons: authoring and signing a version (publishing), admitting and removing administrators, the vault, every other right of this table but `persons`, and root on every machine, infrastructure included | the command line's publishing, administrators and vault; a device's update receiver; the register's rule of who signs; `may_become_root` | the project, never narrowed | yes |
| `rollout` | Starting, pausing and advancing the rollout of signed versions and security updates; never authoring one | the plane's rollout, which brings it | the project, sites, images or machines | yes |
| `enrol` | Installing a device and admitting it, within the count and the end its grant may carry (0291) | Setup's `enrol`-signed act and the register (0379 items 1 and 16) | the project, sites, images or machines | yes |
| `diagnostics` | Reading a machine's state and changing nothing; no login | the attested report read from afar (roadmap M17.17) | the project, sites, images or machines | yes |
| `lock` | Locking a device and reporting it lost; never unlocking it, which is `full`'s (0418, Q-486 as amended), and never erasing it (D-20261229-2340) | the register's lock (0379 item 3) | the project, sites, images or machines | yes |
| `administer` | Root on the machines of its scope that are not infrastructure: run0 at the machine's screen and in the administrator's own SSH session from another machine, the shell relay (M17.33), ending a machine's services (D-20261226-1705) | `may_become_root`, on the certificate presented at the screen and over SSH | sites, images or machines entered, never the whole project; a machine named is never infrastructure | no: D-20261229-2236, built by 01-administerright |
| `persons` | Acting for persons on their requests about their data -- describing, exporting, erasing, recording a decision on an objection, answering who looked -- the answer going to the person or the data protection contact; it reads nothing for itself | the plane's requests about a person's data | the project or sites | no: D-20261229-2312, built by 11-actforperson |

`full` holds every right but `persons`: acting for a person is never
`full`'s (D-20261229-2306, the coordinator's ruling on the privacy
concept's point 6), and 11-actforperson writes `persons` into 0096. Which
of 01-administerright and 11-actforperson lands second numbers the
catalogue in 0096's amendment; the scope `images` comes with
01-administerright and is open to every scoped right.

**Root** is `full`'s on every machine, and `administer`'s on the machines
its scope covers that are not infrastructure. One function,
`may_become_root(held, machine)` in atomos-vault's rights, decides it at
every reader (01-administerright item 4), and nothing else grants root: no
group, no `sudo`, no other right. The rest of D-20261223-0818 stands --
becoming root is run0 and for the project's administrators alone, and people
who need tools work in development environments -- and D-20261229-2236
replaces only its clause "no sixth admin right". **Infrastructure** is
judged by the role of the machine's admission -- a router, the plane's host,
Identity's database, a backup hub, any machine that serves others -- or a
plane instance, never by its class (D-20261230-1104-5, the coordinator's L5
(c) of 2026-12-30): root there reaches the whole project (the register's
writer, RADIUS, every person's record, the backups), so only `full` is root
there. A `machines` scope of `administer` that names an infrastructure
machine or a plane instance is refused at its field by `validate` and by the
register; a `sites` or `images` scope stands, and `may_become_root` leaves
out the infrastructure machines in it, judged by the role at each reader --
so a site's router, which every site has (0379 item 4 as amended by 0420),
never voids a grant on the site, nor does a router or backup hub admitted
there later (the coordinator's decision on the review of this record,
2026-12-31). `administer` is given on exactly the sites, images or machines
entered (D-20261229-2236), so a scope of the whole project is none of its
scopes. A machine whose version does not yet know `administer` refuses it
there, and the grant stands (01-administerright item 7).

**What root can read, said plainly.** Root on a machine -- by `full` as by
`administer` -- reads the machine's secrets bundle and signs its register
acknowledgements. While a person is signed in it reads her open data until
SELinux enforces (09-selinuxenforce), as root by `full` can; from then on a
root session cannot open her files or her unlocked passwords, as
05-selinuxbase2 item 4 builds under the recommended answer of the owner's
open question adm-2, which is what is built until the owner answers.
D-20261225-0846 holds for a signed-out person and for every backup: nobody
but the person opens her data. On an image with a person's session the risk
analysis notes each `administer` grant (01-administerright item 5).

**A rise to root** is asked as the blocks that build it say: at a screen
by a certificate medium and never the account password (44-rootatscreen,
D-20261230-0240), over SSH without a question only under
D-20261227-1526-32's two conditions and the grant's own `--no-prompt`
(01-administerright), and otherwise refused over SSH, where run0 cannot
ask. Every rise, by `full` or by `administer`, over SSH, at the screen and
through the relay, is an act of the administrators' own log -- the
project's acts on 0307's one engine, written by 01-administerright --
naming the administrator by the credential's chain, the machine, the
right, and the start and the end of the session. The person is not told
(D-20261229-2152-10), and her access log never lists it (D-20261230-0055-3
as answered).

**2. Scopes.** A right other than `full` is held on the project, or on
named sites, images or machines: flat sets, never a tree. An image is the
project's one way to group machines, which share its configuration, so
the owner's "group of machines" needs no group object of devices, and
Q-486's "no device groups" stands: an image is configuration, not an
object of the directory. A scope that names nothing, or a site, image or
machine the project lacks, is refused at its field (0096); `full` is never
narrowed; each grant holds on its own scope, and grants are never merged
across scopes.

**3. Grants.** A grant is one act of the admission register (0379), signed
by one holder of the right to sign it (0418): a holder of `full`; at the
founding, the founder; and the project's recovery key by a succession alone,
which enters an administrator and suspends every key that held `full`
(D-20261229-2152-17; D-20261229-2152-18 as amended 2026-12-31, one text with
D-20261231-0245). It names a person's key, a right, a scope and its `until`.
A group holds no right: where Identity's membership proposed the grant, the
group's name is the act's label and grants nothing (03-admissiononce), and a
group of administrators who may sign in somewhere is a role (section 4).
Identity shows and proposes, and a membership counts only once a holder of
`full` has signed the person's grant (D-20261228-0305-4, D-20261229-2211).

**A machine reads no grant** (the owner's answer to r95-q1,
D-20261229-2358-5; D-20261230-0023). An administrator gets full rights on
a machine from afar through Identity, and through the vault where
Identity is not reachable. No image and no machine carries a list of
administrators or of their keys: a machine holds one root of the project
and checks a signed act's chain to it, its validity and the one list of
locked keys, nothing by name. SSH and the machine's screen take a short
certificate issued through Identity or the vault for the rights its grant
holds there (43-personcert issues it, 44-sshadmincert reads it over SSH,
44-rootatscreen at the screen; D-20261230-0240), never valid past the
grant's `until`: the `until` bounds the credential, and the machine judges
the credential's own validity. A lock of a key acts at once; lifting it,
a wipe and the revocation of an authority that issues for others wait for
the majority, and a lock never takes the last holder of `full`
(D-20261230-0015-4, -0015-8). Where Q-364 had a machine judge "from the
signed list" and the study a machine answer "from its own tables", read
these terms; decision 0379 item 15 gets its dated line of
D-20261230-0023 from 02-registeranswer, or from 03-adminlistsgone or
44-sshadmincert where one of them lands first, never a second text here.
A project without a plane has one administrator, and atomos says so when
another is added (D-20261229-2152-16, built by 03-admissiononce).

**4. Signing in** is what a role permits (03-signinrule). A role of the
project's configuration names where its members may sign in -- `sign_in`
with `images`, `sites` or `machines` -- and Identity assigns groups to roles
at run time, 0388's one relation (Q-356: a group has no right until it is
assigned a role); without Identity the role names the `users` module's
groups -- "in the YAML or in Identity" (D-20261229-2201-2). **Where no role
names the machine** (D-20261229-2325): every person of the project may sign
in on an image with a person's session, and the administrators on an image
without one. The device's holder plays no part: assigning a device gives no
sign-in, a laptop for one person is said by a role, and personal data are
sealed per person, so that a second person at the machine reads nothing of
the first's. **Administrators sign in where root is theirs**: `full`, or
`administer` there; the owner's "a named group of them" on a server is a
role, or the grants to each of them labelled with the group's name. One
judgement, `may_sign_in(machine, person)` in atomos-access, decides at the
greeter, at the account phase of Identity's Unix client and at `sshd`; a
refusal names the role, its line and the group that would admit; and on a
device reported lost it refuses everyone until a holder of `full` unlocks it
(section 6). **Postponing a restart** within its deadline belongs to whoever
sits at the device's screen, holder or not: it concerns open work, and it is
no act of the holder and no right (D-20261229-2340).

**5. One answer.** `atomos device show <machine>` says who may do what there
and by which line, and `atomos device why <person> <machine>
[<right>|sign-in]` answers yes or no, with the line that grants it or, for a
no, the lines that would. Every row names its source -- an act of the
register with its signer and day, a file and line of the configuration, or
"default: <rule>" -- and its `until`. One function,
`atomos_access::explain`, beside the presence, verdict and record that crate
holds for every asker, makes both, and a property test holds it equal to
every enforcing judgement; Identity and Grafana show the same rows, to
administrators alone (04-accessanswer). **On a machine** the answer is what
the machine itself judges: the roles and defaults of its image for signing
in, and for an administrator `full`, or `administer` covering it, by the
certificate presented. It names no person who holds a right there, since it
has no list of them; the whole table of grants is the register's, answered
by the plane or, without one, by the administrator's command line.

**6. A lost device.** Its states: in use; lost; closed, from its first
contact on; then unlocked, erased or revoked.

- **Who reports it.** The person who holds it, by her own key: the holder's
  one act (D-20261229-2306-4). Or an administrator: for a person with one
  device only, who has no other to report from (D-20261229-2306-8), and for
  every device a group or a place holds, which gives nobody an act
  (47-lostdevice). A report is the register's `lock` with the reason `lost`;
  it locks at once wherever it arrives, even where most sites cannot be
  reached (D-20261230-0015-4), and every administrator is told at the
  report. An infrastructure machine is locked by `full` alone (0379 item 3).
- **Its erasure** (D-20261229-2306-8). Confirmed by a holder of `full`,
  which clears the TPM by its lockout authorization; or written by the plane
  under the project's signed rule after its number of days -- 7, unless the
  project sets another -- unless an administrator stops it as found (the act
  `found` and who signs it are 47-lostdevice2's); that erasure purges and
  overwrites but leaves the TPM uncleared, and its receipt says so. Never by
  the person's signature alone, never of an infrastructure machine; it waits
  for the majority as the register's `wipe` does (D-20261230-0015-8); a
  device offline erases at its next contact, and one that never reaches a
  network again is never erased from afar. The `lock` right alone erases
  nothing (D-20261229-2340). 47-lostdevice and 47-lostdevice2 build it and
  write it into roadmap M17.34 and decision 0379 items 1 and 3.
- **At its first contact** (dr9-3, settled as the study's section 6.2,
  D-20261230-0006-6), by whatever path the lock reaches it (0379 item 6),
  the device ends every session as a logout does, so that every person's
  data closes and unsaved work is lost, the lesser harm; nobody signs in, at
  the greeter, the lock screen or over SSH, and the greeter and the lock
  screen say why with one sentence -- "This device has been reported lost.
  It belongs to <project>. Please contact <the project's contact line>." --
  at every start too, from the device's own register state; and it
  acknowledges (0379 item 10). The register's `unlock`, by `full`, from
  afar, lets people in again: nobody travels, no recovery key is typed, and
  the seal is not touched (05-lostondevice).
- **Without a network nothing new happens**: no lock after days without
  contact (the owner's never-row of 2026-12-18). What holds a device that
  never connects is what holds every device every day: it opens by its TPM
  alone, with no start PIN (D-20261230-0009), every person's data stays
  closed until her own sign-in, and its locked session and its DMA
  protection stand. **Without a plane there is no lost mode**: the register
  reaches a plane-less project's devices with its next image (0379 item 15),
  and 47-lostdevice's manual page says what the one administrator does -- a
  new image without the device, and its secrets rotated. **At a site cut off
  from the majority** the lock acts on every party it reaches and is shown
  as not yet entered until the majority logs it; the erasure waits for that
  log (D-20261230-0015-4, -0015-8).
- **The credentials go with the device**: its own certificate, WireGuard
  peer and SSH host key (0379 item 9), and what Identity issued to it --
  sessions, tokens, the passkeys it proved -- are ended or suspended with
  it, the person's other devices keeping theirs (07-credentialcascade).
- **A lost machine's secrets are rotated** as a leaver's are: the leaver's
  one act with a machine as its subject renews every entry the machine's
  images' bundles carried, after a preview and on the actor's yes
  (47-leaverrotation2; Q-436, Q-437).
- **A reported loss also retires the person's recovery code**
  (D-20261230-0108-4 as amended): at her next sign-in, a fresh secret, a new
  recovery code, and her datasets copied into new encryption roots, never by
  a change of key (40-lossrekey). Until then the old code signs nothing
  alone: from the verified report until her code is renewed from a project
  device not itself reported lost (D-20261231-0042).

**7. What the model leaves out, on purpose.** Four eyes (0418). Rights a
project defines, and roles of rights (0096). Steps that activate a right
for an hour: they protect only through a second person's approval, and
there is none (0418), while the activation would be signed by the key a
thief holds. Rights merged across scopes. Nested groups. An allow-all
default. Rights granted by Identity alone. Rights granted by a device or
by holding one (D-20261229-2306-5). A seal revoked at the lost device's
contact: it would need a write-authorised index of the TPM and a place in
the rebuilt seal, it would turn a lock the person may sign into a
recovery at the device with the paper key, and it stops only the thief
who lets the device connect (the study's section 6.2); an erasure by
`full`, which clears the TPM, is the strong end. A review that removes
grants by silence. A lock after days without contact and the remote
writing of firmware settings (the owner's never-rows of 2026-12-18).

**Not in this record.** Whom a device belongs to and its holder: own-1 is
answered -- every device belongs to the project and a person's data to the
person; a holder, a person, a group or a place, only where Identity exists,
giving no right of any kind; the holder's one act is reporting the device
lost; administrators oversee its messages and monitoring, while what the
desktop says by itself at its screen is for whoever sits there
(D-20261229-2306-4 as amended 2026-12-30, ruling A1; decision 0256); a
server is always the administrators' (D-20261229-2242-2, -2242-3, -2306-5)
-- and 06-assignedperson writes that paragraph here. How a machine opens:
every machine by its TPM alone, with no start PIN (D-20261230-0009, pin-1),
and servers and routers start everything by themselves (D-20261229-2358-6,
uw-1); srv-1 is settled by them, its answer (a) refused (D-20261229-2247-2).

## Alternatives

- **No sixth right; root for `full` alone** (D-20261223-0818 as it stood,
  adm-1 (b)). Cost nothing to build, and made every branch technician
  owner of the whole project, against the owner's 21:52 (giving someone
  administrator rights that hold everywhere "is of course bad").
  Replaced by D-20261229-2236.
- **A device administrator's role over every device** (Entra ID's). It
  cannot be scoped and is revoked late; `administer` is scoped, and the
  scoped forms of FreeIPA's sudo rules by host group and Teleport's
  `host_sudoers` are its model.
- **Groups of Identity as holders of grants, a membership counting once
  signed apart, and `until` judged by the register's newest heartbeat and
  the TPM's clock** (the study's section 5.3, brief 02-admingroups).
  Withdrawn by the coordinator (L5 (a), 2026-12-30): with no grant read on
  a machine, a certificate of hours carries the rights, so `until` is one
  bound on its issue (43-personcert), and a group is the act's label.
- **A group object of devices** (the study's brief asked for "device
  groups"). Refused by Q-486; the image already groups machines.
- **A machine answering who may do what from a table of administrators it
  holds** (the study's section 5.5). Refused by D-20261229-2358-5 and
  D-20261230-0023: a list on a machine goes stale.
- **The person wiping her own device** (0379 item 3 as written). Refused
  by the owner's own-1 and D-20261229-2306-8: a stolen key could erase a
  device unasked, and only `full`'s erasure clears the TPM.
- **A lock that waits for the register's log at a cut-off site** (the
  study's section 6.2). Replaced by the owner's D-20261230-0015-4: a lock
  acts at once wherever it arrives.

## Consequences

- One table, here and in the manual's [Administrators and their
  rights](../../manual/src/concepts/administrators-and-rights.md), says
  who may do what on a device; a test holds both tables' rights to
  `Right::ALL`, so the block that adds a right to the code makes its row
  say so in the same commit.
- Amended in place by this record, dated: 0096 (the sixth right, the scope
  `images`, a grant's label and `until`), 0297 (point 6, and the
  certificate's right of question 7), 0379 (item 1's grants), Q-364,
  roadmap M3.36 (a sixth right is made), roadmap M17.33 (a holder of
  `administer` on the device grants a relay to their own key, `full` to
  anyone's; no notice to the person), roadmap M17.34 (the lost mode of
  section 6), the never-row "A live moderated shell", REQ-PERM-129 and the
  schema's S-ROLE-3 (the fixed catalogue, `Right::ALL`).
- Built by others, each named where it applies: 01-administerright,
  11-actforperson, 03-admissiononce, 43-personcert, 44-sshadmincert,
  44-rootatscreen, 03-signinrule, 04-accessanswer, 47-lostdevice,
  47-lostdevice2, 05-lostondevice, 07-credentialcascade,
  47-leaverrotation2, 40-lossrekey, 06-assignedperson and
  02-registeranswer. Until they land, root stays as decided before:
  `full`'s alone.
- What it makes hard: a scoped root reads the open data of a person signed
  in until SELinux enforces, and more people may hold root than before;
  each `administer` grant is in the risk analysis and in the answer of
  section 5. Reversing `administer` is removing one variant of the
  catalogue and its grants, before 1.0 without compatibility (0082).
