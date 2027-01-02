# 0096 — The administrators' rights: a fixed catalogue in the signed list

**Date:** 2026-12-16 · **Status:** amended; accepted · **Paragraphs:** §4, §5,
§12, §13 · **Amended by:**
[0229](0229-ssh-keys-are-declared-and-outside-the-home.md);
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(`sshd` takes administrators' keys from the register, not from key files);
[0291](0291-one-device-identity-admitted-once-proven-at-every-contact.md) (2026-12-24, recorded 2026-12-30: an `enrol`
grant may carry a count of devices and an expiry);
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27 (no
co-signer, no four eyes; an unlock a full administrator's act, as Q-486 as
amended says);
Q-491 (2026-12-16: a project lives in atomos's own project store, not in
Git; this record's sentence on mail addresses in a Git history pointed
there, and to the admission register, on 2026-12-31 by the block of
decision 0445);
[0456](0456-who-may-do-what-on-a-device-as-one-model.md), 2026-12-31 (a
sixth right, `administer`, root on its scope and never on infrastructure;
the scope `images`; a grant's label and its `until`);
putbackremoved (2027-01-01, realuse-r35-2: what the anchor guards, and the
keys a removal took out kept where it was written)

> **Amended 2026-12-23** (the owner, 2026-12-23 05:55 and 07:45,
> D-20261223-0745): the diagnostics principal and its program removed. A
> shipped shell script is no longer allowed, and the principal's forced
> report was one; the read-out is the attested report (Q-473, roadmap
> M17.17) over atomos's own mutual TLS (Q-462), which is not built yet. No
> account `atomos-diagnostics`, no keys file and no
> `/usr/lib/atomos/diagnose` are built; `sshd` lets in exactly `ssh.users`.
> The right `diagnostics` stays in the catalogue as what is to admit an
> administrator to that remote reading; until it is built, the right gives
> no access at the machine. The paragraphs **The diagnostics principal** and
> **SSH certificates for the principals** below are superseded by this
> note; nothing replaces them at the machine.
>
> And each machine's configuration no longer carries what every
> administrator holds there (the coordinator, 2026-12-23, on the block's
> review): nothing at a machine read it once the principal was gone, so
> `Config::administrators` keeps each admitted administrator's name and
> where the list says they are external, and no longer their key, its days
> or their rights worked out for the machine. The first reader -- the
> admission to the attested report (roadmap M17.17) -- brings back what it
> reads. The sentence on `Config::administrators` under **Every
> enforcement point reads the same list** below is superseded by this.

> **Amended 2026-12-20** (reconciliation R-26; Q-587): three answers of
> research `admin-rights.md` §7, decided by the coordinator on 2026-12-16
> about 01:50 under the owner's licence for the research's questions, and
> not carried here until now:
> - **(3) An external administrator is an Identity person of kind
>   external**, with a sponsor and an end date of at most one year,
>   their key expiring with it. Left unlinked to Identity, an external is
>   possible only with the acknowledged warning. Until Identity is built
>   (M6), the `external-administrator` acknowledgement below is the form
>   it takes; roadmap M6.25 carries it in those words.
> - **(5) A person's key who is not an administrator** is their personal
>   SSH and signing key -- their SSH access where an access role allows it,
>   their public key in Identity -- never a recipient of the vault, and it
>   grants no right by itself.
> - **(6) No four eyes on reading secrets**: every read through the
>   Management Server is logged and braked ([decision
>   0097](0097-the-velocity-brake.md)), and reading is a right few hold.
>   The research's "an opt-in per vault entry after 1.0" is not taken:
>   there is no deferral past 1.0 (the coordinator, the same night; the
>   owner's rule that everything decided comes before 1.0).

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325): **`sshd` takes
> administrators' keys through `AuthorizedKeysCommand`**, from a table
> compiled from the admission register -- or, in a project without a
> plane, from the image's administrator list -- and not from key files.
> The list's grants, scopes, suspensions and removals are acts of the
> register.

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912): **the four-eyes rules are
> withdrawn, and there is no co-signer.** Adding, re-appointing and
> removing another administrator, however many remain, and an unlock each
> take effect on the signature of one administrator who holds the right
> they use -- `full` for the list -- and a second administrator is added
> without the recovery key. Identity's disabling of a person stays braked,
> never leaving fewer than two administrator keys on record (Q-483 and
> Q-645). **An unlock is a full administrator's act**, as Q-486 as
> amended on 2026-12-20 says (D-20261218-0000-3): the `lock` right locks a
> device and no longer unlocks it, which the table below still says. The
> velocity brake asks this catalogue no longer whether a co-signer may
> consent: it asks only whether the actor holds the right used, and
> `Project::cosigns` and `Grants::cosigns` lose their meaning as a
> co-signer's test (their removal or rename is the removal blocks'). The
> floor of administrator keys on record (Q-645, D-20261223-0248) is no
> four-eyes rule and stands. Below, the paragraph **Changes are an
> owner's, with consent where the brake asks it** and its two sub-points,
> the Alternative's "Four eyes, the brake's hard block and notification
> protect instead" -- now the brake's hard block for every actor without
> `full`, the alarm and the record of every critical act, and
> notification -- and the Consequence "the brake's co-signing reads them"
> are superseded by this note.

> **Amended 2026-12-31** by [decision
> 0456](0456-who-may-do-what-on-a-device-as-one-model.md) (the
> coordinator's D-20261229-2236 of 2026-12-29 on the owner's delegation of
> 21:52, adm-1 (a)): **a sixth right, `administer`**: root on the machines
> its scope covers that are not infrastructure -- run0 at the machine's
> screen and in the administrator's own SSH session from another machine,
> the shell relay, ending a machine's services -- infrastructure judged by
> the role of the machine's admission (a router, the plane's host,
> Identity's database, a backup hub, any machine that serves others) or a
> plane instance: a `machines` scope that names such a machine is refused
> at its field, while a `sites` or `images` scope stands and gives no root
> on the infrastructure machines in it; `full` holds it everywhere and
> alone is root on infrastructure. It is decided and not yet in the code:
> 01-administerright adds `Right::Administer` and the one judgement of root,
> `may_become_root`. **A further scope, `images`**, beside `machines` and
> `sites`, for every right but `full`: the project's one way to group
> machines, with no group object of devices (Q-486). **A grant** is one act
> of the admission register to a person's key, with its `until`, which
> bounds the short credential issued for it (43-personcert); a group of
> Identity is the act's label and holds no right. The table below names
> the five rights of 2026-12-16; the catalogue as decided, `persons` of
> D-20261229-2312 among it (written here by 11-actforperson), is 0456's
> section 1, and `Right::ALL` is the code's.

> **Amended 2027-01-01** (putbackremoved; realuse-r35-2, lived on
> develop 2e09ef8e6bc): **the anchor lies in the vault, and a vault put
> back brings its anchor back with it.** It finds a list changed beside
> its vault -- an admission, a narrowing or a recovery block put back by
> hand -- and not the list and the vault put back together, as a removed
> owner's `git revert` of their removal puts both back: the vault they
> held before opens with their key again, and the two agree. What finds
> that is the computer that wrote the removal: every write of the
> project's vault keeps, beside the vault's copies in the keys directory
> and in the same write, the fingerprint of each key it takes out of the
> vault -- an owner removed or left without `full`, a key renewed, the
> recovery key replaced -- with who held it, in the clear and never
> sealed to anyone. That record never rotates with the copies; a key
> leaves it only where a write on that computer seals the vault to the
> same key again, or `atomos vault accept` gives the key the vault back,
> its summary naming the key. A vault sealed to a key on the record is
> refused as put back -- at a build, a test and a publication that
> builds before anything is opened, at every guarded write before
> anything is written -- by a revert, a copy laid back or an admission
> made on another computer, which that computer cannot tell apart --
> naming the key, its holder and the two ways out, `atomos vault
> restore` and `atomos vault accept`. `atomos validate` opens no vault
> and judges nothing of it. **What neither finds:** the removal put back
> on a computer that never wrote it -- a clone made afterwards, another
> administrator's -- a vault the removed owner, who holds the vault of
> before and its key, seals anew to another key of their own, and at the
> machines, which read the list the image carries. Its lasting end is
> the project's own store (Q-491), whose writers are the admitted ones
> (the coordinator, 2027-01-01, on realuse-r35); until it is built, a
> removed owner's write access to the repository is taken away at once.
> The sentence "**The anchor keeps every admission.** ... put back by
> hand, it would grant again" below is read with this note.

> **Amended 2027-01-01** (acceptnamed; the coordinator's brief and its
> addenda of 08:40 and 09:51, from putbackremoved's report and joinread's
> read of it): **a removed person is given the vault back only by their
> name typed, and the record is never lost in silence.** Where `atomos
> vault accept` would give the vault back to a key on the record, it
> names the person, the day they were taken out and by whom as far as
> the record knows -- each row keeps the day and the administrator whose
> key the write was made with -- says that every secret opens with that
> key again, and goes on only once that person's name is typed at a
> terminal, the same letters in the same case (`recovery` for the
> recovery key, the fingerprint where nobody is named); with no terminal
> and under `--yes` it refuses, naming the next step. The record is
> written whenever a copy of the vault is kept, a table without a row
> where no key was taken out, so that the copies witness it: not there
> beside them it is refused as lost, never read as "nobody was removed".
> It ends with a closing line counting its rows and holding their
> SHA-256, so that a file cut off at a line's end is refused as damaged,
> as one cut inside a line is; a record in the form written before this
> note is refused at its first line and never read (decision 0082). A
> lost record's one way out but a backup is `atomos vault accept`, which
> writes it anew only once the record's file name is typed at a terminal
> -- in step or not, refused under `--yes` and with no terminal -- with
> each key a copy kept before the newest is sealed to and the newest is
> not, and gives the vault back, each by the name typed, to every key
> the vault is sealed to that the vault this computer wrote last is not
> (the independent review's finding 1; the coordinator's ruling,
> 2027-01-01 14:30). `atomos vault restore`, which writes a lost record
> anew too -- with the same keys, and each the vault it puts back takes
> out -- asks for the same word first, before the passphrase, and
> refuses alike (the interdiff review's decision 1). A write that takes
> a key out lets go every copy sealed to it, so the copies show one only
> where an acceptance kept such a copy: every other key the record kept
> is given up, and the typed name is what stops a script from giving it
> up unseen. This guards against loss and accident: who can write the
> person's own files at will writes a closing line too.
> **Its limits:** a project that kept copies before this note, and so
> never had a record, is not told apart from one whose record was taken
> away -- both are refused as lost and led through the same accept, once;
> a row of the earlier form is not carried over, so a removal written
> before this note is known only where the vault of before is still
> sealed to the key, as that accept names it. Where the record is lost,
> the holder a key given back is named for is read from the project's
> file as it is now, which a revert may have put back; the fingerprint
> beside the name is what the vault is sealed to.

## Context

Until now every administrator of a project could do everything: sign a
version for every machine, open the whole vault, admit and remove the others
([decision 0057](0057-the-administrators-trust-model.md),
[decision 0060](0060-the-administrators-keys.md)). An organisation that lets
its helpdesk look at a machine at night, or a branch office's technician roll
out an update there, had to make them owners of everything.

A research design (`research/admin-rights.md`) proposed 23 rights in eight
roles, change-control classes with seven-day delays, and a quorum memory. The
owner decided otherwise (2026-12-16, 01:31 and 01:45): **a handful of fixed
rights, defined by atomos alone; users never define roles; the rights live in
the one signed administrator list -- name, mail, key, rights -- the same
whether Identity runs or not; Identity only shows them; every enforcement
point reads that list; no waiting times anywhere.** The decisions are
recorded as [Q-482](../QUESTIONS.md#settled) (the catalogue) and
[Q-483](../QUESTIONS.md#settled) (one person, two credentials; its Identity
side is roadmap M6.25).

The state of the art agrees on the shape. Active Directory's built-in groups,
Entra ID's built-in roles, AWS's managed policies and Kubernetes' default
ClusterRoles each began with a small fixed set and grew custom roles later --
and each one's incident reports show the custom roles, not the built-in ones,
as where privilege creeps (NIST INCITS 359 calls this the role-engineering
problem). A product that decides the catalogue can test every right at every
enforcement point; one that lets each customer define roles cannot.

## Decision

**Five rights, in `atomos_vault::administrator::rights`, and no other.**

| Right | What it allows | Scope |
| --- | --- | --- |
| `full` | Everything: publish (author and sign a new version of the project), admit and remove administrators, the whole vault | The project; never narrowed |
| `rollout` | Start, pause and advance the rollout of versions already signed, and of security updates | Project, machines or sites |
| `enrol` | Install a device and admit it to the project | Project, machines or sites |
| `diagnostics` | Read the machine's state; change nothing | Project, machines or sites |
| `lock` | Lock a device, and unlock it again | Project, machines or sites |

Where each enforcement point reads the list is drawn in the manual's
[administrators and their rights](../../manual/src/concepts/administrators-and-rights.md).

- **Written in the list, signed by the admission.** Each entry of
  `administrators` carries `mail`, `rights` -- each a `right` and optionally
  `machines` or `sites` it is held on -- and `external: true` for a person of
  another organisation. The admission signs the entry's key record and then
  its appointment (mail, external, rights): a right written by hand, or one
  carried from another entry, is refused where the project is read. Only an
  administrator who holds `full` admits; the recovery key admits as before
  (decision 0060), with the rights it writes signed the same way. As the
  recovery key admits to every right, vouching for it, replacing it and
  confirming a use of it are an owner's signatures too, refused at
  `recovery.made.by`, `recovery.rotated.by` and
  `recovery.used.confirmed.by` from anybody else. Renewal
  signs the key alone: renewing never changes what one holds.
  `atomos admin rights <name> --right ...` is an owner appointing anew, the
  admission re-signed. An admission stands on its admitter's `full`: taking
  `full` from one who admitted anybody -- the first administrator admitted
  themselves -- is refused, and they are removed (their admissions signed
  again by the remover) and admitted anew instead.
- **The catalogue refuses what makes no sense.** A right named twice; another
  beside `full`, which holds them all; `full` narrowed to machines or sites; a
  scope naming nothing, or a machine or site the project lacks. Each refusal
  points at its field.
- **Every enforcement point reads the same list.** The CLI lets only an owner
  admit, remove another, open the vault and publish (`atomos publish`, the
  one signer since [decision 0098](0098-versions-pushed-without-a-management-server.md)).
  A device takes an update only as an owner signed it, and its receiver
  admits only a certificate an owner's key issued: `/etc/atomos/administrators`
  lists the owners. Each machine's configuration carries every administrator with what
  they hold *on that machine* (`Config::administrators`), which the modules
  and the claims read.
- **The diagnostics principal.** Where a machine's SSH is on and an
  administrator holds `diagnostics` there -- `full` included -- the build
  makes the account `atomos-diagnostics`, whose keys are exactly those
  administrators' in a file of root's (`/etc/atomos/ssh/atomos-diagnostics`),
  and whose shell is its one program, `/usr/lib/atomos/diagnose`: it says
  the machine's state -- name, version, kernel, uptime, load, memory,
  systemd's state and every failed unit -- and refuses any command a client
  asks for. `sshd` reads those keys for that account alone and gives it no
  terminal, and each key line carries the key's `expiry-time` (the day it
  expires, UTC): a key that signs nothing any more (Q-389) opens nothing
  either, on an image built before it expired too. A machine on which nobody holds the right has no such account,
  and its claims say that `sshd` allows nobody in as it. This is the second
  account restricted to a program of its own, after the backup's endpoint
  (decision 0058), and the account pattern's test names both.
- **The vault is the owners'.** Today no scoped right needs a secret: the
  vault's recipients are the administrators who hold `full` and the recovery
  key, and losing `full` rotates the vault's data key forward as a removal
  does. An administrator admitted to scoped rights only is never a
  recipient.
- **The anchor keeps every admission.** The project's file is anyone's who
  commits, and an admission removed or narrowed stays validly signed: put
  back by hand, it would grant again what an owner took away. The vault's
  anchor therefore names the owners' keys and, for every other admitted
  administrator, the key their admission is over with the appointment it
  vouches for (mail, external, each right and scope). Admitting,
  re-appointing and removing a scoped administrator open the vault and write
  the anchor -- an owner's acts, whose key opens it under the same
  passphrase. A scoped administrator's own renewal leaves the admitted key
  as it is, so it needs no vault; one who removes themselves cannot write
  it, so a list that only lacks a scoped administrator the anchor keeps is
  no difference, and the next owner's write keeps the list without them.
  Until then their own admission put back is not detected -- it grants only
  what they held, to their own key.
- **Changes are an owner's, with consent where the brake asks it.** Adding,
  re-appointing and removing another administrator are an owner's acts.
  Removing oneself needs nobody, where one admitted nobody, founded nothing
  and signed nothing of the recovery key. The four-eyes rules -- a second
  administrator added only with the recovery key or a co-signer, a removal by
  four eyes where two or more remain, Identity's disabling braked and never
  below two administrators, unlocking by four eyes -- are the velocity
  brake's (decision 0097, the velocity brake), which asks this
  catalogue whether a co-signer may consent -- the one question of rights
  it asks; whether the co-signer is the actor, or one the actor added
  lately, is its own:
  - **Where the project is read** (the CLI): `Project::cosigns(path, name,
    right, machine)`, true where `name` is admitted and holds the right
    used on that machine, or `full`; a name not admitted, a machine the
    project lacks, co-sign nothing. It reads the same signed list, through
    `Grants::cosigns(right, place)` of `atomos_vault::administrator::rights`,
    which a caller holding the grants already asks directly. An act on the
    project itself -- publishing, admitting, removing -- uses `full`; one on
    several machines asks of each.
  - **On a machine**: `/etc/atomos/administrators` lists the owners alone,
    so every approver a machine verifies holds `full`, and the number of
    administrators the brake counts there to decide whether four eyes are
    needed is the number of competent co-signers of what a machine takes --
    a version an owner published. A scoped administrator cannot be a
    machine's second pair of eyes until a scoped act reaches the machine;
    the list it then carries names each one's rights there, and the brake
    asks `Held::holds(right)` of it.
- **An external administrator is a weakening.** `external: true` raises
  `external-administrator`, a build error until the project acknowledges it
  with who the person works for (ISO/IEC 27001:2022 A 5.19 to 5.22).
- **Mail is part of the list.** Every entry names a mail address -- `atomos
  init --mail`, `atomos admin init --mail` -- in the plain dot-atom form
  (RFC 5322) with a lower-case domain, so the list says whom to ask.

## Alternatives

- **The research design's 23 rights in eight roles, and custom roles.**
  Refused by the owner: every right is a column of every enforcement point's
  test matrix, and a role a customer defines is one atomos never tested.
- **Change-control classes with delays, a quorum memory.** Removed: no
  waiting times anywhere (the owner, 01:45). Four eyes, the brake's hard
  block and notification protect instead.
- **Rights in Identity, the list derived from it.** Refused: Identity is one
  more service that, compromised, would grant; it shows the list and revokes
  on disable, and never grants (Q-392, amended). *Changed 2026-12-28*
  (adminidentity; the owner, D-20261227-1526-31 and D-20261228-0305-4): who
  is an administrator follows groups, from Identity where the plane runs it
  and from the project's file without it; a membership in Identity is a
  proposal that takes effect only once an administrator who holds `full`
  has signed it, so Identity alone still grants nothing and the signed list
  stays the one every enforcement point reads (roadmap M18.26, M18.57).
- **Per-scope vault compartments now.** Deferred: no scoped right needs a
  secret yet. The first that does -- `enrol`'s enrolment secret, the CA's key
  -- brings a recipient group per distinct scope, each its own data key
  wrapped to its holders and the owners, rotated forward on revocation.
- **A signed revocation list or sequence number in the project's file.**
  Refused: the vault's anchor already is the owners' sealed record of who
  the administrators are, held to the file wherever the vault opens; a
  second record would be a second way to say the same.
- **SSH certificates for the principals.** Deferred to the atomos CA
  (M18.11): until it exists, the principal's keys are the administrators'
  own, written by the build from the signed list. The CA, once built, signs
  certificates whose principals are `Held::principals()` of the same list.

## Consequences

- Every project file names `mail` and `rights` for each administrator; a
  project of before is refused until written anew (no compatibility before
  1.0).
- `atomos admin add` asks `--right`, and `--mail` with `--key`;
  `atomos admin rights` re-appoints; `atomos admin list` shows each one's
  mail and rights. Every one of an owner's changes to the list writes the
  vault's anchor, a scoped administrator's too.
- `rollout`, `enrol` and `lock` are in the list and signed, and the brake's
  co-signing reads them; their enforcement points arrive with what they
  guard -- the Management Server's rollout, enrolment, the lock command.
  Until then, only `full` and `diagnostics` reach a machine.
- The mail address is personal data in a Git history (GDPR Art. 17): a
  removed administrator's address stays in earlier commits. A functional
  address (`helpdesk@`) is the remedy for a person who must not be named.
  *Amended 2026-12-31* (Q-491, the owner, voice, 2026-12-16; [decision
  0445](0445-one-privacy-concept-every-kind-of-data-about-a-person-declared-once.md)
  §1 item 7): a project lives in atomos's own project store, not in Git,
  and the administrator list's grants, scopes, suspensions and removals are
  signed acts of the admission register (decision 0379; Q-491 as amended
  2026-12-25). A removed administrator's name and mail are kept three years
  after the end of the year of removal and then erased, `Admin #n` staying
  (Q-482). So that they can be erased, an act of the admission register
  names an administrator by number and key alone, and the name and mail lie
  in one erasable place beside the register, bound to the number (the
  coordinator's ruling of 2026-12-31 03:25; roadmap M18.64, a condition of
  1.0, which carries REQ-IDENTITY-106). Until it is built, the name and mail
  stay where they were written. A functional address stays the remedy for
  a person who must not be named.
- Supersedes the research design's roles, delays and quorum memory; amends
  Q-392 (Identity shows the list, revokes on disable, never grants) and
  decision 0057 (who signs is an owner, no longer every administrator).
