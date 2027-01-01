# 0057 -- The administrators' trust model

**Date:** 2026-12-12 · **Status:** amended; accepted 2026-12-12, by voice (Q-349 to
Q-352, Q-381 to Q-384, Q-389, Q-392 to Q-394); one key in OpenSSH format
for everything, and how a removed administrator loses access, the
builder's, as implementation details; not built (M18.17-M18.30);
**amended 2026-12-23** (block tonightrecords; the owner, 2026-12-22 ~20:47
and 2026-12-23 02:48): at least two administrator keys on record, a second
key of the same person counting, the amendment below ·
**Amended by:** Q-645;
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(the revocation list for image signatures: the admission register) ·
**Supersedes in part:** [0001](0001-argon2-parameters.md),
[0012](0012-the-vault-format.md) and [0019](0019-the-vault-sealed-whole.md)
(the project vault's one passphrase and its seal),
[0048](0048-kanidm.md)'s authorisation of publishing, and the first
proposal of this record (FIDO2 keys, a register kept by atomos CA, a
write-only vault, a Management Server in every project) · **Paragraphs:**
§11d, §12, §12f

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): the
SSH rules are stated for every machine whose SSH is configured, not for
"servers".

## Context

The project vault has one passphrase. Every administrator would share it,
none could be withdrawn alone, and nothing an administrator did could be
told from what another did. A project is now a Git repository for a team
(Q-356), runtime data change through the management API (Q-354), and the
owner wants one concept for authenticating administrators with and without
atomos Identity -- a workshop's one machine as much as a company's sites --
with no local emergency accounts, no workarounds and nothing that needs
hardware the operator does not have.

The first proposal of the same day asked two FIDO2 security keys of every
administrator, kept the administrators in a register owned by atomos CA,
made the vault write-only for people and put a Management Server into every
project with a server. The owner rejected the mandatory security keys ("we
have no FIDO2 keys") and decided the model point by point; this record is
what he decided.

## Decision

**An administrator is a person listed, with their public key, in the
project's configuration, who signs with their own personal key.**

- **One personal key per administrator** (Q-349), made by atomos
  (`atomos admin init`) and protected by a passphrase of the person's own:
  bound to the person, not to a machine, and usable on any machine. Keeping
  it on a FIDO2 key is offered and never required (**amended 2026-12-24**,
  Q-349: no TPM holds it, as a key in a TPM is the machine's, not the
  person's -- the owner, 2026-12-12 14:37). It is one
  key in OpenSSH format for everything: Git signs commits with it (Git's
  SSH signatures), every machine's SSH is reached with short-lived
  certificates of the SSH CA issued for it, and the vault is opened with it; the cryptography
  is OpenSSL's ([0040](0040-openssl-everywhere.md)).
- **The administrator list lives in the project's configuration**, each
  entry a person and their public key. Changing it is a configuration
  change like any other: signed, built, tested and published.
- **Commits and publishes are signed.** A commit of the project, a plan
  and a publish each carry the signature of a registered administrator.
- **The vault is encrypted per administrator** (Q-350, Q-393): every entry
  to every registered administrator's key, stored as files in the
  project's Git repository; there is no shared passphrase and no local
  database beside the repository. **Every administrator may read every
  secret** -- they are a small and highly privileged group; finer rights
  may come later. Where a Management Server exists, a read through it is
  logged.
- **Two planes, with no connection between them** (Q-392). The *control
  plane* -- the project's administrators and their personal keys:
  configuration, publishing, runtime data through the management API, a
  machine's shell through short-lived certificates, the vault -- knows
  nothing of Identity. The *operational plane* -- atomos Identity: staff
  accounts, desktop login, single sign-on, devices, VPN, WLAN, access to
  applications -- knows no project administrator and has no power over
  infrastructure. Nothing flows from one to the other; an administrator
  who is also a member of staff has two separate accesses. **Identity never
  decides who is an administrator.** Administrators manage Identity's
  runtime data through the management API and may grant narrow operational
  roles inside Identity alone (the HR department managing staff accounts,
  say).
- **The Management Server is a role assigned explicitly** (Q-351, Q-394),
  never automatically: atomos recommends it from a certain size of
  infrastructure, by its risk analysis, and a project without one works.
- **With a Management Server, it hosts the project's Git repository**
  (Q-382). Administrators clone it once and pull and push there, over SSH
  with certificates of the SSH CA; a push is accepted only when every new
  commit is signed by a registered administrator, or by the machine key
  within its scope (below); publishing happens from there, and the
  automatic security updates are committed there. Without a Management
  Server the repository lives wherever the administrators keep it, and the
  build host that runs the automatic updates commits them to it the same
  way. The project works through its Git history.
- **Devices verify an image's signature themselves** (Q-352): an image is
  accepted only when a registered administrator signed it, or the machine
  key within its scope. A new administrator becomes known to devices
  through a chain of trust, with TUF's root role as the model: the change
  to the administrator list is signed by an administrator the devices
  already know, or by the recovery key, and the next image carries the new
  list.
- **A removed administrator loses access without waiting for an update.**
  A machine's shell is reached only with certificates of hours, which stop
  being issued; for image signatures the Management Server, where there is
  one, distributes a revocation list at once. What a removed administrator
  could read in the vault's history cannot be taken back -- as in any
  system where somebody saw a secret -- so atomos lists exactly the secrets
  to change, and changes those it generated itself.
- **One recovery key** (Q-384): `atomos init` makes it, to be printed and
  kept safe. It is always a single key, never split among custodians.
  Using it can register a new administrator; every use is recorded and
  reported.
- **Administrators' keys expire** (Q-389), after a year unless the
  configuration says otherwise. atomos reminds in time; `atomos admin
  renew` makes the new key, signed by the old one, and re-encrypts the
  vault to it. An expired key signs nothing more, and what it signed before
  stays valid; a person whose key expired is restored by another
  administrator or by the recovery key.
- **A scoped machine key signs the automatic security updates** (Q-381).
  Switching automatic updates on in the configuration is the grant. The
  machine that runs them -- the Management Server, else the build host --
  holds a key of its own that may sign exactly one kind of change: package
  versions raised within the pinned Debian release, never the
  configuration and never another release. Devices check that scope: an
  image under the machine key whose lock list differs from the last one an
  administrator signed in anything else is refused. Its raises are commits
  in the project's Git history, signed by that key. Everything else is
  signed by a person.
- **A device never goes back** (Q-383). A new image that has passed
  systemd's boot assessment is the version; the TPM-anchored minimum
  version is raised when it is marked good, and an older image is refused
  from then on. Falling back to the image before happens only when the new
  one fails its assessment.
- **No emergency accounts** (Q-353) stand; where Q-353's last resort had
  custodians open the root vault, the recovery key does.

## Alternatives

| | Why not |
| --- | --- |
| Two FIDO2 security keys per administrator, mandatory (the first proposal) | Rejected by the owner: hardware an operator may not have, for a model that works with a passphrase-protected key; the security key stays an option |
| Identity as the authority for administrators | Two worlds, with and without Identity; the largest and most exposed component above the control plane; a cluster outage would need emergency accounts |
| A register of administrators kept by atomos CA | A service the control plane would depend on; the configuration, signed and carried by every image, says the same without one |
| A write-only vault, read through a vault service | Needs a Management Server in every project, which is a role of its own now; administrators read every secret anyway |
| The recovery key split among custodians (Shamir) | A mechanism of our own where a printed key in a safe does; the owner wants one key |
| A standing approval of people for security updates | Expires, and needs a person to renew it; the machine key's scope is narrower and checked by every device |

## Consequences

- An administrator needs nothing but atomos to start: one key, made by one
  command, the same in a workshop and in a company.
- A stolen key with its passphrase is an administrator until the key is
  removed or expires; short-lived SSH certificates, the expiry and the
  optional TPM or FIDO2 storage bound that (FIDO2 alone since
  2026-12-24, Q-349), and the risk analysis says so.
- A compromised machine key can at most raise package versions within the
  pinned release; devices refuse anything else it signs.
- Every administrator can read every secret, offline, in the repository's
  history; leaving rotates what the leaver could read.
- The vault's format changes. *Amended 2026-12-20 by [0082](0082-no-compatibility-before-1-0.md):*
  nothing is translated -- the passphrase vault's move (`atomos vault
  move`, and the first administrator's `admin init` taking one over) is
  removed, and a vault of that form beside a project is opened by no
  command.
- Not decided here: how a device receives the secrets it needs -- the
  image's vault opened at boot ([0031](0031-the-vault-opened-at-boot.md),
  [0033](0033-the-runtime-vault.md)) or its own entries delivered after
  attestation -- and so what an automatic update's build may read.

## Amendment (2026-12-23, block tonightrecords): two keys on record

The owner decided on 2026-12-22 at about 20:47 (evening item 9.1) that at
least two administrator keys are always on record, so that losing one
locks nobody out, and on 2026-12-23 at 02:48 that a second key of the same
person counts -- one kept in a safe, say -- and that one person holding
every key is a finding only where the risk analysis finds it in
proportion, for a large infrastructure, never by a fixed rule
([Q-645](../QUESTIONS.md#settled)). So "one personal key per
administrator" now reads: every key an administrator holds is their own
and personal, bound to them and listed with them; a person may hold more
than one, and the project holds at least two. Every listed key of an
administrator holding `full` is, as the first, a recipient of every vault
entry (Q-350, [0060](0060-the-administrators-keys.md)'s wrap per key), and
every listed key a signer of the administrator's acts, so that losing one
key loses neither the vault nor the right to sign. `validate` refuses fewer
(roadmap M18.49); the key and its passphrase are otherwise as above.

> **Amended 2026-12-25** ([decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
> the coordinator's ruling D-20261225-1325): "the Management Server, where
> there is one, distributes a revocation list at once" for image
> signatures becomes the admission register: the revocation of an
> administrator's key is an act of the register, kept by every device as
> state, streamed to it as it is logged and asked again when stale (0379
> items 6 and 7); the updater counts only signers the register has not
> revoked. "A server's shell is reached only with certificates of hours"
> becomes `sshd`'s `AuthorizedKeysCommand` answering from the register,
> whose grant bounds the time; user certificates stay only for clients
> outside atomos (roadmap M18.11 as amended).

> **Amended 2026-12-25** (M0.129 fix round 1, the review's pair 9): this
> amendment first read "Every listed key is, as the first, a recipient of
> every vault entry" (the block tonightrecords, 2026-12-23, citing Q-350 of
> 2026-12-12). That reach is superseded by decision
> [0096](0096-the-administrators-rights.md) (the owner's voice, 2026-12-16
> 01:31 and 01:45): the vault's recipients are the administrators holding
> `full` and the recovery key. The owner's word of 2026-12-22 20:47 was
> "at least two keys on record", not who is a recipient, so 0096 stands --
> an owner's decision over a lane's.

> **Amended 2026-12-28** (adminidentity; the owner, D-20261225-0852 as
> changed by D-20261227-1526-31 and D-20261228-0305-4; the coordinator's
> addendum of 2026-12-28 04:47): who is an administrator follows groups --
> from Identity where the project's Management Plane runs it, and from the
> project's file without one -- several administrators either way, so a
> project needs no plane for having several, and the shared project key of
> Q-515 is no form of its own any more. A new administrator is in force
> only once an existing one who holds `full`, or the recovery key, has
> signed: a membership in Identity proposes and never grants alone, so
> whoever breaks into Identity makes no administrator, and the signed list
> stays the trust anchor. Without Identity, or with Identity down,
> administrators work on as before (Q-353). The persons who hold `full` are
> counted once, by their entries, one per mail address and never by key,
> and two findings read that count: `sole-owner-at-organisation-scale`
> (fewer than two in a large project) and `too-many-owners` (more than four
> at any scale; CIS Microsoft 365 Foundations 1.1.3, Microsoft's "fewer
> than five") -- roadmap M18.57.

> **Amended 2026-12-30** (planelessone; the owner, 2026-12-29 21:52,
> D-20261229-2152-16: "we do not need several administrators without
> central management, as we had decided" (translated from the owner's
> German); supersedes.tsv, 2026-12-29 22:10): the amendment of 2026-12-28 is taken back for its
> count. A project without a Management Plane has one administrator again
> (D-20261225-0852): `atomos validate` refuses a file that admits a second
> person, at that admission, and `atomos admin add` refuses the grant
> before anything is written. Several administrators, from Identity's
> groups, are a plane's. The shared project key does not come back. The
> rest stands: an administrator is in force once signed, and the owners
> are counted once; `too-many-owners` and `every-administrator-an-owner`
> have a subject only with a plane, and `sole-owner-at-organisation-scale`
> names the plane as the way to a second owner where there is none.
