# 0057 -- The administrators' trust model

**Date:** 2026-12-12 · **Status:** proposed, not accepted -- the owner has not decided it yet (Q-349 to
Q-353); not built (M18.17-M18.23) · **Supersedes in part:**
[0001](0001-argon2-parameters.md), [0012](0012-the-vault-format.md),
[0019](0019-the-vault-sealed-whole.md),
[0031](0031-the-vault-opened-at-boot.md),
[0033](0033-the-runtime-vault.md), [0048](0048-kanidm.md)'s authorisation of
publishing · **Paragraphs:** §11d, §12, §12f

## Context

The project vault has one passphrase. Every administrator would share it,
none could be withdrawn alone, and no read could be attributed; every image
carries the whole vault, and every machine can open every secret. A project
is now a Git repository for a team (Q-356), runtime data change through the
Management Server's API (Q-354), and the owner wants one concept for
authenticating administrators with and without atomos Identity -- a
workshop's one server as much as a company's sites -- with no local
emergency accounts and no workarounds.

Three things were mixed in the first proposal, a vault key per
administrator in the workstation's TPM: who a person is, which machine they
sit at, and who may read secrets. They are separated here.

## Decision

**An administrator is a person who signs with their own FIDO2 security
key, holds an administrative role in the administrator register, and acts
from an enrolled workstation.** atomos CA exchanges that proof for
short-lived certificates bound to the workstation or the key, and every
extending action carries a signature of its own over exactly that action.

- **One proof of a person: the security key.** A device-bound FIDO2
  authenticator (CTAP 2.1 or later) with a PIN and the maker's attestation,
  of a model on an allow list (FIDO MDS3); **two per administrator**, one
  in use and one in reserve (Q-349). Synchronised passkeys do not reach
  AAL3 of NIST SP 800-63B-4 and do not qualify. Each key carries a WebAuthn
  credential for the project's domain and an OpenSSH credential for it.
- **The workstation's TPM proves the workstation**, not the person: an
  enrolled device with atomos CA's certificate, its session keys
  unexportable in its TPM. An administrator's workstation is an ordinary
  client PC, and so runtime data (Q-357).
- **The administrator register** is a hash chain of signed statements
  (TUF's root role as the model), owned by atomos CA and replicated to
  every CA host. The founding statement is signed by the project's root at
  `atomos init`; every later one by administrators' security keys --
  WebAuthn assertions over the statement's hash -- two of them from the
  second administrator on, and always a second person for a statement that
  extends one's own rights. Extending statements are ordered by one writer
  (the Management Server, else the one CA host); restricting ones (an end,
  a revocation, a lock) every CA host accepts, and Identity may write them
  too, never extending ones. Every relying party -- the CA, the Management
  Server, Identity, `atomos-node` -- recomputes the chain itself.
- **Administrative roles are derived**: a role is one exactly when a rule
  of the configuration grants it SSH or elevation on infrastructure,
  approving or publishing a plan, reading the vault, a ceremony, or verbs
  that extend rights in runtime data.
- **`atomos login`**: a touch and a PIN; atomos CA checks the assertion
  against the register and issues a session certificate (X.509, at most
  eight hours, its key in the workstation's TPM) for the management API, and
  an SSH user certificate for the key's own SSH credential, principals
  `<person>+<role>`. Elevation on a machine is run0 with polkit rules
  generated from the role (Q-364).
- **The vault is write-only for administrators** (Q-350). An entry is
  encrypted with HPKE (RFC 9180) to the vault service -- a key in the TPM of
  each host of the Management Server -- and to the offline recovery key,
  never to a person. `atomos vault set` encrypts on the workstation to the
  public recipients, with no login; a value takes effect by an approved
  publish. Reading is an action of the management API, for a role with that
  right, confirmed by a fresh signature, in the ledger, with a second person
  where the configuration asks. A version counter per entry, approved with
  the plan, replaces the seal over the file. Devices get their own entries
  alone, re-encrypted to the device by the vault service and delivered by
  `atomos-node` after attestation; no image carries the project vault. The
  passphrase, Argon2id and `atomos vault passphrase` go.
- **One Management Server per project with at least one server** (Q-351):
  the door for runtime data, the place of builds and publishing, the vault
  service.
- **Devices verify an image's approvals** (Q-352) against the register,
  with the root as anchor; security updates of an unchanged project run
  under a standing approval bounded in time.
- **No emergency accounts** (Q-353). Identity down: nothing changes for
  administrators. Management Server down: login at a CA host, restricting
  statements accepted there, nothing extended. Every CA host down: k of n
  custodians open the root vault in a ceremony, and an offline emergency
  SSH CA, which every image trusts, signs a certificate of one hour for a
  named person's key. Every such access raises an alarm until a second
  person acknowledges it.
- **Leaving** rotates exactly what the ledger shows the person could have
  read, and what lay on machines where they were root.

Identity adds people without administrative roles, single sign-on to
applications and desktops; it never decides who is an administrator. A
compromised Identity can take applications and lock administrators out,
never let one in.

## Alternatives

| | Why not |
| --- | --- |
| Identity as the authority for administrators | Two worlds (with and without Identity); the largest, most exposed component above the control plane (Microsoft's tiering, NIST SP 800-207); a cluster outage would need emergency accounts |
| A vault key per administrator, in the workstation's TPM or a FIDO2 PRF | Every administrator reads every secret offline and unrecorded; leaving rotates everything, the Git history included |
| A threshold (Shamir) for daily reading | Unusable for builds; kept for the recovery key and the root |
| Local emergency accounts on servers | A standing credential that exists for the bad day and is attacked on every other |

## Consequences

- The model is the same in a workshop and in a company; adding Identity
  enrols nobody again, since the keys are bound to the project's domain
  from the start.
- Every administrator needs two security keys (about 50 euros each).
- A compromised Management Server reads the vault -- it builds the images
  that carry those secrets anyway -- but adds no administrator and rolls out
  no image without approvals.
- A project with one administrator and one custodian has no emergency path
  without that person; the risk analysis says so and recommends two
  administrators and three custodians (two of three).
- The vault's format changes; existing projects are translated
  automatically (Q-331).
