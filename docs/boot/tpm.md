# atomos's own TPM objects and the device signer

What atomos keeps in a machine's TPM 2.0 of its own, beside what
`systemd-creds` seals, and the programs that use it -- the device signer
for keys, the keyring for the vault's seal: who may open the TPM, under
which policy an object of atomos's is used, and what such an object proves
and what not. The rules are [decision
0065](../decisions/0065-the-signed-pcr-policy.md)'s, as amended on
2026-12-23; this page is how they are built (roadmap M18.4 and M4.69).

## The moment

Everything of atomos's in the TPM is bound to one moment: the image's own
boot, from the stub until `sysinit`. Its policy is the one `systemd-creds`
257 seals to, worked out by one function, `atomos_tpm::policy::Moment`:

1. `PolicyPCR` over PCR 11, at a value the image's PCR-policy key signed
   (`.pcrsig`, read on the machine from
   `/run/systemd/tpm2-pcr-signature.json`);
2. `PolicyAuthorize` by that key (`.pcrpkey`, read from
   `/run/systemd/tpm2-pcr-public-key.pem`), with an empty reference: the
   TPM checks the signature and the ticket itself, and the policy no
   longer names PCR 11's value, so every update's image satisfies it
   without a new key;
3. `PolicyPCR` over PCR 7 and PCR 12 by value: the Secure Boot
   configuration as it is, and PCR 12 at noughts -- no add-on's command
   line.

The reference is a parameter of the moment (`Moment::referenced`), empty
as `systemd-measure` signs: a later policy can take approvals made under a
reference of its own, which no `.pcrsig` satisfies.

The PCRs are `atomos_init_interface::sealed_key`'s `POLICED` (11) and
`BOUND` (7 and 12), not written anywhere else; PCR 7's value is a
parameter, so that atomos Setup can work out the policy for the next Secure
Boot configuration with the same code. The digest is held equal, byte for byte, to the one in the
header of a credential `systemd-creds` sealed to the same key and values, by
an oracle in the mechanism stage (`crates/atomos-tpm/tests/tpm.rs`, with
`swtpm` and `systemd-creds`).

The first phase word measured into PCR 11 ends the moment: no signed value
matches any more, and the TPM refuses until the next boot, root included.
On a machine with a pool that word is atomos's, **`atomos-pools`**, which
`atomos-pcrphase-pools.service` has systemd's own `systemd-pcrextend`
measure, through its Varlink service, before any pool is created or imported -- each of those
units requires it -- and after the early unit has opened the vault's seal
(decision 0065 as amended 2026-12-29, roadmap M4.60): ZFS reads what is on
the disks, which nobody signed, only once nothing can open the seal. None of
systemd's phases stands there -- `enter-initrd` and `leave-initrd` are a
systemd initrd's, which atomos has none of, and `sysinit` comes after the
local filesystems --, so the word is atomos's own, measured the way
systemd's are, into systemd's record `/run/log/systemd/tpm2-measure.log`.
Without a pool, `systemd-pcrphase-sysinit.service` ends the moment by
measuring `sysinit`. Either barrier halts a machine whose word could not be
measured ([`hold_the_pcr_barrier`](../decisions/0065-the-signed-pcr-policy.md)).
What still reads untrusted storage while the moment is open is the
kernel's reading of each disk's partition table and udev's probe of each
block device, both before any unit of atomos's.

## The storage key

atomos's objects live under the persistent storage key at `0x81000001`, the
handle TCG names for it and where systemd's `systemd-tpm2-setup` units put
one. atomos reads it (`TPM2_ReadPublic`) and takes it when it is a storage
key -- `restricted`, `decrypt`, `fixedTPM`, `fixedParent`, `noDA` --
whatever its template: systemd's ECC P-256 or the TCG's RSA-2048 that other
systems persist. atomos never makes, persists or evicts one; an empty handle
or one holding anything else is refused naming what is there. Every session
atomos opens is salted by that key and bound to it, so a command's
parameter that can be encrypted -- the sized buffer a command or its answer
begins with -- crosses the bus encrypted. Not everything can be: a PCR's
value is read in the clear (`TPM2_PCR_Read` has no such parameter), and the
storage key is taken as the TPM names it, with no identity to hold it to.
Someone on the wires between the processor and a discrete TPM is outside
what this protects, as they are for `systemd-creds`.

## The journal's anchor key

The first key of atomos's own: what the journal's sealer anchors each boot
with (roadmap M4.123). It is in the TPM alone, and nothing of it lies on a
disk: it is a primary of the owner hierarchy, which the device signer makes
again from atomos's template (`TPM2_CreatePrimary`) at each use and lets go
of after. The TPM derives its private key from the owner hierarchy's seed
and the template (TPM 2.0 Part 1, §26), so the same template makes the same
key at every boot, as `tpm2_createprimary` makes it from the same template
-- the practice of tpm2-tools for a key that must outlive its files. Its
caller keeps its public half and its name, which are no secret; a check or a
signature names the key it means, and is refused where the key this moment
makes is named otherwise. Each use costs one `TPM2_CreatePrimary`, an ECC
key's derivation, where a kept key cost one `TPM2_Load`; the key is asked
for once a boot (vaultcentral's rule of row 17, under D-20261231-1922: a
primary made again from its template, or a persistent handle, never a blob
at rest).

A persistent handle (`TPM2_EvictControl`) would spare the derivation, at the
price of NV memory to allocate and a handle to hold to its name and evict at
every rotation: the better form for a key used many times a second, not for
one made once a boot. The form is therefore the primary. Each
`TPM2_CreatePrimary` is authorised by the owner hierarchy's authorization,
which atomos gives empty; where another system set one, the TPM refuses the
key, and the signer says that the owner's authorization is another system's.
Setup's close of the owner hierarchy by a value nobody keeps
(D-20261231-0326, roadmap M4.64) makes every machine it installs such a TPM,
and a persistent handle is no way out there: its template changes with every
new image PCR-policy key (roadmap M4.27 rotates that key at every update),
and each new template needs a `TPM2_EvictControl` under the owner's
authorization, which the close refuses. The anchor's form on a closed TPM is
06-tpmownerauth's to build, by the coordinator's ruling of 2027-01-01 15:40
(its addendum, acts-r34): a primary of the endorsement hierarchy, whose
authorization the close leaves empty, with a generation of its `unique` per
installation -- since `TPM2_Clear` does not change the endorsement seed --,
which that block adds to its test that every use atomos keeps still works.

The template is the key's identity: its attributes, its curve, its
`authPolicy` and its `unique` -- atomos's label and the template's
generation, `"atomos journal anchor 1"` padded with noughts to 32 bytes
(`atomos_tpm::key::UNIQUE`). A change of any is a rotation: another key,
whose public half the journal anchors anew. A new image PCR-policy key or
another Secure Boot state makes another moment, so another key; a cleared
TPM another seed, so another key; a raised generation another key on
purpose. The anchor's move under the allowed PCR 7 branch (06-setupseals2)
and a policy bound to `TPM2_Sign` alone (03-sealer's weighing of
`PolicyCommandCode`) are each such a change of its template, and so a
rotation.

| Attribute | Set | Why |
| --- | --- | --- |
| `fixedTPM`, `fixedParent` | yes | it never leaves this TPM or its hierarchy |
| `sensitiveDataOrigin` | yes | the TPM chose the private key, nobody saw it |
| `sign` | yes | it signs |
| `noDA` | yes | its gate is the PCRs, not a secret a guess could find; a lockout that wrong passwords at persons' key wraps cause (roadmap M6.27) must not stop a boot's anchor -- measured: in lockout it signs, a key without `noDA` is refused |
| `userWithAuth` | no | nothing but the policy uses it |
| `adminWithPolicy` | no | the ADMIN role's empty authorisation leaves `TPM2_Certify` of it open to an identity later, and no policy changes it |
| `restricted` | no | it signs digests of the signer's own messages, each prefixed with what it is, not TPM-made structures |
| `decrypt` | no | it decrypts nothing |

Its `authPolicy` is the moment's digest. Its curve is P-384 where the TPM
offers it (`TPM2_TestParms`) and P-256 where not, with ECDSA over SHA-384 or
SHA-256 to match (CONTRIBUTING §4). `atomos_tpm::key::check` makes the key
of this moment again and holds its name to the one the caller was answered
at its making; `atomos_tpm::key::sign` asks the key to sign only where the
TPM names it so, and nothing where not.

What its signature proves: that whoever held this TPM in the image's
moment signed. It is in the vault's trust class -- whatever satisfies the
moment can sign, as it can open the vault, and nothing can after. It is no
identity: there is no endorsement key, attestation key or certificate behind
it. Not proven yet, and the identity's to prove: that the first public half
the journal anchors is this machine's TPM's, and a read of it a third party
could check. Not proven across a change of the PCR-policy key either: the
key's policy names the old key, so a new one ends it, and the hand-over to
the next anchor key is not built yet.

The signer takes the image's PCR-policy key as `atomos-init` handed it on
under `/run/systemd`. In the moment nothing but the image wrote it; after
`sysinit` root can replace it and have a key made -- or checked -- under a
policy key of its own. Such a key is not the anchor key the journal holds
from its first boot: what tells the two apart is that first boot's genesis,
the identity's to prove. Nothing signed in the moment is touched by it.

## The brake log's checkpoint key

The key that signs the velocity brake's log on the ESP ([decision
0097](../decisions/0097-the-velocity-brake.md)): each checkpoint of the log,
as C2SP's tlog-checkpoint writes it, under the ledger's namespace and the
ledger's ECDSA signature type (`atomos_ledger::key`). The TPM makes it
through the device signer's `brake-checkpoint.create`, for Setup's
installation unit alone, and the caller keeps its blob; D-20261227-1526-11
has it made once, at the machine's installation. The key and the signer's
two operations are built, and no program asks for them yet. **An open
weakness until then:** the brake log's writer still signs with the composite
seed it keeps on the ESP (`EFI/atomos/brake.key`), which a copy of the ESP
signs with as well. The writer's move onto this key -- and the purpose's new
name with it, as the owner's answer to brk-1 keeps none of the brake's state
on the ESP -- is 01-brakestateless's, item 4 (its addendum of 2026-12-30;
roadmap M4.69).

| Attribute | Set | Why |
| --- | --- | --- |
| `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` | yes | it never leaves this TPM, so a copy of the ESP signs nothing, and a kept key that loads was made here |
| `sign` | yes | it signs the digest of the checkpoint the signer writes itself |
| `userWithAuth` | yes | its empty authorisation, and no policy: the log is written whenever an update is judged, in every phase and on every boot path, so no PCR binds it; its gate is who may open the TPM -- the signer alone -- and whom the signer admits |
| `noDA` | yes | a lockout must not stop the brake |
| `adminWithPolicy`, `restricted`, `decrypt` | no | no policy, it signs digests the signer builds, and it decrypts nothing |

The set is no other key's of atomos's -- the anchor key and the usage keys
have `userWithAuth` clear and a policy, the attestation key is
`restricted` -- so a kept key of one is refused as another's, and so is a
key that can leave the TPM, named by its attributes
(`atomos_tpm::checkpoint::check`). The request names no text to sign: the
tree's size and root and the two extensions, and the signer writes the
brake log's origin, `atomos-brake`, and the note itself
(`atomos_tpm::checkpoint::message`).

What its signature proves: that this machine's TPM signed the checkpoint,
through a unit the image admits; a copy of the ESP elsewhere signs
nothing, which a copy of the seed does. Not proven: that the machine ran
its own image when it signed -- the key has no PCR policy, so another
system booted on the same machine, with the TPM and the ESP, can sign; nor
that the log is the one the brake wrote, which the anchor's count binds
(decision 0097, "The anchor binds the ledger's count, not its content").

## The device's identity

The objects that let a verifier -- the project's certificate authority, a
peer -- know that a key lives in this machine's TPM (roadmap M18.4's key
half; the device identity, proposed; the TCG's "TPM 2.0 Keys for Device Identity
and Attestation" as that decision departs from it). The library is
`atomos-tpm`'s `endorsement`, `attestation`, `credential` and `usage`
modules; every structure the TPM answers is read by one reader,
`atomos-attestation`'s, which a verifier without a TPM uses too.

**The endorsement key** is the TPM's own, made from its seed by a template
of the TCG's EK Credential Profile: L-1 (RSA 2048) and L-2 (P-256), whose
USER role takes `PolicySecret` of the endorsement hierarchy, and H-3
(P-384), H-6 (RSA 3072) and H-7 (RSA 4096), whose USER role takes the empty
password. atomos reads every certificate the TPM's maker kept at the
profile's NV indices, then takes the key kept at `0x81010001` -- which
`systemd-tpm2-setup` persists from v262 on, and atomos never writes --
where its public key is a certificate's; otherwise it makes the key from
that certificate's template (the low range's kept template and nonce
applied), uses it and flushes it. The certified ECC key comes first, P-384
before P-256, then RSA. A certificate whose key the TPM does not make is
refused naming its index. An index whose bytes are no certificate is read
past, and its handle and why are handed to the caller, which says each
as a warning of one line -- one unreadable index hides neither another
nor any certificate, and every certificate is held to its key anyway. A
TPM with no readable certificate at all is said to be uncertified, and
Q-484 refuses such a device's admission unless its key is pinned or the
administrator acknowledges it; its key is the one kept at `0x81010001` only where it is
the very key the TPM makes from one of the profile's templates -- the
endorsement seed's -- since a key of the owner's hierarchy made there from
the same template would end with the next owner's `TPM2_Clear` and is no
identity; otherwise the TPM's L-2 key.

Each index read -- a certificate's, and the low range's template and
nonce -- is its maker's, defined and written under the platform's
authorization as the TPM is made. The PC Client Platform TPM Profile 1.07,
§4.6.3.1, says what a maker's certificate index is, and atomos holds the
template and nonce indices to the same. An index is refused, naming it and
each fault, where `TPMA_NV_OWNERWRITE` or `TPMA_NV_AUTHWRITE` is set,
`TPMA_NV_PLATFORMCREATE` or `TPMA_NV_WRITTEN` clear, or its type is not
ordinary: the owner, or anyone holding its authorization value, could have
written it, or nothing did. `TPMA_NV_PPWRITE` clear and
`TPMA_NV_POLICYWRITE` set are allowed, as the clause only recommends
against them and an index the platform created has a policy no owner set.
An index that departs from the clause only where that bears not on who
writes it -- `TPMA_NV_NO_DA` clear, say -- is read, and the departure said
once at debug level. A nonce kept without its template is refused, as the
EK Credential Profile 2.7, §2.2.2.6, forbids the pair. Whether the firmware
left the platform's authorization open is not checked: a certificate counts
only where it chains to its maker, and the key made must equal both its
template and the certificate's key, so an index changed afterwards ends in
a refusal. A key the TPM makes is taken only where its public area is the
template's but for the unique field, which it fills with its public key;
one that is not is refused, naming the template and each field that
differs.

**The attestation key** is a child of the storage key, never persisted: its
caller keeps its blob, so a next owner's `TPM2_Clear` ends it.

| Attribute | Set | Why |
| --- | --- | --- |
| `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` | yes | it never leaves this TPM, and the TPM chose it |
| `restricted`, `sign` | yes | it signs only what the TPM made itself -- a quote, a certification -- each beginning with `TPM_GENERATED_VALUE`, never a digest handed in that looks like one |
| `userWithAuth` | yes | its empty authorisation: what it signs is the TPM's own account of itself, and the verifier's qualifying data binds it to the question |
| `noDA` | yes | a power loss counts a dictionary-attack failure; the identity must answer in lockout |
| `adminWithPolicy`, `decrypt` | no | no policy, and it decrypts nothing |

It is on P-384 where the TPM offers it, else P-256, and signs ECDSA with
its curve's digest.

**A credential** proves to a verifier that the attestation key lives in
the TPM of a certified endorsement key (TPM 2.0 Part 1, §24). The verifier
makes it without a TPM (`atomos_attestation::credential::make`, over
OpenSSL): a secret encrypted to the endorsement key and bound to the
attestation key's Name. Only that TPM opens it, and only for an object of
that Name (`atomos_tpm::credential::activate`). Both kinds of
endorsement key are challenged: for an ECC key on P-256 or P-384 the seed
the credential is protected under is agreed by an ephemeral key of the
verifier's; for an RSA key of 2048, 3072 or 4096 bits (L-1, H-6, H-7) it is
drawn at random and encrypted to the key by RSA-OAEP, under the key's name
algorithm and the label `IDENTITY` (TPM 2.0 Part 1, Annex B.10.3) -- the one
RSA encryption atomos's OpenSSL binding offers (decision 0261's table, EX-3:
the TPM dictates it). The certified ECC key is still taken first where a TPM
has both; a TPM whose only certificate is an RSA key's is challenged through
that key.

**A quote and a certification** are the TPM's bytes, handed on as it
marshalled them -- for now as the TPM stack parsed and marshals them
again, which a signature verifies only where they are the TPM's own, until
atomos's own binding hands on the answer itself: a quote of PCRs of the SHA-256 bank, or a certification of
another key of this TPM's, each signed by the attestation key over the
qualifying data the verifier gave. The digest of a quote's PCRs is the
signing scheme's -- SHA-384 under a P-384 key. A verifier checks the
signature over those bytes and reads the fields from the same bytes; what
the fields must be is its own question (roadmap M18.9).

**A usage key** signs for the device -- a record of its own, a contact --
only in a state its approvers approved:

1. `PolicyPCR` over PCR 2, 4 and 7, the device's boot path;
2. `PolicyAuthorize` by the verifier's boot approval key, reference
   `atomos-boot-approval-v1`;
3. `PolicyPCR` over PCR 11 and 12, the image's running phase;
4. `PolicyAuthorize` by a signer's identity approval key, reference
   `atomos-image-approval-v1`;

and, where the project admits several signers, `PolicyOR` of each signer's
branch. Both approval keys are apart from the image's PCR-policy key of the
moment. `userWithAuth` and `adminWithPolicy` are clear, so the key's ADMIN
role is its empty authorisation and the attestation key certifies it
(measured: with `adminWithPolicy` set, `TPM2_Certify` asks for a policy
naming the command). PCR 4 measured again, another signer's approval named
as this one's, a boot approved by another key: the TPM refuses.

A usage key signs atomos's notes -- a log's checkpoint -- as the ledger's
second signer (`atomos_tpm::note::NoteSigner`), under a signature type of
its own: `0xff`, the object identifier of ECDSA with its curve's digest,
and the key's `SubjectPublicKeyInfo`; it signs the namespace's context and
the note's text, so that a signature under one namespace is none under
another. Its signature is ECDSA's alone, P-384's where the TPM offers it.
The second, quantum-safe signature atomos asks for belongs to the proofs
of two devices' first contact, and those carry it (the Management Plane's
key custody, roadmap M9.25). A note is no such proof, so this type stands
beside the composite's and never in place of it on a first contact's
proof.

The TPM's firmware version, which a key of the storage hierarchy sees
obfuscated in each attestation, is to be read in a session the attestation
key audits; the binding has no `TPM2_GetSessionAuditDigest` yet, and
atomos's own binding of libtss2-esys, which replaces it, is to carry it.

## The vault's seal

The machine vault's unlock key K -- 32 bytes, from which the vault's and the
early key's keys are derived by HKDF -- sealed once, at installation, by atomos
Setup ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
as amended 2026-12-23), through one function, `atomos_tpm::vault::seal`. It
is a sealed data object of the TPM's, under the storage key:

| Attribute | Set | Why |
| --- | --- | --- |
| `keyedHash`, no scheme | yes | a sealed data object: it holds the secret and does nothing else |
| `fixedTPM`, `fixedParent` | yes | it loads under this TPM's storage key alone |
| `noDA` | yes | a machine that lost power without `TPM2_Shutdown` counts a dictionary-attack failure at its next start; a TPM in lockout would keep the vault shut exactly then |
| `adminWithPolicy` | yes | no command of the ADMIN role, which the policy has no step for, can be authorised |
| `userWithAuth` | no | its policy alone opens it, never its empty authorisation value |

Its `authPolicy` is the moment's digest, worked out for the **next** start,
not for the start that seals: `TPM2_Create` evaluates no PCR, so Setup --
whose own start leaves PCR 12 non-zero, as UKI profile 1 -- hands the
function the image's PCR-policy key, PCR 12 at noughts and PCR 7 as the
next start will hold it. Before anything is sealed, the digest worked out
in software is held to the TPM's own reckoning of the same steps in a trial
session (`TPM2_PolicyGetDigest`); where the two differ the seal would never
open, and nothing is sealed.

The seal is the object's two halves as the TPM marshalled them
(`TPM2B_PUBLIC`, `TPM2B_PRIVATE`), followed by the 32 bytes of PCR 7 it was
sealed for (Q-499), written on every ESP of the boot set at
`EFI/ATOMOS/vault/vault.tpm` -- each as `vault.new`, synced, renamed,
its directory synced, before the next is begun.

It is opened once, in the moment, by the early unit
(`atomos-early-unlock.service`, decision 0258 as amended 2026-12-29), which
hands the unlock key to the keyring over its socket; the keyring never opens
it itself (REQ-VAULT-117): where it was handed nothing it loads the seal and
holds it to the moment to say the cause, and unseals nothing. The early unit
reads the seal, loads it under the storage key, holds its kind, attributes
and policy to the vault's seal's -- a seal planted on an ESP, which nothing
signs, is refused and named -- and unseals it in a policy session walked through the
moment's steps with the image's signature of PCR 11. A policy that is not
the moment's is worked out again under the PCR 7 the seal names: where that
is the policy the TPM loaded, the seal is this image's, for its key and
reference, made under another Secure Boot state, and refused as such
(`AnotherSecureBootState`): the machine's measured state changed, which a
version on trial is never at fault for ([a vault that does not
open](atomos-keyring.md#a-vault-that-does-not-open)). Nothing vouches for the
recorded value but that digest, so a wrong one is no seal of the moment. The passphrase lives
in the memory of the process that opened it and crosses no file. Nothing
on the machine seals the vault again; a seal that no longer opens is
recovered through atomos Setup (Q-484).

**K is the device's own** (decision 0258 as amended 2026-12-24). Setup makes
it before any pool exists: 32 bytes of the kernel's random generator and the
TPM's random bytes (`TPM2_GetRandom`, `atomos_cryptography::tpm::Tpm::random`),
drawn in an HMAC session salted by the storage key that encrypts the TPM's
answer, so nothing on the bus reads them, combined by HKDF-SHA256 under
`"atomos device key"`. The installation is `atomos_tpm::device`: `begin` makes
K, removes every seal left before from every ESP -- one that stays refuses
the whole --, and on each ESP writes K's escrow to the
project's recovery key where the image carries it (`escrow`) and the vault's master key wrapped under
K (`master`), each as the seal is written; `Begun::seal` seals K last, on
the places whose escrow and wrap are whole. A power cut before the seal
leaves no seal, and Setup run again makes another K.

## The device signer

`atomos-device-signer` is the one service that uses a key in the TPM (M4.69),
so that no networked process opens `/dev/tpmrm0`. Its socket,
`/run/atomos-signer/socket`, listens before `sysinit.target`, since the
anchor is signed in the moment; the service starts on the first connection,
after `tpm2.target`, the TPM's device as udev leaves it (`dev-tpmrm0.device`: before udev, it is root's alone, and `tpm2.target` does not wait for it where the driver was loaded before systemd started) and systemd's early TPM units, as the user
`atomos-signer` in the group `tss`, with no network
(`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), and it is given
`/dev/tpmrm0` through its TPM role -- of keys, the one unit that is; the
keyring's units are given it for the vault's seal alone
([below](#who-opens-the-tpm)). It ends after thirty seconds
without a caller.

It signs nothing a caller names. Its operations are typed:

| Operation | Asked with | Answered with |
| --- | --- | --- |
| `journal-anchor.create` | nothing | the anchor key of this moment, made from its template: its public half (`SubjectPublicKeyInfo`, DER), its TPM name and its public area (`TPM2B_PUBLIC`) -- nothing to keep but the name |
| `journal-anchor.check` | the anchor key's name | the same, where the anchor key this TPM makes in this image's moment is of that name |
| `journal-anchor.sign-boot-start` | the anchor key's name, the boot ID, the anchor count, the epoch key's public half | an ECDSA signature, DER, over `"atomos journal boot start v1"`, a nought, and the three, by the key of that name -- the boot ID asked for must be the running boot's |
| `brake-checkpoint.create` | nothing | a new checkpoint key of the brake log: the halves to keep and its public half |
| `brake-checkpoint.sign-checkpoint` | a kept key, the tree's size and root, `anchored` and `pruned` where the log has them | an ECDSA signature, DER, over the ledger's namespace and the brake log's checkpoint, its origin `atomos-brake` -- pruned at most at its size |
| `attestation.create` | nothing | a new attestation key: the halves to keep and its public area (`TPM2B_PUBLIC`), which a verifier reads its Name and scheme from |
| `attestation.quote` | a kept key, the PCRs of the SHA-256 bank (one to all 24), qualifying data of at most 32 bytes (a verifier's nonce; a SHA-256-only TPM takes 34) | the TPM's `TPM2B_ATTEST` and `TPMT_SIGNATURE` |

Each purpose -- `journal-anchor`, `brake-checkpoint`, `attestation` -- has
its byte on the socket and its word, and each operation its own within its
purpose, in one table (`atomos_signer::protocol::Purpose`), each written
once and never given to another, also after the one it named is gone. A
kept key is held to its purpose's attributes before it is used; the anchor
key, which nobody keeps, is held to the name its caller gives.

A caller is waited for five seconds to send its request, from the accept
on, and five more to take its answer, from when it is written -- never
over the TPM's work between them, which its own attempts bound: a policy
session a measurement broke is started again at most thirty times, which
at a slow start takes longer than the signer waits on a caller
(REQ-TPM-37); a caller waits thirty seconds for its answer. An operation
is said done in the journal only once its answer was written; an answer
that could not be is said lost (`device-signer-answer-lost`), naming the
caller, the operation and why, and a caller reads a connection ended
without an answer as that, not as an answer cut short. Nothing of a lost
answer stays -- the signer keeps no state, and its operations none in the
TPM -- so a caller that asks again is answered anew.

The request is one record of a versioned, bounded format
(`atomos_signer::protocol`), its reader fuzzed. Who may ask what is a list
the image carries, `/usr/lib/atomos/signer/admitted` -- one line per unit of
the system's manager and operation; an operation that makes a key
(`*.create`) is admitted to Setup's installation unit,
`atomos-setup.service`, alone, and a list that admits one to another unit
stops the signer, naming the unit and the operation -- and the caller is judged by its pidfd
and the unit it runs in (`atomos_peer::Caller`), never by a bare process ID.
A caller off the list, a process in no unit of the system's manager, a
person's session: each is refused, and the journal says who asked for what
and what it was answered. An image without a row on the list carries no
signer -- and no image built from a configuration has one yet: the first
module to ask the signer is the journal's sealer (roadmap M4.123), which
writes the first row. Until then a QEMU test stands in for it, laying what
`signer::install` writes for callers of the test's own over a test image.

## Who opens the TPM

A closed list of roles, `atomos_modules::systemd::TpmRole`: the device
signer, the vault opener and atomos Setup's writer of NV indices. A role
grants a unit `/dev/tpmrm0` and the group `tss`; whether a program may hold
one is its manifest's to say. Today the signer's unit and the keyring's two
units where the TPM opens the vault (`atomos-keyring.service`,
`atomos-early-unlock.service`; the role `VaultOpener`) are written through
their roles. The barrier before the pools (`atomos-pcrphase-pools.service`,
roadmap M4.60) needs none: it asks systemd's measuring service, which
reaches the TPM in systemd's own unit. The units that still open the TPM without one -- SSH's
sealing units, the update floor's and brake's -- go with the blocks that
replace them. (Until 2026-12-23 the vault was opened by a unit of its own,
`atomos-vault-open`, and sealed again and marked by two more, which opened
the TPM without a role; decision 0258's amendment removed all three.)
