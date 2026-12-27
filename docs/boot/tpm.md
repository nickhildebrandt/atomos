# atomos's own TPM objects and the device signer

What atomos keeps in a machine's TPM 2.0 of its own, beside what
`systemd-creds` seals, and the one service that uses it: who may open the
TPM, under which policy a key of atomos's is used, and what such a key
proves and what not. The rules are [decision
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

The PCRs are `atomos_init_interface::sealed_key`'s `POLICED` (11) and
`BOUND` (7 and 12), not written anywhere else; PCR 7's value is a
parameter, so that atomos Setup can work out the policy for the next Secure
Boot configuration with the same code. The digest is held equal, byte for byte, to the one in the
header of a credential `systemd-creds` sealed to the same key and values, by
an oracle in the mechanism stage (`crates/atomos-tpm/tests/tpm.rs`, with
`swtpm` and `systemd-creds`).

When `systemd-pcrphase-sysinit.service` extends PCR 11, the moment ends: no
signed value matches any more, and the TPM refuses until the next boot, root
included. [`hold_the_pcr_barrier`](../decisions/0065-the-signed-pcr-policy.md)
halts a machine whose `sysinit` could not be extended.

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
with (roadmap M4.123). The TPM makes it; the caller keeps its two halves as
the TPM marshalled them (`TPM2B_PUBLIC`, `TPM2B_PRIVATE`), useless anywhere
but in this TPM.

| Attribute | Set | Why |
| --- | --- | --- |
| `fixedTPM`, `fixedParent` | yes | it never leaves this TPM, so a key that loads was made here |
| `sensitiveDataOrigin` | yes | the TPM chose the private key, nobody saw it |
| `sign` | yes | it signs |
| `noDA` | yes | its gate is the PCRs, not a secret a guess could find; a lockout others' wrong PINs cause must not stop a boot's anchor -- measured: in lockout it signs, a key without `noDA` is refused |
| `userWithAuth` | no | nothing but the policy uses it |
| `adminWithPolicy` | no | the ADMIN role's empty authorisation leaves `TPM2_Certify` of it open to an identity later, and no policy changes it |
| `restricted` | no | it signs digests of the signer's own messages, each prefixed with what it is, not TPM-made structures |
| `decrypt` | no | it decrypts nothing |

Its `authPolicy` is the moment's digest. Its curve is P-384 where the TPM
offers it (`TPM2_TestParms`) and P-256 where not, with ECDSA over SHA-384 or
SHA-256 to match (CONTRIBUTING §4). `atomos_tpm::key::check` loads a kept key
under this TPM's storage key and holds its attributes, curve and policy to
the anchor key's exactly.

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

## The device signer

`atomos-device-signer` is the one service that uses a key in the TPM (M4.69),
so that no networked process opens `/dev/tpmrm0`. Its socket,
`/run/atomos-signer/socket`, listens before `sysinit.target`, since the
anchor is signed in the moment; the service starts on the first connection,
after `tpm2.target`, the TPM's device as udev leaves it (`dev-tpmrm0.device`: before udev, it is root's alone, and `tpm2.target` does not wait for it where the driver was loaded before systemd started) and systemd's early TPM units, as the user
`atomos-signer` in the group `tss`, with no network
(`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), and it is the one
unit given `/dev/tpmrm0`, through its TPM role. It ends after thirty seconds
without a caller.

It signs nothing a caller names. Its operations are typed:

| Operation | Asked with | Answered with |
| --- | --- | --- |
| `journal-anchor.create` | nothing | a new anchor key: the halves to keep, its public half (`SubjectPublicKeyInfo`, DER) and its TPM name |
| `journal-anchor.check` | a kept key | its public half, where it is the anchor key this TPM made under this image's moment |
| `journal-anchor.sign-boot-start` | a kept key, the boot ID, the anchor count, the epoch key's public half | an ECDSA signature, DER, over `atomos journal boot start v1`, a nought, and the three -- the boot ID asked for must be the running boot's |

The request is one record of a versioned, bounded format
(`atomos_signer::protocol`), its reader fuzzed. Who may ask what is a list
the image carries, `/usr/lib/atomos/signer/admitted` -- one line per unit of
the system's manager and operation -- and the caller is judged by its pidfd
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
signer, the early vault opener and atomos Setup's writer of NV indices. A
role grants a unit `/dev/tpmrm0` and the group `tss`; whether a program may
hold one is its manifest's to say. Today the signer's unit and the
keyring's opener of the vault's passphrase (`atomos-vault-open`) are
written through their roles. The units that still open the TPM without
one -- the keyring's seal and mark of the vault's passphrase, SSH's
sealing units, the update floor's and brake's -- go with the blocks that
replace them.
