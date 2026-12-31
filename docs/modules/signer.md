# signer

## Summary

What the device signer needs of an image: `atomos-device-signer`, the one
program that uses a key kept in the TPM (roadmap M4.69), its account, its
socket and its unit, and the image's admissions of a unit to an operation
([what atomos keeps in the TPM](../boot/tpm.md), decision 0065 as amended
2026-12-23). It is a base module
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)): it
contributes no steps of its own and the configuration cannot name it. A
module whose unit asks the signer calls it with that unit's admissions;
**no admissions, no signer** -- an image whose units ask for nothing
carries no idle service with the TPM open. No module calls it yet: the
first is the journal's sealer (roadmap M4.123).

| File | Written when | What it says |
| --- | --- | --- |
| `/usr/lib/atomos/signer/admitted` | A module asked with admissions | One line per unit and operation it may ask for -- `<unit>.service journal-anchor.sign-boot-start` --, sorted, each once; an operation that makes a key (`*.create`) admitted to `atomos-setup.service`, Setup's installation unit, alone -- the journal's anchor key, which the signer makes again from its template at each use, first named by it |
| `/etc/systemd/system/atomos-device-signer.socket` | The same | `/run/atomos-signer/socket`, a `SOCK_SEQPACKET` socket, mode `0666` -- who may ask is the admissions', judged per connection --, listening before `sysinit.target` without systemd's default dependencies, wanted by `sysinit.target` |
| `/etc/systemd/system/atomos-device-signer.service` | The same | The program, started by its socket's first connection, as `atomos-signer` in the group `tss`, `/dev/tpmrm0` its one device through its TPM role, local sockets alone in a network namespace of its own, after `tpm2.target`, the TPM's device as udev leaves it -- the group `tss`'s -- and systemd's early TPM units, under the whole baseline but `ProtectProc=`, which would hide the processes of the callers it judges (said in the unit as `X-AtomosMachinePIDs=`), the boot it runs handed on as systemd says it (`ATOMOS_BOOT=%b`), since `ProcSubset=pid` hides the kernel's word under `/proc/sys`; in the base's trust layer, `base-trust.slice` ([decision 0152](../decisions/0152-layer-isolation.md)'s layer of the machine's keys), so that the base's units it signs for never wait on what runs above the base |
| `/etc/passwd`, `/etc/group` | The same | The account `atomos-signer`, through [`account`](account.md) |

The call installs the TPM Software Stack's libraries and OpenSSL's that the
program is linked against (`signer::LINKS`), and holds decision 0065's
barrier (`hold_the_pcr_barrier`): the caller's step carries where its halt
says why (the [unit module](systemd-unit.md)'s `Halted`).

## Parameters

None. The configuration has no field for it: an admission is the calling
module's to name, as the unit it writes. The face other modules see is one
function:

| Function | What it writes | For |
| --- | --- | --- |
| `signer::install(image, step, &Admissions)` | Nothing for an empty list; else the files above | A module whose unit asks the signer |

## Prerequisites

The image's TPM Software Stack: the call's step needs it
(`systemd::using_the_tpm` gives the step the typed needs of
`systemd::tpm_stack`, systemd's feature `tpm` and the device's TCTI, and
what meets them), and the barrier the call lays is refused a step that does
not. On the
machine: a TPM 2.0 with a storage key persisted at `0x81000001`, which
systemd's `systemd-tpm2-setup` units put there, and the image's signed PCR
policy handed on by `atomos-init` under `/run/systemd` -- without them the
signer refuses each operation, naming what is missing.

## Declared ports

None. The signer listens on a Unix socket alone and has no network
(`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`).

## Hardening

- **The one unit given the TPM through a role** (`TpmRole::Signer`): its
  own account, the group `tss`, `DeviceAllow=/dev/tpmrm0` and no other
  device.
- **No network**: a network namespace of its own and local sockets alone,
  so that no networked process holds the TPM.
- **Typed operations only**: it signs no bytes a caller names; the message
  is its own, behind a prefix (`"atomos journal boot start v1"`).
- **Callers judged by the kernel**: each connection's pidfd and the unit
  whose own group holds it, against the admissions; a caller off the list,
  in no unit or in a person's session is refused by name, and the journal
  says who asked for what. To read a caller's `/proc/<pid>/cgroup` it sees
  the machine's processes: `ProtectProc=invisible` would hide every
  process of another account from it and so refuse every caller, and is
  the one directive of the baseline left out, its reason said in the unit
  (`X-AtomosMachinePIDs=`); its `/proc` is still the processes alone
  (`ProcSubset=pid`).

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `signer::tests` (`crates/atomos-modules/src/signer.rs`) | L1 | An empty list writes nothing; a list writes the admissions, the account, the early socket and the unit with the role's grant |
| `crates/atomos-device-signer/tests/signer.rs` | L1 | The partition over caller and operation, and, with a software TPM, the anchor key made, checked and a boot's start signed in the moment |
| `crates/atomos-device-signer/tests/linked.rs` | L1 | The program links the TPM stack's libraries and OpenSSL's, and nothing else |

| `signer::a_unit_admitted_to_nothing_is_refused_and_the_admitted_ones_answered`, `signer::the_anchor_key_signs_the_boot_s_start_in_the_moment`, `signer::the_anchor_key_is_refused_once_the_moment_has_ended`, `signer::the_tpm_s_device_is_given_to_the_signer_through_its_role`, `signer::a_unit_outside_the_tpm_s_roles_is_refused_by_name`, `signer::the_attestation_key_quotes_pcr_7_and_11_as_the_boot_measured_them`, `signer::a_key_is_made_for_the_installation_alone_and_another_unit_s_asking_refused`, `signer::no_key_of_the_signer_s_can_leave_the_tpm_and_one_made_to_is_refused_at_load` (`crates/atomos-cli/tests/qemu/signer.rs`) | L3 | On a booted machine, under the signer's unit as it ships: a unit admitted to nothing refused by name, the anchor key made by a stand-in of Setup's installation unit and a boot's start signed before `sysinit` is measured, the same key refused after, `/dev/tpmrm0` given in a role to the signer and to the time service's steerer for the clock's floor alone of atomos's units -- the time service's unit that talks to the network none --, any other unit refused by name, the attestation key made for the installation alone -- another unit asking refused -- and quoting PCR 7 and 11 as the firmware's log and systemd's log of its measurements replay them, each key the signer made kept in the TPM (`fixedTPM`, `fixedParent`), and a key `tpm2_create` made able to leave the TPM refused at load while the same made fixed signs |

No module asks the signer yet, so the QEMU test stands in for one: it runs
`signer::install` itself on the image's own account files with its
callers' admissions, installs `LINKS` -- and `tpm2-tools`, for the keys made
outside the signer -- by the configuration's `packages`, and lays what that
writes, the signer's program and its callers' units over the root at boot
(`atomos_test_image::fitting::Laid`). The caller that has keys made is laid
as Setup's installation unit (`atomos_signer::admission::INSTALLATION`),
over the image's own, which starts in Setup alone: the signer's admissions
let no other unit make a key.

## Pitfalls

- **The signer is useful in the moment alone.** After `sysinit` the TPM
  refuses every signature under the anchor key's policy, root included; a
  unit that asks later is answered with the TPM's refusal.
- **A unit admitted is its own group's alone.** A process in a group below
  the admitted unit's -- one a delegating unit made -- is in no unit's own
  group, and is refused.

## Example

The module takes no parameters and no module calls it yet, so a machine's
file writes no signer: the image of every example in this manual carries
none.

What the signer may do is written from its manifest, as its unit is, and
laid beside the unit at `/usr/share/doc/atomos/rights/<program>.md`
([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-device-signer`](../rights/atomos-device-signer.md), the page the
module's golden case lays, as a module that admits a unit will lay it.

## See also

- [What atomos keeps in the TPM](../boot/tpm.md) -- the moment, the anchor
  key and the signer
- [account](account.md) -- the signer's account
- [systemd-unit](systemd-unit.md) -- the units it writes
- [Decision 0065](../decisions/0065-the-signed-pcr-policy.md) -- the moment
