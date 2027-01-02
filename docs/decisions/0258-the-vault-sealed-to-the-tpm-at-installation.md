# 0258 -- The vault sealed to the TPM at installation

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22, by the builder,
as the implementation of roadmap M8.4 under Q-405 and Q-484, in the scope the
coordinator confirmed the same day (the owner, by voice, ~10:20: "you always
need that, take care of it"); the staged credential's producer is atomos
Setup (M8.24); amended 2026-12-22 by the coordinator's decisions on its
review -- the staged form refused once the TPM keeps the mark of the full
one and replaced on every ESP of the boot set, the build held and `atomos
install` refusing the machine until Setup is built, M8.2 and M8.4 amended
for the early key; **amended 2026-12-23 (D-20261223-0242)**: the vault
sealed once, in its final form, by atomos Setup on every ESP, and opened
by the keyring itself -- the staged form, the re-seal at the first start,
the mark and PID 1's hand-off are gone ([below](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring));
**amended 2026-12-23 (earlykeyhkdf)**: the TPM seals the vault's unlock
key K, the early key is derived from it and kept nowhere, and no Argon2id
is spent on the boot path ([below](#amendment-of-2026-12-23-the-unlock-key-sealed-the-early-key-derived));
**amended 2026-12-24 (D-20261224-0120, devicekey)**: K is the device's own,
made at random as it is installed; every key a device's data is encrypted
with is derived from it, the vault's master key wrapped under it beside the
seal and K escrowed to the project's recovery key ([below](#amended-2026-12-24-d-20261224-0120-a-key-of-the-devices-own));
**amended 2026-12-24 (secondvault; Q-489, roadmap M4.58)**: the machine
vault's passphrase is kept in the project vault's compartment of the
machine, `machines/<machine>`, with the vault itself, and nowhere else;
**amended 2026-12-27 (devicekeypassphrase)**: K is the device's own where a
passphrase opens the vault too, wrapped on every ESP under a key of the
image's unlock key, which opens that wrap alone ([below](#amended-2026-12-27-devicekeypassphrase-the-devices-own-key-on-every-way));
**amended 2026-12-30 (keyescrow; the coordinator's ruling on its review,
item 8)**: K's escrow to the recovery key stays apart from roadmap M10.16's
deposit, and its migration onto the backup key is struck (below, *K
escrowed to the recovery key*);
**amended 2026-12-29 (earlywindow, roadmap M4.60)**: the early unit opens
the seal, before any pool is read, and hands K to the keyring, which no
longer opens it itself (below);
**amended 2026-12-30 (D-20261230-0009, D-20261230-0028-3, nostartpin)**:
no start PIN; what is encrypted, each dataset once; what atomos claims
against theft, and no other wall ([below](#amended-2026-12-30-d-20261230-0009-what-is-encrypted-and-what-atomos-claims-against-theft))
· **Paragraphs:** §4, §12, §13 · **Builds on:** decisions
[0065](0065-the-signed-pcr-policy.md) (the signed PCR policy),
[0098](0098-versions-pushed-without-a-management-server.md) (versions pushed
without a Management Server), [0057](0057-the-administrators-trust-model.md)
· **Amended by:** the owner's answer D-20261223-0242 (by voice, 2026-12-23),
which Q-115 records; D-20261230-0009 (the owner, 2026-12-30 00:09: no
machine has a start PIN, and what is encrypted, each dataset once);
D-20261230-0028-3 (the coordinator, 2026-12-30: what atomos claims against
theft); [0304](0304-the-boot-side-heals-itself.md) (proposed: the seal and
its wraps kept in the machine record, each ESP's in its copies; the
record's key derived from the unlock key under `atomos machine record`); the block 03-ledgergeneration, 2026-12-31 (attack-r35-2:
the TPM's room for atomos's counters, and their wear, [below](#amended-2026-12-31-ledgergeneration-the-tpms-room-and-a-counters-wear))

> **Amended 2026-12-29** (roadmap M4.60, REQ-BOOT-124, REQ-VAULT-113,
> REQ-VAULT-117; the brief `earlywindow`; decision
> [0065](0065-the-signed-pcr-policy.md) as amended the same day): **the
> seal is opened once, before any pool is read, and closed before the
> pools are.** The early unit (`atomos-early-unlock.service`) is written
> for the TPM's way on every machine, whether it has a pool and whether
> its first pool is encrypted or not -- `atomos-keyring early tpm`, or
> `atomos-keyring early tpm without-early-key` where no dataset is the
> early key's -- ordered after systemd's early TPM units and before
> `sysinit.target`, after nothing of a pool's; it opens K from the seal,
> and on a machine with a pool the barrier `atomos-pcrphase-pools.service`
> measures `atomos-pools` into PCR 11 after it, and only then is a pool
> created or imported. The
> keyring, ordered after the early unit and wanting it, takes K from it
> over the early unit's socket and opens the vault with K and the master
> wrap beside the seal: it does not ask the TPM, whose moment is over by
> then. So "opened by the keyring itself" and "no unit hands one to
> another" (the amendment of 2026-12-23) no longer hold: K crosses from the early unit's process to the keyring's as it
> does on the passphrase's and the hypervisor's ways -- over a socket in
> `/run/atomos-early`, root's, mode 0700, shown to the keyring alone and
> held no longer than the keyring runs (`BindsTo=`), never in a file --,
> which is what REQ-VAULT-117 asks ("handed to the keyring by the early
> unit, never opened by the keyring itself"). The 2026-12-23 text
> conflicted with that row; this amendment follows the row and the brief.
> Without a pool nothing is read before `sysinit`, which ends the moment
> there; the order of the two units is the same. Where the
> early unit handed nothing -- it ended without K, another Secure Boot
> state among the causes (69, Q-499) -- the keyring loads the seal and
> holds it to this start's moment, its recorded PCR 7 to this start's,
> without unsealing it, so that the cause it says is the one that stands;
> it never opens the seal itself, on a machine without a pool either,
> where the moment is not over yet as it starts. The
> early unit runs outside atomos Setup alone
> (`ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`): the
> mounts that need the early key pull it in there too. One opening of
> the seal per start, where there were two.

> **Amended 2026-12-24** (roadmap M7.34, Q-499; the coordinator's
> confirmation D-20261223-0818-2 and rulings of 2026-12-24): the stop is
> built away. Where nothing opens -- no seal that reads, a seal refused,
> another TPM, another Secure Boot state -- the keyring says the
> operational finding [`vault-not-opened`](../warnings/vault-not-opened.md)
> with the cause and the way back through atomos Setup, stays up without
> the vault, and the machine runs without its secrets: what declares one
> requires `atomos-vault-opened.service`, is conditioned on the keyring's
> giving socket and does not start; everything else runs. The vault's gate
> fails for every cause but one, so that a version on trial falls back to
> the one before, which may well open the vault. The one is the machine's
> measured state: the seal records, after its two halves, the PCR 7 it was
> made for, and where its policy is this start's worked out under that
> PCR 7 -- this image's key and reference -- the keyring says another
> Secure Boot state, the gate ends with 69, declared its success, no unit
> fails, and a version on trial is marked good, Setup's `recover-vault`
> reached from it. The recorded value proves nothing by itself: the policy
> the TPM loaded is the proof. Open: a version signed under another db
> certificate than the one the seal was made under moves PCR 7 as well,
> and is not told apart from the machine's change yet -- the updater never
> seals again (above), and nothing compares the certificates (draft brief
> `vaultcertificate`). Decision 0065's barrier still halts where `sysinit`
> cannot be measured (D-20261223-0809-3): no unseal failure, and not
> changed.

## Amended 2026-12-23 (D-20261223-0242): sealed once, opened by the keyring

The owner, by voice, 2026-12-23, on the block that carried it out:
"The installer seals the vault once and finally on every ESP; nothing is
sealed again or copied at the first start." This amendment supersedes, of
the record below: the two forms and the table of them; the staged
credential's interface; steps 1 to 7 of "At every start" and why the unit
that opens refuses; the threat comparison of the staged form against the
full one, with the mark and its window; the conclusion of "Why Setup cannot
close it"; the stand-in's description; and the consequences on the
passphrase read from `/run/atomos-vault` and left for the re-seal. What
the record says of the one secret sealed, the passphrase never asked for on
the machine, the stop until the degraded mode, the conflict between Q-405
and Q-484 and the warning `unbuilt-tpm-staging` holds as it stands.

**Gone.** The staged form, sealed by `systemd-creds` to the signed PCR 11
and PCR 7 alone, and the full form the first start sealed again to PCR 7
and PCR 12 (`atomos-vault-seal.service`, with the passphrase left in
`/run/atomos-keyring/seal`, and `atomos-vault-directory.service`); the
mark, the NV counter `0x01A70005`, and `atomos-vault-mark.service` (taken
out of decision 0094's table of indices the same day); the opening unit
`atomos-vault-open.service` and its `/run/atomos-vault/opened`; PID 1's
part -- `atomos-init` holding the credential's headers, handing a copy to
`/run/atomos-init/vault.tpm`, marking it `vault-staged`, and putting the
full form on the boot set's other ESPs; `tpm2-tools` installed for the
vault; and the claim `vault:sealed_in_full/tpm`. No secret crosses `/run`,
and no unit hands one to another.

**One seal, made once.** atomos Setup seals the vault's passphrase at
installation, in its final form, through one function,
`atomos_tpm::vault::seal`, in the one binding to the TPM (decision 0074:
`atomos-cryptography`'s `tpm` over `tss-esapi`, used through `atomos-tpm`).
The seal is a TPM sealed data object -- `keyedHash`; `fixedTPM`,
`fixedParent`, `noDA` and `adminWithPolicy`; `userWithAuth` clear --
under the storage key at `0x81000001`, its `authPolicy` the moment of
decision 0065 as the **next** start will be in it: `PolicyAuthorize` by
the image's `.pcrpkey` (PCR 11 through the signed policy, under a policy
reference that is empty today), then `PolicyPCR` over PCR 7, at the value
the next start will hold, and PCR 12 at noughts. `TPM2_Create` evaluates
no PCR: it binds the digest it is given. So Setup, whose own start leaves
PCR 12 non-zero, seals to PCR 12 at noughts, which its own start never
holds -- the measurement of M8.24's work stands, and the storage design's
section 9.4 holds for the one form: the seal never opens in Setup. "Why
Setup cannot
close it" below assumed a sealing that reads the PCRs as they are, as
`systemd-creds` does; with the policy worked out in software that does not
hold, and the staged form was not needed. Before it seals, the function
holds the digest it worked out to the TPM's own (`TPM2_PolicyGetDigest`
of a trial session walked through the same steps) and refuses where they
differ: such a seal would never open. It writes the object's two halves
(`TPM2B_PUBLIC`, `TPM2B_PRIVATE`) on every ESP of the boot set, at
`EFI/atomos/vault/vault.tpm`, each as `vault.new`, synced, renamed, its
directory synced, before the next is begun. Nothing on the machine seals
the vault again, and the first start writes nothing.

**Opened by the keyring itself.** The keyring's unit,
`atomos-keyring.service`, and the early unit, `atomos-early-unlock.service`
where the first pool is encrypted, each open the seal in their own
process: read it from the ESP, load it under the storage key, hold its
kind, attributes and policy to the vault's seal's -- a seal planted on an
ESP, which nothing signs, is refused and named -- and unseal it in a
policy session walked through the moment's steps with the image's
signature of PCR 11 (`/run/systemd/tpm2-pcr-signature.json`) and its
public key (`/run/systemd/tpm2-pcr-public-key.pem`). Each refusal is a
type of its own and is said. A start says, as a warning, each place of
the boot set that keeps no seal which reads. The passphrase lives in the
memory of the process that opened it. Since PCR 11's signed value holds
only until `systemd-pcrphase-sysinit` measures `sysinit`, both units run,
for the TPM's way, without default dependencies, after `tpm2.target` and
systemd's early TPM and PCR units (`systemd-tpm2-setup-early`,
`systemd-tpm2-setup`, `systemd-pcrmachine`, `systemd-pcrfs-root`), before
`sysinit.target`, with `/dev/tpmrm0` and the group `tss` through the TPM
role `VaultOpener`, and with decision 0065's barrier. `atomos-keyring`
links the TPM Software Stack (decision 0074 as amended 2026-12-23), which
the keyring module installs for every way a vault opens, one build for all
images. `atomos-init` reads no sealed secret of the vault any more;
`atomos_init::sealed_key` keeps the SSH host key's alone. The plan of the
TPM's way has the same two keyring steps as every way -- the libraries,
which lay the barrier for the TPM's way, and the units.

**The claim** `vault:sealed/tpm` -- the seal is there and not empty (`test
-s /efi/EFI/atomos/vault/vault.tpm`) -- replaces `vault:sealed_in_full/tpm`;
`vault:sealed_moment_closed` stays.

**The stand-in.** `atomos test` stands in for Setup with a program of the
test layer, `atomos-test-setup`, shipped in the Debian package beside
`atomos-testd` and laid in a test image's layer alone, never in an image
that ships. Its unit runs at the first start, where the ESP keeps no seal
(`ConditionPathExists=!` the seal), seals the test's passphrase -- handed
as the SMBIOS credential `atomos.test.setup` -- once through the same seal
function, under the moment of the next start, and starts the machine again
(`SuccessAction=reboot`), as Setup's installation ends. At every start
after it, the keyring opens the seal as it opens what Setup seals.

**The threat comparison** below is moot: there is one form, bound to PCR 7
and PCR 12 by the TPM from its first opening; no window of a start, and no
copy of a weaker form left to put back.

**`Unlock::Tpm`** says: "opened by the TPM, sealed to this machine's boot
measurements once, by atomos Setup at installation".

**Left open by this amendment**, beside the record's own list at its end:
the PCR 7 value Setup seals to where its installation changes the Secure
Boot configuration (a test machine enrols nothing, so its value now is the
next start's); what is sealed -- the passphrase today, the key K of the
interim paragraph below (M20.4); the degraded mode (M7.34, Q-499); the
secret from M8.14's bundle; Setup's own proof of its boot, PCR 4 and 5,
and the policy reference of the minimum version (`atomos-floor`, M9.19);
the stand-in's removal once Setup seals (M8.24, M8.30). On several ESPs:
the image mounts `/efi` alone, so the running keyring reads the one place
the machine started from until the boot set is mounted (M19.31).

## Context

A machine whose vault its TPM opens (`vault: { unlock: tpm }`) opened nothing
at boot: the installer that seals the vault was not built, so the build left
out everything that needs the vault at boot -- the update receiver of
decision 0098, the journal's shipper, the backup's units, the encrypted
pool's keys, a network's secret -- and said so with five `unbuilt-*`
warnings. On the laptop that meant the desktop image could not take a
version by `atomos publish`, which needs a receiver, which needs the
receiver's key from a vault opened at boot.

Q-405 makes the TPM the one regular way a vault opens. Q-484 says there is
no installation passphrase anywhere and the vault's password is never typed
on the device. Decision 0065 says what a secret is sealed to: the image's
signed policy for PCR 11, and PCR 7 and PCR 12 by their values, opened only
before `sysinit.target`.

## Decision

### One secret is sealed: the vault's passphrase

The TPM keeps one secret per machine: the machine vault's passphrase, the
value the project vault keeps in the machine's compartment as `passphrase`
(`machines/<machine>/passphrase`, Q-489; 64 lowercase hex
characters, a random secret nobody types). Everything else follows from it
as it follows from a passphrase on the other ways: the vault the image
carries opens with it; the early key (Q-399) is made at the first start and
kept sealed on the pool under it (`atomos_vault::EarlyKey`, Argon2id and
AES-256-GCM-SIV); each pool's key is derived from the vault.

This departed from M8.4's text, which sealed the early key to the TPM on its
own, beside the vault, and from M8.2's of 2026-12-20, which had the ESP's
machine files carry the sealed early key; both rows are amended to say
this (the coordinator's decision of 2026-12-22). One sealed secret is one thing to seal again when a
measurement changes, one interface with atomos Setup, and one code path for
the early key on every way (decision "one way, no relocation"); the early key
is still never in an image and still opens only where the TPM released the
passphrase, before `sysinit.target`. The Argon2id cost spent on a random
passphrase buys nothing, and is kept so that the early key has one format.

**What is sealed is interim.** The coordinator ruled on 2026-12-22: the
TPM seals a random 32-byte key K; the vault's key and the early key's are
derived from K by HKDF; Argon2id is spent only on what a person types -- the
recovery passphrase. The format this record builds -- the 64-hex
passphrase sealed, and Argon2id on it twice a start (the vault and the early
key) -- is interim: one sealed secret, as K is, but Argon2id on a random
secret buys nothing and costs the boot path its time. Roadmap row M20.4
replaces it before any release: what is sealed changes from the passphrase
to K, so every machine sealed before it is sealed again (no compatibility
before 1.0); the places, the two forms, the units and the mark below stay as
they are. (Since the [amendment of 2026-12-23](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring) there is one form and
no mark, and no unit but the keyring's opens the seal.)

### Two forms on the ESP, one place

*Superseded 2026-12-23 by the [amendment](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring): one form,
sealed once by Setup, a TPM sealed data object rather than a credential of
`systemd-creds`'s; the place stays.*

The ESP keeps the sealed passphrase at `EFI/atomos/vault/vault.tpm`
(running machine: `/efi/EFI/atomos/vault/vault.tpm`), a `systemd-creds`
credential named `atomos-vault`, in one of two forms:

| Form | Sealed by | Bound to | Lives |
|---|---|---|---|
| **staged** | atomos Setup, at installation, on every ESP of the boot set | the image's signed policy for PCR 11, and PCR 7 by value | opened at the first start alone: replaced then on the ESP the machine started from, at the next start on every other ESP of the boot set, and never opened again once the TPM keeps the mark of the full form |
| **full** | the machine itself, at its first start | the image's signed policy for PCR 11, and PCR 7 and PCR 12 by value (decision 0065) | from then on; never sealed again at an update |

### The staged credential: an interface of its own

*Superseded 2026-12-23 by the [amendment](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring): Setup seals
through `atomos_tpm::vault::seal`, and `atomos-init` holds nothing of the
vault's.*

What atomos Setup writes, and what `atomos-init` holds it to. Agreed with the
work on atomos Setup (M8.24) on 2026-12-22; a change on either side changes
this section.

- **Secret:** the machine vault's passphrase, the value of
  `machines/<machine>/passphrase` in the project's vault, UTF-8, no trailing
  newline.
- **Place:** `EFI/atomos/vault/vault.tpm` on every ESP Setup lays out. Setup
  writes `EFI/atomos/vault/vault.new`, syncs it, and renames it to
  `vault.tpm`.
- **Sealing:** `systemd-creds encrypt --name=atomos-vault
  --with-key=tpm2-with-public-key --tpm2-public-key=<the image's .pcrpkey,
  PEM> --tpm2-public-key-pcrs=11 --tpm2-pcrs=7`, its base64 output, 64 KiB at
  most.
- **What `atomos-init` holds it to before handing it on**
  (`atomos_init::sealed_key::check` with `VAULT`): base64 of at most 64 KiB;
  the sealing `tpm2-with-public-key`; the SHA-256 bank; the signed policy's
  PCR mask exactly `11`; the policy key's bytes equal to the running image's
  `.pcrpkey`; the PCRs bound by value exactly `7` (staged) or `7+12` (full).
  Anything else is refused, said on the console, and not handed on.
- **Marker:** a staged credential handed on is said so to the units after
  PID 1 by `/run/atomos-init/vault-staged` beside the copy
  `/run/atomos-init/vault.tpm`.
- **Replaced in place:** the first start writes the full form to
  `vault.new`, syncs it, and renames it over `vault.tpm` (`mv -T`), syncing
  again.

### At every start

*Superseded 2026-12-23 by the [amendment](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring): the keyring's
units open the seal themselves, and nothing seals, marks or copies it on
the machine. Step 7, decision 0065's barrier, holds.*

1. `atomos-init` (PID 1 of the initramfs) reads the ESP's `vault.tpm`, holds
   its headers as above, and hands a copy on -- or says why not
   (`/run/atomos-init/vault-refused`, `/run/atomos-init/vault-none`).
2. `atomos-vault-open.service`, before `sysinit.target`, after every unit of
   systemd's that measures into a PCR before then, decrypts the copy with
   the image's `.pcrsig` into `/run/atomos-vault/opened` (root's, in
   memory), as root with the TPM alone of the devices, no socket and no
   capability (`Root::VaultPassphrase`). Where `atomos-init` marked the copy staged,
   it first reads PCR 12, and opens nothing unless it holds noughts: the
   check the full form's binding makes in the TPM, made for the staged form
   by the signed image itself -- and it opens nothing staged where the TPM
   keeps the mark of the full form (below).
3. The early unit (`atomos-keyring early tpm`) reads it there to open or make
   the early key; the keyring (`atomos-keyring tpm`) reads it, removes it,
   and opens the vault.
4. Where the passphrase was the staged one, the keyring leaves it in
   `/run/atomos-keyring/seal/passphrase` (root's, 0600), and
   `atomos-vault-seal.service` -- after the keyring, PCR 12 read as noughts
   first -- seals it in full and replaces the staged form. The passphrase
   left is removed however the unit ends; a sealing that failed leaves the
   staged form, which the next start opens and seals again.
5. `atomos-vault-mark.service`, once the full form opened or was sealed at
   this start, defines the **mark** in the TPM, if it is not there: the NV
   counter `0x01A70005`, `TPMA_NV_AUTHWRITE|COUNTER|AUTHREAD|NO_DA` as the
   minimum's counter (decision 0094's table of indices), counted once.
   From then on a staged form opens nowhere on this TPM.
6. At the start after, `atomos-init`, handed the full form, puts it on
   every other ESP of the boot set -- each ESP of the disks the kernel shows
   that keeps this machine's ID in `EFI/atomos/machine.id` -- in place of
   the staged one, by its own FAT writer in one write of the directory
   entry, before anything mounts them; another machine's ESP or another
   system's is read and left. What could not be written is said, and the
   mark keeps that ESP's staged form shut. Removable disks are not passed
   over, as the boot set may lie on one; what a crafted one attached at
   boot can make PID 1 do is bounded instead -- its table read no further
   than its own clusters need and 256 MiB at most, every chain walked no
   further than its clusters, and no file read past its bound whatever its
   directory entry says: the ID past `esp::ID_LONGEST`, 33 bytes (larger
   is another's ESP), and the seal past the largest sealed key, 64 KiB
   (larger is replaced).
7. Decision 0065's barrier on `systemd-pcrphase-sysinit.service` holds the
   moment shut.

**Why the unit that opens refuses, not `atomos-init`.** `atomos-init` reads
no TPM: it holds the credential's headers, and nothing of the initramfs
talks to the TPM. The first program of the start that does is the unit that
opens, before anything decrypts; it asks the TPM for its indices
(`tpm2_nvreadpublic`) and opens nothing staged where `0x01A70005` is among
them, nor where the TPM does not answer. A client of the TPM in PID 1 would
refuse no earlier, and would add the TPM's protocol to the one program
whose failure stops the machine.

**The passphrase is never asked for on the machine** (Q-484). Where nothing
opens -- no seal, a seal refused, another TPM, another Secure Boot state --
the keyring fails with "a vault the TPM opens is never asked for on the
machine (Q-484): recover it through atomos Setup (M8.24)", and the machine
stops, or on a version on trial starts again until the version before does
(decision 0067). The recovery is atomos Setup's `atomos machine
recover-vault` from the escrow (M8.24, M10.16, storage-design §9.4 path 2).
**The stop is interim, not the design.** Q-499 (the owner, 2026-12-16)
replaced decision 0031's halt: a vault or a TPM that does not unseal leaves
the verified image running without secrets -- the LAN, DHCP, DNS and the
firewall up, WireGuard, credentialed PPPoE and encrypted pools off -- with a
loud alarm. That degraded mode is M7.34, not built; until it is, a machine
the TPM opens stops where nothing opens, and with `unlock: tpm` the regular
way, a firmware or Secure Boot update that changes PCR 7 stops every such
machine, a router's LAN included -- the case Q-499 names. M7.34 replaces
the stop.

The claims `vault:sealed_in_full/tpm` (the ESP keeps the full form, opened by
it or sealed so at this boot; broken by setting it aside) and
`vault:sealed_moment_closed` hold it on every image the TPM opens. (Since
2026-12-23 `vault:sealed/tpm`, the seal there and not empty, in place of
the first.)

`tpm` is allowed on every target, a virtual machine's through its virtual
TPM (Q-405).

### `atomos test` stands in for Setup

*Superseded 2026-12-23 by the [amendment](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring): the stand-in,
`atomos-test-setup`, seals once through Setup's seal function, and the
keyring opens the seal at every start after.*

A test image of a machine the TPM opens carries `atomos-test-setup.service`:
at the first start, where the ESP keeps no seal, it seals the run's own
passphrase -- handed as the SMBIOS credential `atomos.test.setup` -- in the
staged form exactly as Setup does, puts it where Setup puts it, and starts
the machine again (`SuccessAction=reboot`), as Setup's installation ends. It
hands nothing on itself: `atomos-init` reads the staged seal off the ESP,
holds it to its headers and hands it on, as it will what Setup stages. So
every QEMU test exercises the staged credential through `atomos-init`, the
open, the full re-seal and the mark, and every later start the full form,
with no typing.

## The threat comparison: staged against full

*Moot since 2026-12-23 ([the amendment](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring)): there is one
form, bound to PCR 7 and PCR 12 from its first opening, and no mark.*

The staged form is weaker than the full one by PCR 12.

- **PCR 11, signed:** only an image signed with this machine's PCR policy
  key, in the moment before `sysinit.target`, opens either form. Unchanged.
- **PCR 7:** the Secure Boot state (the db, the dbx, the KEK, the PK, Secure
  Boot on). Unchanged.
- **PCR 12:** what configured the boot from outside the signed image --
  credentials and add-ons the stub picks up from the ESP, a command line
  from outside. The full form needs it at noughts, enforced by the TPM. The
  staged form is not bound to it, so **the unit that opens checks it**:
  `atomos-vault-open.service` reads `/sys/class/tpm/tpm0/pcr-sha256/12`
  where the copy is marked staged and opens nothing unless it holds noughts
  (nor where it cannot be read), the same check the unit that seals makes
  before it seals. The difference that remains is who enforces it: the TPM
  for the full form, the signed image's own unit for the staged one. A boot
  that could keep that unit from running first -- a signed add-on's
  command line, which needs this project's signing key -- is beyond what a
  file laid on the ESP alone can do; with Secure Boot off, PCR 7 differs and
  neither form opens.
- **The window is one start.** The staged form opens at the first start
  and at no start after the TPM keeps the mark, which that start defines
  once the full form is sealed: a staged copy put back -- one taken between
  the installation and the first start, a remnant an SSD's flash
  translation layer kept -- or left on another ESP of the boot set opens
  nowhere after. The start after the mark replaces the staged copies on
  the boot set's other ESPs, so that none is kept where it is not needed.
  A start that fails between the seal and the mark leaves the window open
  until a start reaches the mark; the full form opens at it as well.
- **What the mark protects, and what not.** It is the owner's to take
  away, as decision 0094's record is: the owner's authorization is empty
  (decision 0078). Another system the firmware starts -- a shim-signed live
  stick, or anything with Secure Boot off -- or `TPM2_Clear` from the
  firmware's menu can undefine it, and a staged copy put back then opens
  at the next start of atomos, under the same conditions as at the first:
  this TPM, an image signed with this machine's key, the same Secure Boot
  state, PCR 12 at noughts by the unit's check. `TPM2_Clear` takes the
  full form's seal with it; undefining the index alone does not. Setting
  the owner's authorization is the product question decision 0094 keeps
  open.
- **Why Setup cannot close it:** sealing `7+12` binds PCR 12 to its value
  at the moment of sealing, and Setup runs as the UKI's profile 1, which
  Debian 13's systemd 257.13 stub measures into PCR 12: measured by the work on
  atomos Setup (M8.24) on OVMF and swtpm under Secure Boot (2026-12-22), profile 1 leaves
  PCR 12 non-zero and profile 0 leaves it at noughts, and each profile's
  PCR 11 matched the build's prediction. A seal Setup bound to PCR 12 would
  open in Setup alone, never in the system. The staged form without PCR 12,
  sealed again by the system's first start, was therefore built as the
  design.

  **Superseded 2026-12-23** (Nick, voice, 02:42, D-20261223-0242): the
  installer seals the vault once and finally on every ESP, and nothing is
  sealed again or copied at the first start. The limit above is the one
  of `systemd-creds`, which seals to the values of the boot it runs in; a
  TPM policy's digest can be computed from expected values instead, and
  that Setup's seal so made opens in the system's first start and nowhere
  else is proven by the amendment above
  (`a_seal_made_in_setup_s_boot_for_the_next_start_opens_there_alone`),
  which removed the staged form, the re-seal at the first start and the
  TPM mark.

**The same measurement for M8.24.** storage-design §9.4 keeps Setup from the
vault by PCR 12 -- "systemd-stub measures a non-zero profile into PCR 12" --
and on systemd 257.13 that holds: the full form, bound to PCR 12 at noughts,
never opens in Setup. The staged form, without PCR 12, would open in a Setup
start whose PCR 11 the machine's policy key signed -- until the TPM keeps
the mark, which the first start of the system defines, and which follows
Setup's installation directly. After it, Setup reaches no key without an
act: storage-design §9.4 holds for both forms.
(An earlier note of the same lane, read from the stub's strings, said the
opposite; the measurement replaced it the same day.)

## The conflict between Q-405 and Q-484

Q-405 (2026-12-13): "the passphrase stays only as the recovery path (the
recovery key, M18.28)". Q-484 (2026-12-16): "there is no installation
passphrase anywhere, and the vault password is never typed on the device".
Read together, a recovery that types the passphrase on the device is what
Q-484 rules out, and M18.28 is the project's administrator recovery key, not
a device unlock. This record follows Q-484: nothing on the machine asks; the
recovery is Setup's from the escrow. The builder does not resolve the
conflict -- it is reported to the owner through the coordinator. The `passphrase` and
`hypervisor` ways themselves remain in the code; their removal is M20.4.

## Consequences

- Every vault opens at boot, so `receives_pushes` is a pushed machine with a
  vault, and `atomos publish` reaches a machine the TPM opens. The warnings
  `unbuilt-vault-at-boot`, `unbuilt-storage-pools` and `unbuilt-backup` are
  removed with every claim they marked not built; the journal's shipper, the
  backup's units, the encrypted pool's keys, a WireGuard network's key and
  the domain's updater are built under the TPM's way as under the others.
- **Until atomos Setup is built (M8.24), nothing seals the vault but the
  test's stand-in.** A machine installed any other way would find no seal
  and stop at every start. So `validate` and `build` hold every machine the
  TPM opens with one warning, `unbuilt-tpm-staging`, saying that only
  Setup seals the vault (stages it, before 2026-12-23), and `atomos
  install`, `atomos install --beside` and `atomos installer write` of a
  medium refuse it before they build or
  write anything: a machine that stops at every start is never installed
  on a computer, by construction. A virtual machine's disk is held by the
  warning alone -- the acceptance tests write each with `atomos installer
  write` and boot it with the stand-in for Setup. Both go when Setup
  lands. (Amended 2026-12-27, below: a virtual machine's disk is refused
  too, without exception.)
- A machine with SSH and a pool keeps its host key in the vault (Q-128) on
  every way now, so a machine the TPM opens that sealed its host key to the
  TPM gets one new host key once (no compatibility before 1.0).
- A firmware update that changes the Secure Boot state (PCR 7) leaves the
  full form shut: the machine runs without its secrets (M7.34's degraded
  mode, Q-499; amended above), and is recovered through Setup.
- *(Superseded 2026-12-23 by the [amendment](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring): the
  passphrase crosses no file, and the keyring opens it from the seal.)*
  The passphrase the TPM opened is read once: the keyring takes it away from
  `/run/atomos-vault` as it opens the vault, so the keyring started again by
  hand finds nothing and the machine stops, where a passphrase way asks
  again. The keyring holds the vault for the machine's whole run; a restart
  is a reboot.
- *(Superseded 2026-12-23: there is no re-seal.)* The passphrase left for
  the re-seal is removed by the sealing unit however
  it ends, the unit wanting rather than requiring its directory and every
  path of its sandbox optional, so that nothing before its start skips the
  removal; on a start that never reaches `multi-user.target` it stays in
  `/run`, in memory and root's alone, until the machine stops.

## Amendment of 2026-12-23: the unlock key sealed, the early key derived

Built by the block earlykeyhkdf, under the coordinator's ruling of
2026-12-22 that this record's sealed passphrase called interim (above, "What
is sealed is interim"), on the amendment that seals once
([above](#amended-2026-12-23-d-20261223-0242-sealed-once-opened-by-the-keyring),
D-20261223-0242). Of that amendment it changes only what the one seal
carries -- K, not the passphrase -- and what the early unit does with what
it opens: the seal function, its policy, its places, and the keyring and
the early unit each opening it in their own process stand as it has them.

- **What the TPM seals is the vault's unlock key K**, 32 bytes, in place of
  the 64-hex passphrase. K is what a passphrase gives -- Argon2id at the cost
  and salt of the machine vault's header, the derivation every way opens the
  vault with (`atomos_vault::UnlockKey`) -- derived once by whoever seals it
  (atomos Setup, M8.30; for `atomos-test-setup`, the test, which hands it K
  as a binary credential), and never on the machine. **The limit, said
  openly** (the coordinator, 2026-12-23 21:45): K is derived from the
  machine's passphrase, so it stays the same for the life of the vault and
  is shared by devices installed from one class image. **Decided** (Nick,
  2026-12-24 01:20; D-20261224-0120): K becomes random per device, made by
  the installer, with no interim form, so that two devices of one image
  never share it; block 00-devicekey builds it, directly after this one,
  and nothing here is built toward it. Where it is K that the TPM opens,
  the keyring and the early unit each open the vault with it as it is
  (`Vault::open_with`): nothing on the boot path derives from a passphrase
  or reads the header's cost, so a header can change no start's work.
- **The vault's key and the early key are HKDF-SHA256 of K** (RFC 5869,
  `atomos_cryptography::derive`), under the labels `atomos vault wrapping`
  -- the key the vault's master key is wrapped with -- and `atomos early
  key`. The runtime vault's and each pool's keys are derived from the
  master key as before.
- **The early key is kept nowhere.** No line of it is on the pool: no
  header, no version (Q-122), no property. The early unit opens the vault
  the way it opens and derives the early key from the unlock key that opened
  it at every start, the first included, where the datasets are made with
  it; it reaches no device but the TPM, where it opens the seal. Q-399 is
  amended to say so; the fuzz finding of archreview-r10 (R10-16: an unsealed header whose Argon2id cost anyone
  holding the disk chose) has no surface left.
- **Argon2id stays where a passphrase is handed or typed**: the
  hypervisor's credential and a person's passphrase are derived once per
  start -- by the early unit where the first pool is encrypted, which gives
  the keyring the device's key the passphrase reaches on both ways, the
  hypervisor's as the passphrase's (amended 2026-12-27, below) -- and the
  administrators'
  keys keep theirs (decision 0001); no machine has a start PIN
  (D-20261230-0009). A handed unlock key that does
  not open the vault is passed over, said, for the way's own means: the
  hypervisor's credential read again, or the passphrase asked again.
- **What stays for 06-setupseals:** Setup seals K once (M8.30), through the
  one seal function, and checks that the sealed payload is K itself -- the
  early key and the vault's key derived on the machine, nothing else
  sealed. A seal that opens to anything but 32 bytes -- a passphrase, as
  sealed before -- opens nothing, said (`sealed::Unopened::NotAKey`).
- Machines sealed with the passphrase are sealed again; a vault wrapped
  before opens with nothing and is made again (no compatibility before 1.0,
  decision 0082). Measured: [measurement 0241](../measurements/0241-the-boot-path-without-argon2id.md).

## Amended 2026-12-24 (D-20261224-0120): a key of the device's own

The owner, by voice, 2026-12-24 01:20: the vault's root key is random per
installed device, made by the installer, never derived from the image's
vault password or anything in the image, with no interim step. Built by
the block devicekey; the coordinator's rulings of 2026-12-24 on its design
(Q1 to Q5 of the design's review) are part of it. This amendment supersedes,
of the amendment of 2026-12-23 above: "the runtime vault's and each pool's
keys are derived from the master key as before", the stand-in's sealing of
the passphrase's K, and the limit said openly there.

- **What was shared.** The image carries the machine's vault, and its master
  key with it; every device of one image shared that master key, and with
  it the device vault's key and every pool's (HKDF over the master key).
  A key per device that only wrapped the master key would have changed
  none of them. So the keys a device's data is encrypted with move to its
  own key K: the device vault's key is HKDF-SHA256 of K under `atomos
  device vault`, each pool's under `atomos pool <pool>` -- the labels as
  before, the input K instead of the master key. The early key was K's
  already.
- **K made at installation.** Setup makes K before any pool exists, from
  32 bytes of the kernel's random generator (`getrandom`) and the TPM's
  random bytes (`TPM2_GetRandom`, a SHA-256 digest's length; an answer of
  another length makes no key), drawn in an
  HMAC session salted by the storage parent and encrypting its answers, so
  that nothing on the bus between the TPM and the processor reads them:
  K = HKDF-SHA256(kernel || TPM, no salt, `atomos device key`). Either
  source alone is enough; a fault in one leaves the other. K is never
  written in the clear, never logged: what is said of it is its
  fingerprint, the first 16 bytes of HKDF-SHA256(K, `atomos device key
  fingerprint`) in hexadecimal, which tells two installations apart and
  gives nothing of K.
- **The image's vault meets the device once.** Setup opens the image's
  vault with the image's key, once, and wraps its master key under K
  (`MasterWrap`, AES-256-GCM-SIV under K's wrapping key, associated data
  `atomos device vault master`), written as `EFI/atomos/vault/master`
  beside the seal on every ESP. The keyring and the early unit open the
  vault the image carries with that wrap and K (`Vault::open_on_device`);
  the image's key is not on the device and is not needed there. An update
  carries the image's vault as it is: it opens with the same wrap as long
  as its master key stays the same, so an update needs no password on the
  device. A vault made anew -- under another master key -- does not hold
  under the wrap and is said as such (`AnotherMaster`, which fails the
  vault's gate, so that a version on trial falls back); which master key a
  device installed before follows, and who re-wraps it, is the revocation
  way's to rule (D-20261224-0123, open).
- **K escrowed to the recovery key** (Q3 of the review, the coordinator):
  where the image carries the project's recovery key, Setup wraps K to it
  -- by the vault's one recipient wrap, age's `ssh-ed25519` stanza under the
  label `atomos device key escrow ssh-ed25519` -- and writes it as
  `EFI/atomos/vault/escrow` beside the seal,
  naming K's fingerprint, so that K comes back without the TPM. This is the
  first form of an entry of 47-keyescrow's kind (M10.16), and its one
  migration is 47-keyescrow's: when that lands, its HPKE wrap to the
  project's backup public key -- whose private half the project vault keeps
  for the administrators holding `full` and the recovery key -- replaces
  the age wrap in this one writer and its one reader, and devices installed
  before are installed again (decision 0082). M4.18 gives that wrap its
  primitive, HPKE; it carries no form of the escrow of its own.
  **Amended 2026-12-30** (keyescrow; the coordinator's ruling of 01:08 on
  its review, item 8): the migration is struck. This escrow recovers the
  device's vault from its ESPs to the recovery key, a path with no hub,
  where M10.16's deposit opens a machine's backups; it keeps its word and
  its wrap, and the deposit has a word of its own (the coordinator's
  addendum of 2026-12-29 04:50). It moves to HPKE with the vault's
  recipient wrap (M4.18), as the deposit does. Where the
  image carries none, the stand-in installs all the same and says at the
  warning level that the key is escrowed nowhere. That `validate` refuse
  a TPM machine whose project has no recovery key unless the project
  acknowledges it, and that every such image carry the key's public half,
  is the coordinator's ruling, built by the block keyrefusal (roadmap
  M8.48, 2026-12-26): `validate` and `build` hold every such machine at
  [`unlock-key-without-escrow`](../warnings/unlock-key-without-escrow.md),
  raised at its entry in the project's file and acknowledged there once
  for all of them, and every image of a project with a recovery key
  carries its public half, `/etc/atomos/recovery`. Amended 2026-12-26 (the
  coordinator, fix round 1 of keyrefusal): the digest of every finding
  raised at a line of the project's file names the project among its
  facts, so that an acknowledgement copied with an example's project file
  into another project answers nothing there and the hold comes back; the
  examples meant to be copied acknowledge it, saying to remove it when
  copying, rather than carry a recovery key, which only an admitted
  administrator holding `full` vouches for.
- **Sealed last, as the installation's commit** (S1 of the review). Setup
  first removes every seal left before from every ESP -- a seal that cannot
  be removed refuses the whole installation, before anything of the new K
  is written, so a seal of an earlier K never stays beside the files of a
  new one --, then writes on each ESP the escrow, then the master wrap, and
  seals last, only on the places whose escrow and wrap are whole. A power
  cut at any step leaves either no seal, which nothing opens and Setup
  simply runs again, or a whole installation. Run again, it makes a new K,
  and the boot set keeps no file of the earlier one: its escrow and wrap
  replaced and its seal removed. Tests hold it on a machine of two ESPs:
  cut between the escrow and the seal, installed again whole, cut again
  over that installation, and a seal that cannot be removed. **The limit,
  said openly:** a copy of an earlier seal and wrap kept off the machine
  still opens on its TPM at any start the image's signature admits, as the
  seal is bound to the TPM's storage key and the signed moment, not to the
  installation; binding it to one (an NV counter in the policy) is for
  Setup's own sealing (M8.30). `atomos test`'s copy of the vault (Q-170) is
  sealed under a passphrase of the run's, and its stand-in installs every
  machine anew at every run on every way (amended 2026-12-27, below), so a
  test machine keys its pools anew at every run, as its early key already
  was.
- **Backups.** A backup is a raw send under the pool's key, which is now
  the installation's own: until the escrow of every key is built (M10.16,
  47-keyescrow, ordered directly after this block), a backup opens on the
  installation that made it, or with its K recovered from the escrow on
  its disk; the backup's page says a reinstall does not open earlier
  backups (Q1 of the review). **Amended 2026-12-30** (keyescrow; clarity
  C53-a, C62-a, C64-a; D-20261229-1348-3, no notice for a part not built):
  the warning every command said this by is withdrawn, and the manual's
  backups page says which key opens a backup and where it lies.
- **The passphrase's and the hypervisor's ways** (Q2 of the review): struck
  2026-12-27 by the amendment below -- K is the device's own on them too,
  and D-20261224-0120 is met on every way the vault opens at boot.
- **Two installations share no key**: a test installs one image twice on
  two software TPMs and holds that the two Ks, their fingerprints, their
  pool keys and early keys differ and that neither K opens the other's
  wrap.

## Amended 2026-12-27 (devicekeypassphrase): the device's own key on every way

The coordinator, on the block devicekeypassphrase (D-20261224-0120, the
owner's: two devices of one image never share K, the early key or a pool's
key): what Q2 of the review of 2026-12-24 left the image's -- K on the
passphrase's and the hypervisor's ways -- is the device's own as well. Of
the amendment of 2026-12-24 above it supersedes Q2's bullet, and of the
amendment of 2026-12-23 that the passphrase's ways give the keyring the
image's unlock key.

- **One K per device on every way.** The installation makes K as the TPM's
  way makes it (`atomos_tpm::device::begin`, `UnlockKey::combined`) and
  writes the escrow and the master wrap as there. In place of the seal it
  writes, last and only on the ESPs whose escrow and master wrap are whole,
  **the key wrap**: K under AES-256-GCM-SIV with a key HKDF-SHA256 of the
  image's unlock key under the label `atomos device key wrapping`, bound to
  its first line `atomos device unlock key` (`atomos_vault::KeyWrap`),
  written as `EFI/atomos/vault/unlock` beside the master wrap. Its reader is
  strict and bounded, as the master wrap's: two lines, the name and the
  base64 of the 60-byte seal, nothing else (a fuzz target reads it).
- **One Argon2id, then the device's key.** A passphrase -- typed, or the
  hypervisor's credential -- is derived once at the header's cost and salt
  to the image's unlock key, which opens the key wrap and nothing else. The
  key wrap gives K; K opens the master wrap beside it, and the early key,
  the device vault's key and every pool's are derived from K
  (`Vault::open_on_device_by_passphrase`). The early unit derives it and
  hands the keyring K, as before it handed the image's key. A passphrase
  that opens no key wrap is wrong and asked again, as before; where it is
  the image's -- it opens the image's vault -- and still no key wrap on the
  boot set opens to a K its master wrap opens with, the device is not
  installed whole: said as such (`Error::DeviceKey`, a cause the finding
  `vault-not-opened` names), and recovered by installing it again or from
  the escrow. Where key wraps are there and none opens with the image's
  key, two causes look alike, as a key wrap opens only with the key it was
  made under and a changed one with none: the vault made anew since the
  device was installed -- another salt, so another image's key --, which
  the version before opens, or key wraps that were changed, which the
  device is installed again or its key recovered from the escrow for. Both
  are said, each with its way back (`KeyWrapsUnopened`), and never the
  version before alone, which is no way back from a changed wrap (the
  review of 2026-12-28). That check is the one use of the image's key past
  the key wrap, and only on the way to those refusals.
- **What it costs.** Nothing on the start's path but two AES-256-GCM-SIV
  openings of 32 bytes each and three HKDFs: the one Argon2id stays the
  start's work. Measured: [measurement
  0475](../measurements/0475-the-passphrase-s-way-with-the-device-s-own-key.md),
  the median of 11 rounds 288.6 ms before and 287.1 ms after.
- **The limit, said openly.** Whoever holds the image's passphrase and the
  disk reaches K through the key wrap; that is the passphrase's way itself,
  and what 05-tpmalone removes with it (roadmap M20.4): the key wrap lives as
  long as a passphrase opens the vault at boot. The escrow stays the one way
  back without either.
- **Installed by the stand-in alone.** No installer of the product makes K
  yet on any way (M8.30, 05-setupbundle, 06-setupseals): atomos Setup,
  `atomos install` and `atomos installer` -- a medium, and the disk of a
  virtual machine (archreview-r91) -- refuse every machine whose vault opens at boot, the passphrase's and the
  hypervisor's ways now as the TPM's, in one check's words, and put the
  image's key, which every device of the image shares, on no device in its
  place (`unbuilt-tpm-staging`, REQ-VAULT-347; the coordinator's ruling of
  2026-12-27). No build records a test image, so the installer reaches
  none, and the refusal has no exception (the coordinator's ruling of
  2026-12-28): the acceptance tests lay such a virtual machine's disk
  around its test image themselves, by the one layout `atomos test` and the
  installer lay every disk by, and hold the installer to its refusal
  first. The build says it, as `unbuilt-tpm-staging`, on all three ways
  (the coordinator's ruling of 2026-12-28, on the review of
  devicekeypassphrase): one part and one entry, held until acknowledged on
  the TPM's way, where a machine installed otherwise would stop at every
  start, and said without holding on the passphrase's and the hypervisor's,
  where no installer takes the machine; 06-setupseals ends both at once. `atomos-test-setup` installs each way for the
  tests, a passphrase's machine without the reboot the TPM's seal needs, as
  the key wrap is bound to no start.

## Amended 2026-12-30 (D-20261230-0009): what is encrypted, and what atomos claims against theft

The owner, 2026-12-30 00:09 (D-20261230-0009, -0009-2, -0009-3), and the
coordinator's rulings of the same night (D-20261230-0028-3; round 17's
corrections of its words, K6 and K7; D-20261230-0108-2), written here as
the block nostartpin's (roadmap M8.66):

- **No start PIN.** No machine's start asks for a PIN, and no setting makes
  it ask (decision [0080](0080-physical-access-and-the-pin.md) as amended
  the same day): the machine's vault opens by its TPM, as this record
  seals it, and the machine starts by itself.
- **What is encrypted.** The machine's vault and the volumes, the ZFS
  datasets: a machine's and a server's under the TPM's vault -- the keys
  derived from K, as above -- and a person's under that person's sign-in,
  from Identity or local (roadmap M6.27). The system itself is not
  encrypted: it is public, signed, and checked block by block as it is
  read, and holds nothing an attacker is after.
- **Nothing twice.** Each dataset has exactly one encryption, and no key
  lies over another layer's (REQ-STORAGE-10, REQ-STORAGE-188).
- **The escrow.** K is escrowed at installation to the project's recovery
  key beside the seal on the ESP, and rewritten at the first start after
  that key's rotation (04-escrowrotation, the owner's choice on
  attack-r3-6); a person's key is never escrowed (D-20261225-0846); a new
  mainboard opens the machine's data by `atomos machine recover-vault` or
  the backup.
- **The sessions with the TPM.** Every TPM session that unseals, seals or
  provisions is salted and parameter-encrypted, bound to the storage root
  key recorded at installation, refuses when the key at that handle has
  another Name, and never falls back to an unsalted session
  (D-20261230-0108-2, REQ-VAULT-100; roadmap M8.41). With no PIN, a whole
  stolen machine opens its datasets by the TPM alone, and on a discrete TPM
  the bus between chip and board is the cheap attack; the binding holds a
  passive listener and a substituted key out, not an attacker who resets
  the chip and replays.
- **Against theft atomos claims exactly this.** A disk taken out of its
  machine stays closed to anyone without the project's recovery key, for
  the machine's data, whose key is escrowed on the ESP, or the person's
  recovery code, for that person's data; readable on it stay the signed
  system, with the names and SSH keys of the local persons it carries, the
  names and sizes of the datasets, and the dataset of sealed records. A
  whole stolen machine opens what its TPM opens -- the measured start
  holding out anything changed -- and a person's data stays closed until
  that person signs in; a reset-and-replay attack on a discrete TPM is not
  held out. No other wall is claimed.
- **A session opened at boot.** Where a machine's desktop signs a person
  in at boot, the claim does not hold for that person's data: whoever
  starts the stolen machine finds that person's session open, and such a
  session is a finding on every machine (D-20261230-0028-4; the finding is
  03-lockedsessionend's, from seamsintake K17).

What stands of this record is unchanged: one sealed secret, K; the seal
made once by atomos Setup on every ESP; the keyring's opening of it; the
early key derived from K and kept nowhere.

## Amended 2026-12-31 (ledgergeneration): the TPM's room, and a counter's wear

What a thief who holds the disk, and comes back to it, can bring back
(attack-r35-2; `~/tcc/offload-logs/attack-r35-probe-keyless.log`): on the
image's own OpenZFS 2.4.5, with the pool's key unloaded, an older state
comes back three ways, each with rc 0 -- a raw copy taken at a first visit
and put back at a second; a rollback to a snapshot, one the holder took
without the key among them; and `zpool import -T <txg>`, a rewind of
the whole pool with no snapshot, at least nine transaction groups back on a
pool just exported. What the TPM's counters hold against it: the machine's
device vault and the persons' records are held to anchors of their own
(REQ-VAULT-363; decision 0019 and decision 0316 as amended this day), each
a monotonic counter and the record of its begin, raised as the store is
written; the pools' record gets one index for the machine (04-poolsgeneration,
the coordinator's answer (c) to 03-ledgergeneration). A count written only
when a store changes does not see a rewind within the window since its
last write: a `-T` rewind that stays between two writes brings back no
store the counter has passed.

**The room.** The PC Client Platform TPM Profile (PTP) 1.07 §4.6.4 holds a
TPM to at least 6 NV indices of the type `TPM_NT_COUNTER`, and §4.6.2 to 68
indices and 11026 bytes of NV memory. Every machine that lays atomos's
indices lays all of `NvIndex::ALL`, whatever its kind (the one lay; the
first start's since decision 0094's amendment of 2026-12-31). With this
block, 9 indices, 4 of them counters: `Minimum` (`0x01A70001`, decision
0094), `LedgerAnchor` (`0x01A70003`, the brake's), `PersonsAnchor`
(`0x01A70010`) and `DeviceVaultAnchor` (`0x01A70012`). Under the
coordinator's rulings of 2026-12-31 -- 47-tablefloor's counter goes,
04-olddiskimage is withdrawn, the sites' member is out of `NvIndex::ALL`
and the acceptor's goes with 47-sitecut, 04-poolsgeneration's one list
takes the pool-side stores' lines, this block's two among them at that
block's landing -- the queue's counters are, one by one:

| Counter | Handle | Whose |
| --- | --- | --- |
| `Minimum` | `0x01A70001` | decision 0094 |
| `LedgerAnchor` | `0x01A70003` | the brake's, until 61-machinerecord2 moves it onto the machine's record |
| `RecordAnchor` | `0x01A7000A` | 61-machinerecord |
| `G` | `0x01A7000C` | 00-sealroot's gate |
| `PersonsAnchor` | `0x01A70010` | this block, until 04-poolsgeneration's list takes its line; the handle stays reserved |
| `DeviceVaultAnchor` | `0x01A70012` | this block, the same |
| the one list's | the next handle no block names, after `0x01A70013` | 04-poolsgeneration |
| "Setup starts" | named by no brief yet; or `G`'s own count | 06-setuprescue2 (item 5 of 06-setuprescue) |

So on every machine: 7, 6 once `LedgerAnchor` goes, until
04-poolsgeneration lands with its list, which takes this block's two; then
6, 5 once `LedgerAnchor` goes -- and one
fewer of each where "Setup starts" is `G`'s own count -- against the 6 the
profile guarantees, some of which the platform may hold. A chip that holds
too few refuses the definition of the counter past its room, and the
machine's indices are then not laid: the first start says so and keeps its
mark. Nothing here narrows the sum further; it is the coordinator's to
settle. The records beside the counters, fewer than twenty indices of the
68 in all, hold a few bytes each, far below the profile's memory. Read
on 2026-12-31 with `TPM2_GetCapability` (tpm2-tools' `tpm2_getcap`) on a
build host (atomos-build15): its swtpm 0.7.1 (spec revision 1.64), the TPM
every test machine starts with, holds `TPM_PT_NV_COUNTERS_AVAIL` 25
(`0x19`) with none defined, `TPM_PT_NV_INDEX_MAX` 2048 bytes and
`TPM_PT_NV_BUFFER_MAX` 1024, and leaves `TPM_PT_NV_COUNTERS_MAX` at 0,
which says no limit of its own; the profile names no property for the
free NV memory, and none was read. The hardware scope's one named chip,
the test laptop's Nuvoton NPCT75x (firmware 7.2.3.1, decision 0291), was
read on the laptop by QA on 2027-01-01 at 00:44 with one
`TPM2_GetCapability` without a session, no write (the coordinator's ruling
of 2027-01-01 on this block's decision 6, (b)): its specification revision
1.59; `TPM_PT_NV_COUNTERS_AVAIL` 11, with `TPM_PT_NV_COUNTERS` 5 defined
already -- by whom the reading does not say: the firmware, the other
system on that laptop, or atomos; `TPM_PT_NV_COUNTERS_MAX` 0, no fixed
maximum, the NV pool alone bounding them (Part 2); `TPM_PT_NV_INDEX_MAX`
2048 bytes, `TPM_PT_NV_BUFFER_MAX` 1024, 16 NV indices defined and
`TPM_PT_NV_ORDERLY_COUNT` 255. So that chip has room for 11 counters more
beside what it already holds, against atomos's 6. It is one measured chip,
not a guarantee: the design does not lean on it. The bound is the
profile's 6 counters, and the coordinator's ruling of that night
(acts-next item 9) brings the whole machine to 6 at most; until then a
chip with less room says so, as above.

**The wear.** The profile defines no NV endurance. Its §4.6.2 says, in
its informative comment, that "a TPM specification does not define the
required lifetime, or endurance, of the NV memory" and that the profile
"defines endurance of TPM NV in terms of the minimum amount of data
written to a TPM over its lifetime"; its normative requirements there
(items 1 to 3) then set room alone -- at least 68 NV indices with 11026
bytes of data, 6896 bytes for persistent objects, public keys optional --
and no amount of data written, no count of writes and no lifetime. The
errata 1.1 to the profile change nothing of §4.6.2. The TPM library leaves
the rate to the TPM: it may refuse an NV update with `TPM_RC_NV_RATE`, the
rate "TPM dependent", and says by `TPM_PT_NV_WRITE_RECOVERY` how long until
the next (Part 1, version 185, §34.6); a counter of high update rates is
its orderly, hybrid index (§34.2.4), written to NV at a modulus of its own.
No endurance figure is cited, and none is needed for what is adopted (the
coordinator's ruling of 2027-01-01): a counter is raised as its store is
written -- the device vault as an entry is kept, the persons' records as a
record is made, sealed anew or set aside, twice each change -- a handful of
writes a day. A count raised at each clean stop, which would see a short
rewind, is not adopted: its wear cannot be stated against a figure no
specification gives.

## Open

- The full form held to `atomos-init`'s header check before it replaces the
  staged one. (Gone with the staged form, 2026-12-23.)
- One seal per admitted signer (Q-489, M9.67).
- `atomos machine recover-vault` (M8.24): K from the escrow with the
  recovery key's private half (`Escrow::opened`, built), sealed again --
  only once the K it gives opens the master wrap beside it: nothing
  authenticates the escrow's fingerprint line, so whoever wrote the ESP
  could escrow a K of their own under a fingerprint that matches it. The
  escrow of every key with the backup (M10.16, 47-keyescrow).
- A vault made anew under another master key, refused where an update is
  received and not only at the start (roadmap M20.7), and what a device
  that is revoked has already read (M20.8).
- The minimum version in the sealing policy (M9.19, decision 0078).
- Whether a count at each clean stop can close the short rewind
  (attack-r35-2): no specification gives an NV endurance to reckon it by
  (the wear, above).
- atomos's counters, 7 (6 once `LedgerAnchor` goes) until
  04-poolsgeneration's list takes this block's two, 6 (5) after, against
  the 6 `TPM_NT_COUNTER` indices the PTP guarantees (the room, above).
