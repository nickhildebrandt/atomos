# 0258 -- The vault sealed to the TPM at installation

**Date:** 2026-12-22 · **Status:** accepted 2026-12-22, by the builder, as
the implementation of roadmap M8.4 under Q-405 and Q-484, in the scope the
coordinator confirmed the same day (the owner, by voice, ~10:20: "you always
need that, take care of it"); the staged credential's producer is atomos
Setup (M8.24); amended 2026-12-22 by the coordinator's decisions on its
review -- the staged form refused once the TPM keeps the mark of the full
one and replaced on every ESP of the boot set, the build held and `atomos
install` refusing the machine until Setup is built, M8.2 and M8.4 amended
for the early key; **superseded in part 2026-12-23** (Nick, voice, 02:42,
D-20261223-0242): the installer seals the vault once and finally, so the
two steps below are interim until setupseals (roadmap M8.30), see "Why
Setup cannot close it"; **amended 2026-12-24** (secondvault; Q-489, roadmap
M4.58): the machine vault's passphrase is kept in the project vault's
compartment of the machine, `machines/<machine>`, with the vault itself,
and nowhere else · **Paragraphs:** §4, §12, §13 · **Builds on:** decisions
[0065](0065-the-signed-pcr-policy.md) (the signed PCR policy),
[0098](0098-versions-pushed-without-a-management-server.md) (versions pushed
without a Management Server), [0057](0057-the-administrators-trust-model.md)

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
recovery passphrase, a PIN. The format this record builds -- the 64-hex
passphrase sealed, and Argon2id on it twice a start (the vault and the early
key) -- is interim: one sealed secret, as K is, but Argon2id on a random
secret buys nothing and costs the boot path its time. Roadmap row M20.4
replaces it before any release: what is sealed changes from the passphrase
to K, so every machine sealed before it is sealed again (no compatibility
before 1.0); the places, the two forms, the units and the mark below stay as
they are.

### Two forms on the ESP, one place

The ESP keeps the sealed passphrase at `EFI/atomos/vault/vault.tpm`
(running machine: `/efi/EFI/atomos/vault/vault.tpm`), a `systemd-creds`
credential named `atomos-vault`, in one of two forms:

| Form | Sealed by | Bound to | Lives |
|---|---|---|---|
| **staged** | atomos Setup, at installation, on every ESP of the boot set | the image's signed policy for PCR 11, and PCR 7 by value | opened at the first start alone: replaced then on the ESP the machine started from, at the next start on every other ESP of the boot set, and never opened again once the TPM keeps the mark of the full form |
| **full** | the machine itself, at its first start | the image's signed policy for PCR 11, and PCR 7 and PCR 12 by value (decision 0065) | from then on; never sealed again at an update |

### The staged credential: an interface of its own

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
`vault:sealed_moment_closed` hold it on every image the TPM opens.

`tpm` is allowed on every target, a virtual machine's through its virtual
TPM (Q-405).

### `atomos test` stands in for Setup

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
  else is the first thing the block setupseals (roadmap M8.30) proves. The
  staged form, the re-seal at the first start and the TPM mark are
  interim until setupseals seals once from Setup and removes them.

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
  Setup stages the seal, and `atomos install`, `atomos install --beside`
  and `atomos installer write` of a medium refuse it before they build or
  write anything: a machine that stops at every start is never installed
  on a computer, by construction. A virtual machine's disk is held by the
  warning alone -- the acceptance tests write each with `atomos installer
  write` and boot it with the stand-in for Setup. Both go when Setup
  lands.
- A machine with SSH and a pool keeps its host key in the vault (Q-128) on
  every way now, so a machine the TPM opens that sealed its host key to the
  TPM gets one new host key once (no compatibility before 1.0).
- A firmware update that changes the Secure Boot state (PCR 7) leaves the
  full form shut: the machine stops until M7.34's degraded mode (Q-499)
  keeps it running without secrets, and is recovered through Setup.
- The passphrase the TPM opened is read once: the keyring takes it away from
  `/run/atomos-vault` as it opens the vault, so the keyring started again by
  hand finds nothing and the machine stops, where a passphrase way asks
  again. The keyring holds the vault for the machine's whole run; a restart
  is a reboot.
- The passphrase left for the re-seal is removed by the sealing unit however
  it ends, the unit wanting rather than requiring its directory and every
  path of its sandbox optional, so that nothing before its start skips the
  removal; on a start that never reaches `multi-user.target` it stays in
  `/run`, in memory and root's alone, until the machine stops.

## Open

- The full form held to `atomos-init`'s header check before it replaces the
  staged one.
- The PIN where `physical_access` is `open` (Q-585, M8.21): the vault sealed
  by a sealing object of atomos's own with PolicyAuthValue, which
  `systemd-creds` cannot do.
- One seal per admitted signer (Q-489, M9.67).
- The escrow and `atomos machine recover-vault` (M10.16, M8.24).
- The minimum version in the sealing policy (M9.19, decision 0078).
