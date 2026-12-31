# Secure Boot — how it is built

> **Changed 2026-12-13** (Q-405, [decision 0063](../decisions/0063-one-machine-type.md)): Secure Boot always.
> Every project has its keys and no path boots without them: no unsigned
> build (Q-164 superseded), no plain OVMF in `atomos test`, and a machine
> whose firmware takes no key of the operator's is not supported rather
> than started with Secure Boot off (roadmap M20.5, M0.47). **Built**:
> `atomos init` makes the project's db key and certificate (since M8.52 in
> the project's keys directory, one for all its machines), and a build
> whose project holds none is refused before anything is built. The
> system's root is now held by dm-verity under the signed command line
> (decision 0061).

What the owner decided (Q-137, Q-323): the operator's own keys alone, on every
machine and every medium, with Microsoft's beside them so that Windows and
option ROMs still start -- no shim and no machine owner key (Q-323 supersedes
Q-137's shim and MOK). The root filesystem is not in the UKI: it lies on its
slot, held by dm-verity to the root hash on the signed UKI's command line, so
the signature covers every block of the system through that hash
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md);
Q-137's "no dm-verity, since the signature covers the root filesystem"
went with Q-403, when the root filesystem left the UKI). A machine whose
firmware takes no key of the operator's is not supported, rather than started
with Secure Boot off (Q-405,
[decision 0063](../decisions/0063-one-machine-type.md)).
How the keys are made: with OpenSSL (Q-163) -- the db key by `atomos init`
(Q-405); PK and KEK with the enrolment (M8.5).

## The order it is built in

1. **The signature** — built. The build signs the UKI, last and whole, with the
   db key in the project's keys directory (`secure-boot-db.key`, `secure-boot-db.crt`):
   Authenticode as firmware checks it — the PE's hash over the ranges the
   format names, wrapped in `SpcIndirectDataContent`, signed with RSA and
   SHA-256 as PKCS #7 — in `atomos-image` (the ranges, the certificate table)
   and `atomos-engine` (the signature, [decision 0037](../decisions/0037-authenticode.md)).
   No signing time, so that the same image signed twice is the same bytes
   (§13). Held to `sbverify`, and in QEMU to Debian's OVMF with Secure Boot
   enforced and the test's own db key enrolled by atomos's writer of its
   variables ([decision 0062](../decisions/0062-an-ovmf-variable-store-of-our-own.md)):
   the signed image boots — the kernel
   finds Secure Boot on — and the same UKI with one byte of its initramfs
   changed is refused ("Access Denied"). The system on its slot is held by
   the root hash that signature covers: a flipped bit is repaired by its
   parity and the machine starts, a system spoiled past its parity is
   refused and the machine says so (`atomos-cli`'s QEMU tests
   `a_flipped_bit_in_the_system_is_repaired_by_its_parity_and_the_machine_starts`
   and `a_system_spoiled_past_its_parity_is_refused_and_the_machine_says_so`).
2. **The keys** — built 2026-12-29 as key sets (roadmap M4.26 part 1,
   crypto-policy section 3.6; [below](#key-sets)). PK, KEK and db are three
   keys apart, each with a certificate of its own, all of one size, the
   set's: `rsa-4096` by default, `rsa-3072` or `rsa-2048` for a machine
   whose enrolment record names it. PK's and KEK's private halves are in the
   project's vault, the db key and the three certificates in the machine's
   keys directory, the record beside them. Enrolment on a real machine is
   part 2 (block bootkeysets).
3. **systemd-boot**, signed with the UKIs, when the ESP holds more than one
   version (an update, decision 0061) and boot counting picks between them.
4. **Enrolment**, by the installer on a machine in setup mode: PK, KEK and db,
   with Microsoft's KEK and db beside them by default. **Changed 2026-12-22
   ~22:54** (the owner, Q-323 as changed; decided, not built, block
   bootkeysets): foreign boot media are blocked wherever Microsoft's
   third-party UEFI CA is gone -- `db` composed from what the machine has, its
   option ROMs enrolled by their own Authenticode hashes from the TPM event
   log, the CA only where no hash can be had or a declared second system
   needs it.
5. **The certificate on every medium** (Q-323): the db certificate on each
   ESP atomos writes, beside the UKI -- `.cer` (DER) and `.crt` (PEM) and a
   short text on enrolling it -- so that a machine not in setup mode, an
   installer stick among them, is given our key through
   its firmware's own key management before its first start, and Secure Boot
   is never switched off. On Windows with BitLocker a changed db asks once
   for the recovery key, which the text says.

## What a signed machine changes

Less than it might: every image already starts its kernel locked down —
`lockdown=integrity module.sig_enforce=1` on its command line, loading only
modules Debian signed — and claims it (`hardening:modules/signed_only`,
`hardening:modules/lockdown`). What Secure Boot adds is that the command line
itself is part of the signed UKI, so nobody at the firmware's boot menu can
take those away; the signed acceptance image answers every claim it makes.

## Key sets

Built 2026-12-29 (roadmap M4.26 part 1; crypto-policy section 3.6;
D-20261225-0925). A project has at most one key set of each size, and each
machine is enrolled with one of them and signed by it alone: every UKI and
every systemd-boot carries exactly one Authenticode signature, by its
machine's set's db key, and every module a build signs (`zfs.ko` among them)
is signed by the same key.

| Set | Made | Warns at every build |
| --- | --- | --- |
| `rsa-4096` | by `atomos init`, the default for every machine without a record | -- |
| `rsa-3072` | on first use, by `atomos key create secure-boot --set rsa-3072 --firmware <firmware>` | `secure-boot-rsa-3072`, naming the firmware |
| `rsa-2048` | on first use, by `atomos key create secure-boot --set rsa-2048 --firmware <firmware>`, for a machine whose firmware takes neither 4096 nor 3072 | `secure-boot-rsa-2048`, naming the firmware |

- **The size is the set's.** Its three keys are made by their kinds of the
  register (`secure-boot-platform`, `secure-boot-key-exchange`,
  `secure-boot-db`), of the set's size and of no other; RSA-2048 is a key
  of the Secure Boot purpose alone (D-20261225-0925).
- **The certificates** are the Secure Boot signer's profile (decision 0346):
  self-signed leaves, valid with no expiry (RFC 5280's latest time), each
  subject naming the project, the set and the role: `atomos office
  rsa-4096 PK`.
- **Homes** (Q-489 as amended by R-23; M4.58): PK's and KEK's private halves
  each in a compartment of its own in the project vault,
  `signing/secure_boot_rsa_4096_pk` and `signing/secure_boot_rsa_4096_kek`
  for `rsa-4096`, and so on per set, never in a keys directory; the db key where the build signs, the machine's keys
  directory, until L2 holds on real firmware; the certificates, public,
  beside it (`secure-boot-pk.crt`, `secure-boot-kek.crt`,
  `secure-boot-db.crt`).
- **The enrolment record**, `secure-boot-enrolment.yaml` in the machine's
  keys directory, is a fact, not a choice, so it is never in the machine's
  file: it names the set (`set: rsa-3072`) and, for a weaker set, the
  firmware that wanted it (`firmware: ...`). A machine without one is built
  with `rsa-4096`, and its first build writes it. A db key of another size
  than the record's set is refused, naming crypto-policy section 3.6: an
  RSA-2048 db key made before is refused, never kept (decision 0082).

### The evidence behind the sizes (D-20261225-0925, R1)

- **The UEFI specification** (2.10, section 32) obliges firmware to verify
  RSA-2048 alone: its fixed-size key type is `EFI_CERT_RSA2048`, and an X.509
  entry of db states no size. A larger key is therefore a hope on unknown
  hardware, not a guarantee.
- **Microsoft's own chain is RSA-2048**: Microsoft Corporation UEFI CA 2011
  and Microsoft UEFI CA 2023 (read from the fixtures under
  `crates/atomos-cli/tests/fixtures/ubuntu/`, both "Public-Key: (2048
  bit)"), and on the test laptop "Microsoft KEK 2K CA 2023" and HP's own
  "HP UEFI Secure Boot PK 2017" (RSA-2048; the laptop's variables read
  2026-12-29, securebootday's report). Every firmware therefore verifies
  RSA-2048, since Windows starts by it.
- **What shipped firmware takes beyond 2048**: edk2 verifies RSA-3072 and
  RSA-4096 (OVMF in every `atomos test` of a 4096 set; securebootday's lab
  run 5 for 3072); the test laptop has started its RSA-3072-signed images
  with Secure Boot off only, and its firmware's answer is stage 3's (below);
  one HP user's RSA-4096 PK, KEK and db are reported to have worked, model
  unknown; no public report confirms a firmware refusing 4096.
- **What it means for unknown hardware**: the default stays `rsa-4096`, the
  strongest that is known to work wherever it was tried; a machine that does
  not start its signed image is recorded with the next weaker set and warns
  at every build, so the weakening is per machine, visible and never assumed.

### Stage 3: the laptop's firmware and the key sets

Run by QA on the test laptop (HP EliteBook 650 G10), on the Secure Boot day
the owner names (D-20261229-1348-9: the evening of 2027-01-01), within its
procedure (`securebootday`): the firmware in setup mode needs the owner at
its menu; QA restores the factory keys afterwards, as that procedure says.

1. Build the laptop's project on the tree under test. Its keys hold an
   RSA-3072 db key made by hand before the sets, without PK's and KEK's
   certificates, which a build refuses (decision 0082): move the set's
   files there -- `secure-boot-db.key` and `secure-boot-db.crt` -- out of
   the laptop's keys and make the default set, `atomos key create
   secure-boot --machine laptop` (`rsa-4096`, its PK and KEK into the
   project's vault), which records the laptop as `rsa-4096`; the build
   warns nothing.
2. Enrol the laptop's `rsa-4096` set -- PK, KEK and db certificates -- in
   setup mode, Microsoft's KEK and db beside them as the day's procedure
   enrols them.
3. Start a UKI signed by the laptop's `rsa-4096` db key: it starts, and
   `bootctl status` says Secure Boot enabled (user mode). Record the
   firmware's version and the result. Where it starts, the laptop stays
   recorded `rsa-4096` and step 5 is not run.
4. Breaker: the same firmware, a UKI signed by the db key of another set --
   an `rsa-3072` set made for a second machine of the project, whose db
   certificate the firmware does not hold: refused (the firmware moves to
   the next entry).
5. Where step 3 fails: move the laptop's four set files --
   `secure-boot-db.key`, `secure-boot-db.crt`, `secure-boot-pk.crt`,
   `secure-boot-kek.crt` -- out of its keys, keeping its enrolment record,
   and make the next weaker set with `atomos key create secure-boot
   --machine laptop --set rsa-3072 --firmware "HP V75 Ver. 01.13.02"` (the
   firmware as its menu says it), which records the laptop as `rsa-3072`.
   Enrol that set in setup mode as in step 2, start its UKI as in step 3,
   and check that the build warns `secure-boot-rsa-3072`, naming the
   firmware. Where that fails too, the same with `rsa-2048`.
6. The laptop's record is then the set its firmware started, and no other
   (section 3.6: a recorded fact): `secure-boot-enrolment.yaml` in its keys
   says it, and the build's warning follows from it. The result decides
   nothing for other firmware: write the firmware's version, the set that
   started and each set refused into the roadmap row M4.26.
