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
2. **The keys** — `atomos keys secure-boot`, PK, KEK and db into the keys
   directory (decision 0013): how they are made is Q-163.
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
