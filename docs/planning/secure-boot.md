# Secure Boot — how it is built

> **Changed 2026-12-13** (Q-405, [decision 0063](../decisions/0063-one-machine-type.md)): Secure Boot always.
> Every project has its keys and no path boots without them: no unsigned
> build (Q-164 superseded), no plain OVMF in `atomos test`, and a machine
> whose firmware takes no key of the operator's is not supported rather
> than started with Secure Boot off (roadmap M20.5, M0.47). **Built**:
> `atomos init` makes the machine's db key and certificate, and a build
> whose keys directory holds none is refused before anything is built. The
> system's root is now held by dm-verity under the signed command line
> (decision 0061).

What the owner decided (Q-137, Q-323): the operator's own keys alone, on every
machine and every medium, with Microsoft's beside them so that Windows and
option ROMs still start -- no shim and no machine owner key (Q-323 supersedes
Q-137's shim and MOK); and no dm-verity, since the signed UKI carries the root
filesystem. A machine whose firmware takes no key from a file starts atomos
only with Secure Boot off.
How the keys are made: with OpenSSL (Q-163) -- the db key by `atomos init`
(Q-405); PK and KEK with the enrolment (M8.5).

## The order it is built in

1. **The signature** — built. The build signs the UKI, last and whole, with the
   db key in the keys directory (`secure-boot-db.key`, `secure-boot-db.crt`):
   Authenticode as firmware checks it — the PE's hash over the ranges the
   format names, wrapped in `SpcIndirectDataContent`, signed with RSA and
   SHA-256 as PKCS #7 — in `atomos-image` (the ranges, the certificate table)
   and `atomos-engine` (the signature, [decision 0037](../decisions/0037-authenticode.md)).
   No signing time, so that the same image signed twice is the same bytes
   (§13). Held to `sbverify`, and in QEMU to Debian's OVMF with Secure Boot
   enforced and the test's own db key enrolled by atomos's writer of its
   variables ([decision 0062](../decisions/0062-an-ovmf-variable-store-of-our-own.md)):
   the signed image boots — the kernel
   finds Secure Boot on — and the same UKI with one byte of its root
   filesystem changed is refused ("Access Denied").
2. **The keys** — `atomos keys secure-boot`, PK, KEK and db into the keys
   directory (decision 0013): how they are made is Q-163.
3. **systemd-boot**, signed with the UKIs, when the ESP holds more than one
   version (Q-138) and boot counting picks between them.
4. **Enrolment**, by the installer on a machine in setup mode: PK, KEK and db,
   with Microsoft's KEK and db beside them by default.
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
