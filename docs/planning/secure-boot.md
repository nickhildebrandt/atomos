# Secure Boot — how it is built

What the owner decided (Q-137): the operator's own keys where the firmware lets
them in, with Microsoft's beside them so that option ROMs still load; Debian's
shim and a machine owner key where it does not, the installer deciding per
machine; and no dm-verity, since the signed UKI carries the root filesystem.
Asked and not yet answered: how the keys are made (Q-163), and what a build
without them does (Q-164, built as its a).

## The order it is built in

1. **The signature** — built. The build signs the UKI, last and whole, with the
   db key in the keys directory (`secure-boot-db.key`, `secure-boot-db.crt`):
   Authenticode as firmware checks it — the PE's hash over the ranges the
   format names, wrapped in `SpcIndirectDataContent`, signed with RSA and
   SHA-256 as PKCS #7 — in `atomos-image` (the ranges, the certificate table)
   and `atomos-engine` (the signature, [decision 0037](../decisions/0037-authenticode.md)).
   No signing time, so that the same image signed twice is the same bytes
   (§13). Held to `sbverify`, and in QEMU to Debian's OVMF with Secure Boot
   enforced and its snakeoil key enrolled: the signed image boots — the kernel
   finds Secure Boot on — and the same UKI with one byte of its root
   filesystem changed is refused ("Access Denied").
2. **The keys** — `atomos keys secure-boot`, PK, KEK and db into the keys
   directory (decision 0013): how they are made is Q-163.
3. **systemd-boot**, signed with the UKIs, when the ESP holds more than one
   version (Q-138) and boot counting picks between them.
4. **Enrolment**, by the installer on a machine in setup mode: PK, KEK and db,
   with Microsoft's KEK and db beside them by default — and, where the
   firmware does not let the operator's keys in, Debian's shim and a MOK.

## What a signed machine changes

Less than it might: every image already starts its kernel locked down —
`lockdown=integrity module.sig_enforce=1` on its command line, loading only
modules Debian signed — and claims it (`hardening:modules/signed_only`,
`hardening:modules/lockdown`). What Secure Boot adds is that the command line
itself is part of the signed UKI, so nobody at the firmware's boot menu can
take those away; the signed acceptance image answers every claim it makes.
