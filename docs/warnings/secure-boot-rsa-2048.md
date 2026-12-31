# secure-boot-rsa-2048

**The machine is signed by the project's RSA-2048 Secure Boot key set.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when the machine's enrolment record
names a stronger set again; no configuration decides it.

## What it says

The machine's enrolment record, `secure-boot-enrolment.yaml` in its keys
directory, names the set `rsa-2048` and the firmware that wanted it, and
every image of the machine is signed by that set's db key
([key sets](../planning/secure-boot.md#key-sets)). Said by every build of
the machine, once, naming the firmware.

## Why it warns

RSA-2048 is 112 bits of security (NIST SP 800-57 Part 1), below the 3000
bits BSI TR-02102-1 asks of RSA, and deprecated by NIST IR 8547 after 2030. The owner allowed it for Secure Boot
alone (D-20261225-0925), for a machine whose firmware starts an image signed
by neither the `rsa-4096` nor the `rsa-3072` set: UEFI obliges firmware to
verify RSA-2048 and no larger key, and Microsoft's own keys are RSA-2048.
The key register makes a Secure Boot key of RSA-2048 only as a member of
that set, and no key of another purpose by it; the PCR policy key's
RSA-2048 is an exception of its own (EX-3b), until 04-pcrkeyecdsa.

## What to do

Nothing, where the firmware named refuses both stronger sets. Where a
firmware update lets it take one, enrol that set's PK, KEK and db
certificates on the machine and record it in a keys directory that holds
no other set: `atomos key create secure-boot --machine <machine>` for
`rsa-4096`, or `atomos key create secure-boot --machine <machine> --set
rsa-3072 --firmware "<vendor model version>"`.
