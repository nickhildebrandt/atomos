# secure-boot-rsa-3072

**The machine is signed by the project's RSA-3072 Secure Boot key set.** ·
Category: security · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged. It goes when the machine's enrolment record
names the `rsa-4096` set again; no configuration decides it.

## What it says

The machine's enrolment record, `secure-boot-enrolment.yaml` in its keys
directory, names the set `rsa-3072` and the firmware that wanted it, and
every image of the machine is signed by that set's db key
([key sets](../planning/secure-boot.md#key-sets)). Said by every build of
the machine, once, naming the firmware.

## Why it warns

atomos's Secure Boot keys are RSA-4096, the strongest size firmware is known
to verify. A machine whose firmware does not start an image signed by the
`rsa-4096` set is recorded with the `rsa-3072` set instead, which is weaker:
128 bits of security (NIST SP 800-57 Part 1), where RSA-4096 gives more,
and still above the 3000 bits BSI TR-02102-1 asks of RSA. The weakening is the machine's alone -- every other machine of the
project keeps its set -- but it lasts as long as the record says it.

## What to do

Nothing, where the firmware named refuses RSA-4096. Where a firmware update
lets it take RSA-4096, enrol the `rsa-4096` set's PK, KEK and db
certificates on the machine, and record the set: `atomos key create
secure-boot --machine <machine>` in a keys directory that holds no other
set.
