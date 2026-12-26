# brake-evidence-without-end

**The velocity brake's evidence is kept without end, as nothing sets the
clock.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The machine takes the versions an administrator pushes, so its velocity
brake keeps a ledger of what each version did on the ESP
([decision 0097](../decisions/0097-the-velocity-brake.md)), and its keeper
takes away every hour what is past the security evidence's period
(`retention.security_evidence`, [decision 0160](../decisions/0160-three-retention-classes.md)).
It takes an entry away only where authenticated time says it is past the
period: the wall clock set by the time service from a source that proved
itself, then and now ([decision 0207](../decisions/0207-the-time-service.md)).
Nothing this machine reaches can set its clock -- no time server it
reaches, and no hypervisor's clock -- so no such time ever comes, and the
ESP keeps every entry of the ledger without end.

## Why it is held

A wall clock nobody authenticated can be set ahead by whoever reaches the
firmware or root, and a keeper that believed it would take away the
evidence an attacker most wants gone. So the keeper keeps it, and says so
at every round without failing its unit. The cost is room on the ESP: about
68 KiB for each tile of 256 entries, an entry for each act a version does
and each epoch, against an ESP of 1 GiB. And the ledger names the administrators who acted for as long as
it is kept, beyond the period the project set for its security evidence.

## What to do

Let the machine reach a time server -- one of the project's machines that
serves time on a network it is on, or the world's over its way out -- or
run it as a virtual machine whose hypervisor's clock it reads. Where it
must stay without one, acknowledge the warning with that reason: its
ledger then stays until somebody empties the ESP.
