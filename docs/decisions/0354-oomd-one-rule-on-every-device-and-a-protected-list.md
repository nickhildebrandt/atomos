# 0354 -- systemd-oomd: one rule on every device, and a protected list

**Date:** 2026-12-24 · **Status:** superseded in part; accepted, the
owner's decision by voice (Nick, 2026-12-23 08:52, D-20261223-0852,
replacing the oomd clause of the owner's 08:28 rule, that oomd never ends a
service; D-20261223-0828 itself stands); superseded in part 2026-12-31 by
0464, which follows the owner's D-20261231-1857-7: nothing is ended for its
use of memory alone, and oomd is never built (the coordinator's ruling
D-20261231-2117-2) · **Amended 2026-12-30** (block oomprotected,
roadmap M4.316; the coordinator's D-R8-1 (a) on speed-r8's finding: "0354
says it already, sshd, the vault are never ended"): the protected list is
laid for the kernel's own out-of-memory killer now -- see "Amendment of
2026-12-30" · **Superseded in part by:**
[0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md)
(item 1, oomd ending whatever uses the memory up; item 2's form,
`ManagedOOMPreference=omit`, its purpose kept as 0464 item 5's `-1000`
subset; item 4's second bound, oomd, now the memory steward's hold; item 5,
oomd off until measured, now never built) ·
**Paragraphs:** §12, §13 · roadmap M24.78 · **Builds on:**
[0318](0318-one-build-for-every-image.md) (one build for every image), the
owner's rule of 2026-12-23 08:28 (D-20261223-0828: no server or desktop
distinction)

> **Superseded in part 2026-12-31** by [decision
> 0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md):
> items 1, 2's form, 4's second bound and 5 no longer hold. Item 3 (an
> ended service starts again by its own rule, every end reported) and item
> 4's first bound (each service's own bound first) stand; its second bound,
> oomd, is the memory steward's hold (0464 step 2.6); and item 2's purpose
> -- the services without which the machine or the way to it is lost --
> stands as the kernel's `-1000` subset of 0464 item 5.

## Context

systemd-oomd ends a unit whose memory pressure or swap use stays above a
limit, before the kernel's own out-of-memory killer would. GNOME's desktops
run it so that a runaway application is ended before the machine stalls.
atomos builds systemd itself (M24.78), and the build switch `oomd` decides
whether it exists at all. Whether a device is a server or a desktop cannot
be known (D-20261223-0828), so the rule cannot depend on it.

## Decision

1. **One rule on every device.** oomd may end whatever uses the memory up,
   a service included -- an attacker may be using memory up through one.
2. **A protected list it never ends**, written once, each entry
   `ManagedOOMPreference=omit`: the services without which the machine or
   the way to it is lost -- PID 1's helpers, journald, logind, the network,
   sshd, the vault, storage, the update, the session's compositor. The list
   is derived from what a service is for, never from a kind of machine. A
   project may add a service of its own; every addition is told in the risk
   analysis.
3. **An ended service starts again by its own rule**, with a growing pause,
   and every end is reported with the unit's name and its memory.
4. **Each service keeps a memory limit of its own** as the first bound;
   oomd is the second.
5. **Until it is measured, oomd is not built:** the systemd recipe sets
   `-Doomd=false` with this decision as its reason. Its measurement on the
   test laptop (the performance-and-power rule) comes apart; the recipe's
   switch, the protected list and its claims land together after it.

## Consequences

- Nothing of oomd is in an image before the measurement; the kernel's
  killer and each unit's limit bound memory meanwhile.
- The protected list is configuration of the units' description (one
  description per program, D-20261223-0720), never a second list beside it.

## Amendment of 2026-12-30: the kernel's killer keeps the list too

speed-r8 took a pooled server's memory away with its hypervisor's
balloon, and the kernel's out-of-memory killer -- which acts before oomd
and without it, and weighs a process by its size and its `oom_score_adj`
alone -- ended the vault's keyring and the SSH host key's agent: the
keyring is never started again (Q-499), the agent cannot start without it
(Q-128), and `ssh.service` refused every login for the rest of the boot.
"Never ended" holds for the kernel as for oomd (the coordinator's D-R8-1
(a)): the list of item 2, by purpose, is one table
(`atomos_config::memory::protected`; the table with each unit's children
in [the catalogue of exhaustion attacks](../boot/exhaustion-attacks.md#the-protected-list)),
and each of its services' processes weighs -1000, which the kernel never
picks -- or -999, the least it still takes, where the unit bounds its
memory itself (`MemoryMax=`), so that its own bound still ends it (the
coordinator's ruling of 2026-12-31 on the block's review) -- in the
unit's description where atomos writes the unit, in a
drop-in where a package ships it. It is no interim form: the weights stay
once oomd lands, which adds `ManagedOOMPreference=omit` to the same list
(item 5). sshd's unit itself stays at any process's weight: sshd takes
its listener out of reach and hands each connection the weight it
started with, so that a person's shell stays the killer's to take, and
the unit runs on where one connection's process was ended
(`OOMPolicy=continue`). The session's compositor is not weighed so yet:
the coordinator's ruling of 2026-12-24 keeps it at 0, below a person's
apps, and whether the kernel's weight follows this list there is asked
(oomprotected's report). The system bus, out of reach too, keeps for
others only what its limits let it (the coordinator's ruling of
2026-12-31 on the block's review, item 2 (a)): atomos's
`/etc/dbus-1/system.d/atomos-limits.conf` bounds a connection's queue,
what is read from it and a message at 1 MiB each, an account's
connections at 96 and all of them at 192, so that a connection holds at
most 4 MiB of the bus and an account 384 MiB, each share ending with
its process, which the killer may take (the figures and why in the
table). Held by the claims `memory:protected/<unit>`,
`memory:bus_bounded`, `ssh:connection_weighed`,
`ssh:outlives_a_killed_connection` and the catalogue's
`exhaustion:out_of_memory`.
