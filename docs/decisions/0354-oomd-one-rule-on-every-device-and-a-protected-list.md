# 0354 -- systemd-oomd: one rule on every device, and a protected list

**Date:** 2026-12-24 · **Status:** superseded in part; accepted, the
owner's decision by voice (Nick, 2026-12-23 08:52, D-20261223-0852,
replacing the oomd clause of the owner's 08:28 rule, that oomd never ends a
service; D-20261223-0828 itself stands); superseded in part 2026-12-31 by
0464, which follows the owner's D-20261231-1857-7: nothing is ended for its
use of memory alone, and oomd is never built (the coordinator's ruling
D-20261231-2117-2) · **Superseded in part by:**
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
