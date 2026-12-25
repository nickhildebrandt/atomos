# 0354 -- systemd-oomd: one rule on every device, and a protected list

**Date:** 2026-12-24 · **Status:** accepted, the owner's decision by voice
(Nick, 2026-12-23 08:52, D-20261223-0852, replacing the oomd clause of the
owner's 08:28 rule, that oomd never ends a service; D-20261223-0828 itself
stands); oomd itself off until it
is measured on the laptop · **Paragraphs:** §12, §13 · roadmap M24.78 ·
**Builds on:** [0318](0318-one-build-for-every-image.md) (one build for
every image), the owner's rule of 2026-12-23 08:28 (D-20261223-0828: no
server or desktop distinction)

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
