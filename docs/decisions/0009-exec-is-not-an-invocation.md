# 0009 — `execv` in PID 1 is a handover, not an invocation

**Date:** 2026-09-23 · **Status:** superseded in part; accepted, confirmed by the owner
([Q-027](../QUESTIONS.md), recorded 2026-12-25 on the review of M0.129);
superseded in part by 0125; taken while the document was silent · **Paragraphs:** §3, §15; master prompt
section 17 · **Superseded in part by:** [0125](0125-atomos-syscall.md)

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51):
> atomos-init's own syscall module is gone; the `execv` this record grants
> is made through `atomos-syscall`, whose `raw` module holds every `unsafe`
> of the kernel's interface, PID 1's included, and atomos-init now forbids
> `unsafe` (Q-004). The reasoning -- a handover, not an invocation -- stands.

## Context

§3's second half is absolute: *invoking an external command is forbidden on
every build path.* The `contract` stage enforces it by refusing
`process::Command`, `posix_spawn`, and the `exec` family anywhere outside test
code.

`atomos-init` cannot be written under that check. Its last act is `execv` on
`/sbin/init` — the master prompt names it, among `finit_module`, `mount`,
`MS_MOVE`, `chroot` and `exec`, as one of the five calls PID 1 makes.

## Decision

**The check treats `execv` inside the allowlisted syscall module as a
handover rather than an invocation**, and keeps every other ban there.

The distinction is not a convenience. §3's concern is stated in its own terms:
a build that "depends on another program being installed" fails differently on
different machines, and an operator cannot see why. None of that is present
here:

| §3's concern | The handover |
| --- | --- |
| A build depends on a program being installed | This is not a build. It is PID 1 on a machine the build already produced |
| The program comes from the operator's `PATH` | `execv`, not `execvp`. An absolute path, from a list this project writes |
| A child process runs with our privileges | No child. This process *becomes* the next one |
| Behaviour varies with what is installed | The only candidates are inside an image we packed |

## Scope

Exactly one file: the one in `UNSAFE_ALLOWLIST`, which today is
`crates/atomos-init/src/sys.rs`. Adding a file to that list is a visible diff
in `ci/run-all.sh`, which is the point (§15).

`process::Command`, `process::Child` and `posix_spawn` remain forbidden there,
and this was checked by writing one and watching the stage fail.

## Alternatives

| Alternative | Why not |
| --- | --- |
| A fourth entry in §15's exception list | That list is the owner's. §15 is explicit: *an exception you grant yourself is a rule violation.* So this is written as a decision taken where the paragraph did not reach, and logged for confirmation |
| Do not hand over; have PID 1 stay and supervise | That is a different operating system. systemd is the init; ours brings the machine to the point where it can start |
| Re-exec through a wrapper the check does not recognise | Defeating a check rather than changing it, which §16 forbids in as many words |

## Consequences

- The check now distinguishes the two patterns, and says so where it is
  defined.
- If the owner overturns this, `atomos-init` needs §15 to name a fifth
  exception instead; nothing else changes.
