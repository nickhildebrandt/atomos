# 0110 -- The Clocks' clock is the kernel's timers, watched on GLib's loop

**Date:** 2026-12-18 · **Status:** superseded in part; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the block's: the port of GNOME
Clocks 51.0, within the owner's decision of 2026-12-18 that the GNOME
desktop is rewritten in Rust); superseded in part by 0125, amended by 0138 ·
**Paragraphs:** §3, §4 · [porting specification](../desktop/ports/clocks.md)
· **Superseded in part by:** [0125](0125-atomos-syscall.md) · **Amended
by:**
[0138](0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

GNOME Clocks reads the time from `GnomeWallClock` (gnome-desktop), which
ticks every minute or second and says when the time or the zone is set; it
counts a timer and the stopwatch with `GLib.Timer` over `CLOCK_MONOTONIC`,
and a running timer polls every 100 ms. Three faults follow (the porting
specification, section 9.1, F7 and F8):

- a countdown or a stopwatch stops while the machine sleeps: the monotonic
  clock does not count suspend (upstream issues #283, #394);
- a timer wakes the session ten times a second, its window shown or not
  (#245; rulebook R22.5);
- `GnomeWallClock` is gnome-desktop's, a C library the atomos Desktop does
  not carry; the rulebook asks the same of the shell's clock without it: a
  `timerfd` with `TFD_TIMER_CANCEL_ON_SET` (R21.1).

The clock must still be one object a test replaces with a fixed one, so
that every reference picture shows the same time.

## Decision

**The system's clock is two kinds of the kernel's timers, each watched on
GLib's main loop as a file descriptor through `glib-unix` 0.22.8, the
descriptors made and set through `rustix` (its `time` feature):**

1. **The wall clock's tick** is one `timerfd` on `CLOCK_REALTIME`, set
   absolute (`TFD_TIMER_ABSTIME`) to the next whole minute -- the next
   whole second while a page shows seconds -- with
   `TFD_TIMER_CANCEL_ON_SET`: a change of the time wakes it at once
   (`ECANCELED`), as R21.1 asks of the top bar. It is set again after every
   tick, from the time read then, so it does not drift.
2. **A deadline** -- a timer's end, the next change of the countdown a row
   shows -- is a `timerfd` of its own on
   `CLOCK_BOOTTIME`, which counts suspend: a timer due during sleep fires on
   resume (F7). Each is one wake-up; nothing polls (F8). A deadline is a
   value, `clock::Schedule`; dropped, its source is ended (R12.3). An
   alarm needs none: it rings on the minute's tick, its time a wall-clock
   one.
3. **The zone** is read once before the first frame, and again, off the
   main thread, whenever `/etc/localtime` changes, watched by a
   `GFileMonitor`; a zone that changed is said to every face (F6).
4. **`glib-unix`'s `unix_fd_add_local`** watches each descriptor: the
   `g_unix_fd_add` of the C API, the only way GLib's loop watches a
   descriptor. Its default features stay on: 0.22.8 does not build without
   `futures`. A source that ended is not removed again: it is found by its
   identifier first (`MainContext::find_source_by_id`).
5. **A fixed clock** stands at a given instant and time since boot until a
   test moves it; its deadlines are met in order as it moves, without a
   timer. Faces see one `Clock` type either way.

Refused:

- **`glib::timeout_add_seconds`**: monotonic, so it neither counts sleep
  nor sees the time set, and it drifts from the minute's edge.
- **A tick every second, compared with the last**: wakes the session 86,400
  times a day for 1,440 changes (R22.5).
- **`nix`**: the workspace already reads the kernel through `rustix` (§3).

## Consequences

- The faces never read the time themselves: they ask the `Clock`, which the
  window tests replace with a fixed one; the system's clock has tests of its
  own in the window harness (it ticks, meets a deadline, refuses a timer
  the kernel refuses, rereads the zone).
- A Linux-only program: `timerfd` and `CLOCK_BOOTTIME` are Linux's. atomos
  is Linux only.
