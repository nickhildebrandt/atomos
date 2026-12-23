# 0231 — The lock screen gets no selection, and the clipboard is kept

**Date:** 2026-12-21 · **Status:** superseded; accepted before (the
coordinator, 2026-12-21, on lock1's review; the owner is told in the
morning list) · **Superseded by:**
[0303](0303-the-selections-are-emptied-when-the-session-locks.md) (the owner,
voice, 2026-12-22 about 09:00)

> **Superseded.** The owner holds R22.36 literally: the clipboard and the
> primary selection are emptied when the session locks, as gnome-shell
> does ([decision 0303](0303-the-selections-are-emptied-when-the-session-locks.md)).
> That the lock screen is offered no selection holds on, by construction:
> while locked there is none.

## Context

Rules R22.36 asks for "an empty clipboard" while the screen is locked, and
roadmap M22.11 for "the clipboard clears". gnome-shell does this literally:
its `lock()` (`js/ui/screenShield.js`) sets the clipboard and the primary
selection to the empty text, so that nothing can be pasted into the
password entry and read through its peek icon. The person's clipboard is
lost on every lock, a lid closed over a half-done copy and paste included.

The purpose of the rule is that nothing on the lock screen can read what
the person copied. On Wayland the selection is not a buffer the compositor
holds: it is an offer of the client that copied, which the compositor
passes to the client with the keyboard focus (R22.37: the compositor never
stores selection contents).

## Decision

While the screen is locked the compositor offers the lock screen no
selection: its data device sees none, and a paste into the entry gets
nothing. The person's selection stays with the client that offered it, and
is offered again once the session is unlocked. The compositor keeps no copy
of it (R22.37).

This departs from R22.36's wording, "an empty clipboard", and keeps its
purpose: the clipboard is empty to everything the lock shows. It is built
with the lock's integration (roadmap M22.109) and recorded in the port's
specification (`docs/desktop/ports/lock-screen.md`, F7).

## Alternatives

- **Clear the clipboard on lock, as gnome-shell does.** It meets the wording
  as well, and loses the person's data on every lock: a regression no
  security property needs, since the lock screen is the only client that
  could read it and it is given nothing.
- **Clear only the primary selection.** It still offers the clipboard to the
  entry's paste.

## Consequences

The compositor's selection handling knows the lock: while locked, the focus
of the lock screen carries no offer. A test of M22.109 pastes into the lock
screen and finds nothing, then unlocks and finds the person's selection
offered again. Reversing it is one call that clears the selection on lock.
