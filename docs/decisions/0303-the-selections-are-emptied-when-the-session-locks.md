# 0303 -- The clipboard and the primary selection are emptied when the session locks

**Date:** 2026-12-23 · **Status:** accepted (the owner, voice, 2026-12-22
about 09:00: option A, the clipboard emptied on lock as GNOME does, R22.36
held literally; the clauses on the clipboard history by the coordinator,
the same morning, under his delegation; follow-ups of that day) ·
**Supersedes:** [0231](0231-the-lock-screen-gets-no-selection.md) ·
**Rules:** R22.36,
R22.37 · **Roadmap:** M22.11 (built after M22.5's data-device and
primary-selection clause), M22.161 · **Port:**
[`docs/desktop/ports/lock-screen.md`](../desktop/ports/lock-screen.md) F7

## Context

R22.36 asks for "an empty clipboard" while the session is locked.
gnome-shell's `lock()` (`js/ui/screenShield.js`) sets the clipboard and
the primary selection to the empty text, so that nothing can be pasted
into the password entry and read through its peek icon. Decision 0231
kept the person's selection instead and offered the lock screen none; the
owner chose the literal rule.

On Wayland a selection is not a buffer the compositor holds: it is a
source of the client that copied, which the compositor offers to the
client with the keyboard's focus and to which it forwards each paste's
descriptor (R22.37: the compositor never stores selection contents). So
"empty" has a precise meaning: the seat has no selection source, and the
client that offered one is told that it is no longer the selection.

## Decision

> **Amended 2026-12-27** (roadmap M22.262, block desktopshell): the
> protocol this record calls `atomos_shell_v1` is `atomos_desktop_shell_v1`
> (`protocols/atomos-desktop-shell-v1.xml`, the module `desktop_shell`),
> the protocol of the desktop shell, so that "the atomos Shell" names the
> adopted fish alone (D-20261223-0426); no former name is kept (decision
> 0082).

1. **Both selections emptied when the lock engages.** In the step in
   which the compositor engages the lock (`desktop::lock`'s `engage`:
   grabs ended, the last press granting nothing), and before that step
   gives the keyboard's focus to the lock, the seat's clipboard
   (`wl_data_device`) and its primary selection
   (`zwp_primary_selection_device_v1`) are set to none. Each source that
   held one is sent `cancelled`, so its client lets the data go; every
   offer made of it before is inert from then on, its `receive` never
   forwarded and the descriptor closed, so a client that took an offer
   before the lock reads nothing through it; the client with the
   keyboard's focus is sent `selection(null)`, and every other client is
   offered no selection when it next gains focus. Engaging is the one way
   into the lock: today a lock client's request reaches it, and M22.109's
   `lock_now` (logind's `Lock`, the lock before sleep) enters through it
   too, so no lock leaves a selection behind.
2. **Unset, not an empty text.** gnome-shell sets each selection to the
   empty text; the effect for the person is the same -- nothing to paste
   -- and the mechanism is the protocol's own: `selection(null)` tells a
   client that there is nothing, so its Paste is disabled instead of
   inserting an empty string, and the compositor serves no source of its
   own, where it otherwise serves none (R22.37).
3. **No selection while locked.** From the engagement to the unlock every
   request that would set a selection is answered with `cancelled` to its
   source: `wl_data_device.set_selection`,
   `zwp_primary_selection_device_v1.set_selection`, and data-control's
   `set_selection` and `set_primary_selection` (which take no serial), the
   lock client's included. A serial from before the lock grants nothing
   (the press forgotten at `engage`), so a program that had input just
   before the lock cannot set a selection behind it. A drag under way when
   the lock engages is cancelled: `cancelled` to its source and `leave` to
   the client under the pointer, no drop, as input reaches only lock
   surfaces and the drag could not end.
4. **The lock screen is offered nothing, as its own rule.** Whatever the
   seat holds, a client of the lock's role (`ShellRole::Lock`) is never
   sent a selection offer of either kind nor a drag's `enter`, and its role
   holds no data-control privilege. Items 1 and 3 leave nothing to offer;
   this rule holds even if they failed (decision 0231's path, kept as the
   coordinator said).
5. **After the unlock** the seat has no selection until the person copies
   again. Nothing is restored: the compositor kept nothing (R22.37).
6. **The clipboard history (F4, M22.161) is unreadable while locked.** The
   compositor tells it the engagement over `atomos_shell_v1` in the step of
   item 1, and it empties itself then; it is offered no selection while
   locked (items 1 and 3); and Super+V is not among the shortcuts the lock
   passes. Data-control is a privilege of the history's shell role alone
   (`atomos_wayland::access::ROLES`), never the lock's.
7. **A selection marked sensitive never enters the history.** The
   compositor marks a selection sensitive -- a mark about the source, not
   its contents (R22.37) -- when its source offers the type
   `x-kde-passwordManagerHint` (KeePassXC, `wl-copy --sensitive`, KDE's
   Klipper convention), or when its client set it while its enabled text
   input was sensitive in the one sense atomos has
   (`atomos_wayland::text_input::TextState::is_sensitive`: a password or a
   PIN, hidden text, sensitive data, or a purpose the served version does
   not know; [decision 0222](0222-input-methods.md)). A sensitive selection
   is offered to the focused client as any other, so pasting a password
   works, and is never offered to the history's data-control client, which
   sees `selection(null)` for it: the history cannot keep what it is never
   given. The type's presence is the mark, whatever its value; Klipper
   reads the value and skips `secret`, the only value in use, and reading
   it would itself be a transfer out of the password manager. Every atomos
   program that copies a secret from anything but such a field offers the
   type with the value `secret` (R22.37 as amended).

## Alternatives

- **Keep the selection and offer the lock screen none** (decision 0231).
  It loses nothing at a lock, and departs from R22.36's wording, which the
  owner holds literally.
- **Set the selections to the empty text, as gnome-shell does.** It needs
  a source the compositor serves itself, and a paste then inserts an empty
  string instead of finding nothing to paste.
- **Only the lock screen offered nothing** (decision 0231's path alone).
  Kept as item 4, beside the emptying the owner chose.
- **Clear only at the lock frame** (`locked`). It leaves a window between
  the lock's request and its first presented frame in which the lock
  surfaces already take input; engaging is the earlier, single point.
- **Read `x-kde-passwordManagerHint`'s value before skipping.** One more
  transfer from the password manager, for a value that is `secret`
  wherever it is set.

## Consequences

- The lock's integration calls one function of the seat's selection core
  at `engage`, before the focus moves, and gates every request of item 3
  on the lock. The core itself --
  offers to the focused client, the primary selection's protocol, drag and
  drop -- is M22.5's data-device clause (porting record D-10), queued as
  the block `selections`; until it is on `develop` the compositor offers
  no selection to any client at all, locked or not, and this record has
  nothing to clear. It is built right after, by the block
  `lockclipboardcode`, which starts once `selections` has landed.
- Tests, with the build: protocol tests of the compositor (copy, lock:
  the source is cancelled and the focused client sees `selection(null)`,
  for both selections; a lock client focused at the engagement is sent
  `selection(null)` alone; an offer taken before the lock reads end of file
  and its source sees no `send`; a `set_selection` while locked, one with
  a pre-lock serial and data-control's are cancelled; a breaker that
  installs a selection past item 3 and finds the lock client offered
  nothing (item 4); unlock: no offer), and a QEMU claim on the
  desktop: text copied in one app and selected for the primary selection,
  the session locked and unlocked, and a paste and a middle click in
  another app insert nothing.
- A person who locks over a half-done copy and paste copies again after
  the unlock; that is the rule's price, chosen by the owner.
- A program that marks neither the type nor its field cannot be told
  apart from any other, and its copies enter the history (item 7). The
  history is RAM only, emptied after 8 h and at every lock (M22.161).
