# 0303 -- The clipboard and the primary selection are emptied when the session locks

**Date:** 2026-12-23 · **Status:** accepted (the owner, voice, 2026-12-22
about 09:00: option A, the clipboard emptied on lock as GNOME does, R22.36
held literally; the clauses on the clipboard history by the coordinator,
the same morning, under his delegation; follow-ups of that day) ·
**Supersedes:** [0231](0231-the-lock-screen-gets-no-selection.md) ·
**Rules:** R22.36,
R22.37 · **Roadmap:** M22.11 (built after M22.5's data-device and
primary-selection clause), M22.161, M22.615 · **Port:**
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
   item 1 (amended 2026-12-27: by an event of `atomos_clipboard_history_v1`,
   the history being a program of its own -- see the amendment of that
   day), and it empties itself then; it is offered no selection while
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
  drop -- is M22.5's data-device clause (porting record D-10), built by
  the block `selections`; items 1 to 4 are built on it by the block
  `lockclipboardcode` (see the amendment of 2026-12-24 below).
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

## Amendment (2026-12-24, block lockclipboardcode): items 1 to 4 built

Items 1 to 4 are built on the selection core of the block `selections`,
with no second selection code:

- **Item 1.** `SeatState::unset_selections` (`atomos_wayland::selection`)
  unsets both selections. Each source is sent `cancelled`, and the client
  that has the keyboard's focus is sent `selection(null)` for each. An
  offer made before is inert by the core's one rule: a `receive` is
  forwarded only while the offer's source is still the selection. The
  unset is the first act of `desktop::lock`'s `engage`. It must come
  before the steps that move the focus: leaving the overview and
  dismissing the popups each give the keyboard anew. The selection's
  serial is kept, so a request older than it is still never applied after
  it.
- **Item 3.** It holds by the core's construction, not by a second test
  of the lock:
  - a selection is set only by the client offered the selections, and
    while locked that is no client, because the keyboard is the lock
    screen's (never offered, item 4) or nobody's;
  - the last press is forgotten at `engage`, so a press from before the
    lock grants nothing, after the unlock either.

  A refused `set_selection` now tells its source `cancelled`, locked or
  not, unless the source is already the selection. A `wl_data_source`
  older than version 3 is told nothing, since wayland.xml emits
  `cancelled` for it "only ... if the data source was replaced". Mutter's
  `data_device_set_selection` cancels the source of a client without the
  focus; here every refusal does, so that no toolkit goes on taking
  itself for the clipboard's owner.

  Drags are refused while locked (`desktop::transfer`), the lock screen's
  own press on its own surface included. The journal says "the session
  is locked" for such a refusal. A drag under way at the engagement is
  cancelled by `end_pointer_grabs`: `leave` to its target, `cancelled` to
  its source, and no drop.
- **Item 4** stands as `selection::may_be_offered` and the role table
  (`access::ROLES`: the lock's role holds the session lock alone).
- **Data-control is not served.** The compositor serves no
  `ext_data_control_v1` and no `zwlr_data_control_v1`, so item 3's
  data-control requests and items 6 and 7 have nothing to act on. They
  are built with the history's data-control side (M22.161).
- **The tests**, as the Consequences list them:
  - in `atomos-wayland`:
    - the unset, its cancellations and its inert offers;
    - the refusals that cancel, at the version boundary;
  - in the compositor's `tests/selections.rs`:
    - copy, lock and unlock for both selections, with the focused client
      told none before its keyboard leaves, and an offer from before
      reading end of file once its client has the focus again;
    - the requests, and the lock screen's own copy and drag, refused
      while locked, and a pre-lock serial refused after the unlock;
    - a client of the lock's role whose window has the keyboard when it
      locks.

  That last client is told nothing at all, not `selection(null)` as the
  Consequences put it. This correction of a consequence was confirmed by
  the coordinator on 2026-12-24 at 17:20 (the review's item 4, option A).
  It leaves the owner's decision itself untouched. It was never offered a selection, so it has none
  to be told is gone. Telling it null anyway would be an event of the
  selections to the one role item 4 keeps out of them. Item 4's breaker
  is the partition test of `atomos-wayland`: the lock's role is offered
  no selection, whatever the seat holds.
- **The QEMU claim** (copy, lock, unlock, paste empty) waits for something
  that locks a desktop image. Today no lock client ships, and the session
  drops logind's `Lock`. It is handed to M22.109 (the block
  `lockclient1`), whose QEMU run locks and unlocks a desktop. The
  coordinator wrote the claim into that block's brief on 2026-12-24.

## Amendment (2026-12-25, block clipboardhistory): data-control, items 3, 6 and 7 in the compositor

The compositor serves `ext_data_control_manager_v1` (wayland-protocols
1.50's `ext-data-control-v1`; the wlroots protocol it replaced,
`zwlr_data_control_v1`, is not served), on the one offer core of the
block `selections`, with no second selection code (`atomos_wayland`'s
`data_control`):

- **Item 3, data-control's half.** The history's `set_selection` and
  `set_primary_selection` name no serial; the compositor grants them
  while the session is not locked (`SelectionHandler::grants_control`),
  and a request refused is answered with `cancelled` to its source, as
  item 3 says. At the engagement both selections are unset in the same
  step for every client (item 1); a history's device that was told a
  selection hears it unset as any client's device does.
- **Item 6, the compositor's half.** Data-control is a privilege of one
  role, `ShellRole::ClipboardHistory` (`Privilege::DataControl` in
  `access::ROLES`), and of no other: never the lock's. Its devices are told
  both selections whatever client has the focus. The history's own
  windows are offered no selection and no drag, as the lock's are not
  (item 4): what it reads, it reads through data-control alone, where
  the mark of item 7 holds. Still to come with the
  history's program (roadmap M22.161): the history told the engagement
  over `atomos_shell_v1`, which has no lock event today, and Super+V not
  passed by the lock.
- **Item 7.** The mark is the core's: a selection set while its client's
  field that takes text is sensitive (`SelectionHandler::copies_from_sensitive_field`,
  answered by the compositor from `TextState::is_sensitive`), or whose
  source offers `x-kde-passwordManagerHint` (`selection::SECRET_MARK`),
  its presence the mark. A mark a source offers after its copy was told
  is told to the history anew, as none, and the offer it already holds
  asks nothing of the source from then on; a source set again keeps the
  mark it had. The focused client is offered a marked selection as any
  other.
- **The history may set a selection** with a data-control source, which
  the client with the focus is offered as any other source; it is set at
  a new serial, as wlroots sets it at the display's next, so that no
  client's request naming an input handed out before it -- the copy it
  replaced, sent again or late -- is applied after it.

## Amendment (2026-12-26, block clipboardholder): copied text stays after its program closes

D-20261224-1413-13 (the owner, 2026-12-24 14:13: copied text stays after
its program is closed, held in memory) is built on this decision's items 6
and 7 and on R22.37, which keeps every copy's contents out of the
compositor:

- **The stand-in.** A private protocol, `atomos_clipboard_history_v1`
  (`atomos_wayland::clipboard_history`), is a privilege of the history's
  role alone (`Privilege::ClipboardHistory`, beside `DataControl`). Its one
  request, `keep`, gives the compositor a data-control source offering
  what the history read through an offer, as the stand-in of the
  selection that offer is of. The compositor holds the source, never the
  bytes: in the step the selection's own source goes -- its program closed
  or crashed, or it destroyed its source -- the stand-in is made the
  selection at the same serial, told `kept` before any device hears the
  new selection, and every client is offered it as the copy's next form.
  Any other change of that selection ends the stand-in with `cancelled`:
  a new copy, a selection cleared, the lock's engagement (item 1), a mark
  told late (item 7), the copy set again from a sensitive field, the
  history's own `set_selection`, and the history's object destroyed. A
  stand-in given for a selection already replaced or marked is cancelled
  at once, so the history never stands in for a copy it was not meant to
  read. The way an X11 or KDE clipboard manager keeps a copy -- it sets
  the selection anew once it sees the clipboard emptied -- leaves a gap in
  which a paste finds nothing and a newer copy can lose the race; mutter
  keeps the copy's bytes in the compositor, which R22.37 forbids. The
  stand-in has neither: there is no step in which the copy is gone.
- **The holder** is a program of its own, `atomos-clipboard-history`, a
  service of the person's session (`atomos-clipboard-history.service`,
  granted the history's role by its unit as the greeter is by its own),
  not a component of the shell: it links no toolkit, no D-Bus and no GPU
  code, so the one process that reads every copy holds nothing else.
  It is made undumpable before it connects, its unit keeps its memory out
  of swap and zswap and writes no core, and it keeps the clipboard's
  latest text alone (`text/plain;charset=utf-8`, `UTF8_STRING`,
  `text/plain`), up to 4 MiB, never the primary selection's, never its
  own copy read back. What it keeps lives only as long as the stand-in,
  or the selection the stand-in became, and a paste of it being written
  ends with it: the lock (item 1) cancels it, and nothing is written to
  disk, so a crash of the holder or of the copying program writes no
  entry.
- **Item 7 holds by construction.** The history is told a sensitive
  selection as none and cannot keep it, and a stand-in for a copy marked
  after it was given is cancelled.

Left for M22.161's rest: the list with its count, size and 8 h bounds,
off until first use, the lock told by an event of
`atomos_clipboard_history_v1` (amended 2026-12-27, below), the window
with Super+V and the date menu's move to Super+M, its strings and manual
pages, and the window tests.

## Amendment (2026-12-27, block clipboardholder, review 1): whose copies, which selection, and the lock

The coordinator's ruling of 2026-12-27 on the review of block
clipboardholder:

- **The history stands in for the programs whose secrets are marked,
  atomos's own, and not for Chromium.** The owner's condition for keeping
  what a program copies (D-20261226-2101, clip-1: the own apps mark every
  secret they copy with `x-kde-passwordManagerHint`, and the desktop
  guesses nothing from a field remembered) is not met by Chromium 156,
  which marks nothing it copies on Linux (Ozone ignores
  `MarkAsConfidential`): a password its password manager copies is told
  apart from no other copy. So a copy made in Chromium is not kept past
  Chromium's end. The compositor tells the program by its own identity of
  the client -- the process the kernel named as it connected, by its
  pidfd, and the unit its control group is in, which names the app as
  every service of atomos's tells an app (decision 0227) --, never by a
  name the client gives, and asks it when the history gives its stand-in
  (`SelectionHandler::stands_in_for`). The programs it does not stand in
  for are one table, `atomos_compositor::desktop::copies::UNKEPT`, one row
  for Chromium, with its reason and its end. A program whose place cannot
  be told keeps nothing past its end (fail closed). **clip-1's
  follow-up:** lane copiedsecrets proves that Chromium's password
  manager's copies are told apart; the row goes then.
- **The primary selection has no stand-in.** D-20261224-1413-13 keeps what
  was copied; a `keep` of an offer of the primary selection is told
  `cancelled` at once, as the holder never reads it.
- **Item 6 is told by `atomos_clipboard_history_v1`.** The history is a
  program of its own, granted the history's role alone
  (`Privilege::DataControl`, `Privilege::ClipboardHistory`), not a part of
  the shell, and binds no `atomos_shell_v1` (least privilege). The lock's
  engagement is told to it by an event of its own protocol, which M22.161's
  list brings with it. Until then the holder keeps one copy, which the
  lock already takes from it: the engagement empties the selection its
  stand-in is (item 1), its stand-in is told `cancelled`, and the holder
  lets the text go in that step (`tests/holder.rs`,
  `a_locked_session_reads_nothing_of_a_kept_copy`).
- **What was copied is wiped when it is let go.** The holder reads a copy
  in place into one buffer, which grows as it is read into up to the
  bound, each place it leaves wiped before it is freed, and keeps it there
  -- never a chunk elsewhere, never a copy of it --; the buffer is wiped
  when the last of the stand-in and its pastes lets it go
  (`atomos_secret::Bounded`, decision 0156).

## Amendment of 2026-12-26: clip-1, our apps say it, and Chromium checked

The owner answered clip-1 on 2026-12-26 at 21:01 (D-20261226-2101): the
programs of atomos always mark what they copy as a secret, and it never
enters the clipboard's history; the desktop does not guess from "the last
field was a password". His condition: that it is checked whether
Chromium, the one foreign app, does the same. Block copiedsecrets (roadmap
M22.615) built what holds under any answer -- the programs' marking -- and
checked the condition; the condition is not met, and the answer went
back to the owner (below), who answered again on 2026-12-27
(D-20261227-1526-43, the last section).

- **Every copy of a secret is marked by its program, from a field too.**
  Item 7's "from anything but such a field" becomes "always": an app of
  the desktop copies a secret through `atomos_desktop_kit::clipboard`, its
  one place -- `copy_secret` for a secret it shows (the Camera's code of
  a Wi-Fi network or of a one-time password's key), and `guard` on every
  password entry, which takes over the entry's copy and cut, by its keys
  and its context menu alike: nothing while the text is hidden, the
  selection marked while the peek icon shows it (the polkit dialog, and
  the login prompt of the greeter and the lock screen). The mark is the
  clipboard's own interface, a second kind of content beside the text, so
  that the desktop's own UI library carries it over unchanged
  (`uiediting2`, `uipasswordfield`).
- **The compositor's two grounds stand as item 7 writes them** (built by
  block clipboardhistory, on a line this block's base does not hold). The
  type offered, and the field with the keyboard sensitive when the
  selection is set: the field the copy is made from, at the copy's own
  serial, never a field remembered after it. It is the ground that
  covers what no app can mark through GTK: GTK's text claims the primary
  selection for a password entry's selection with a provider of its own,
  shown or hidden
  (`gtk_text_update_primary_selection`, GTK 4.18.6 `gtktext.c`:5563-5586),
  and a revealed entry still tells the compositor it is a password field
  (`gtkpasswordentry.c`:208, `gtkimcontextwayland.c`:428-455).
- **GDK offers the type and serves none of its bytes.** The type leaves
  the app over Wayland: a second client of the desktop's compositor,
  focused next, is offered `x-kde-passwordManagerHint` beside the text
  for a copy made through the kit, and the text alone for the same copy
  made plainly (`atomos-compositor`'s
  `a_secret_copied_through_the_kit_is_offered_to_another_client_with_its_mark`
  and its breaker). But GDK sends another program only a type it can
  intern, and interns none without a `/` (`gdk_intern_mime_type`,
  `gdkcontentformats.c`:95-112, called by
  `gdk_wayland_clipboard_data_source_send`). The type's presence is the
  mark, as item 7 says; a reader that wants the value `secret` -- Klipper
  -- reads nothing from a GTK program.
- **Chromium 156.0.8078.159** (Debian's `156.0.8078.159-1~deb13u1`). Its
  upstream source was read at the tag; Debian's own patches were not
  read. What was also seen in the person's session under QEMU is said
  per item: (a)'s keys, menu and drag are held by the claim
  `chromium_copies_cuts_and_drags_nothing_out_of_a_password_field`; (a)'s
  primary selection was seen in one run, and no claim holds it; (b) was
  read at the source alone, not seen; (c) is held by the claim:
  - (a) nothing is copied, cut or dragged out of a password field, by its
    keys, its context menu or its window's Edit menu
    (`editor.cc`:100-109, 224-240; `clipboard_commands.cc`:408, 490;
    `context_menu_controller.cc`:393-396; `mouse_event_manager.cc`:1062-1071),
    and in the QEMU runs of 2026-12-26 on atomos-build7: the keys and the
    context menu copied and cut nothing (the text area then pasted the
    ordinary text), and the password dragged into the text area dropped
    nothing: **holds** (read, and seen). But the primary selection is
    given **the password itself**, unmarked, when it is selected: in one
    QEMU run of 2026-12-26 (atomos-build8), whose step then left the
    claim, so that no claim holds it, the password selected by Tab and a
    middle click in another field pasted `secret-4Kp`, where the source had
    been
    read as giving the mask (`render_widget_host_view_aura.cc`:3814-3822
    writes the selection with no password check; the masked text was an
    inference, which the run refuted). Any program the person
    middle-clicks in is offered it, and the clipboard's history is told
    it unless the compositor's field ground marks it -- which needs
    Chromium to tell its text input the password's purpose, not checked
    here: **does not hold**;
  - (b) what its password manager copies is not marked on Linux: its Copy
    calls `MarkAsConfidential`
    (`passwords_private_delegate_impl.cc`:1092-1094), which sets privacy
    flags alone (`scoped_clipboard_writer.cc`:192-196) that
    `ClipboardOzone` never reads (`clipboard_ozone.cc`:690-720), so
    Chromium offers the plain text types and no mark; only Windows and
    macOS act on the flags. Its one protection on Linux is a clear of the
    clipboard after 120 s where nothing was copied since (`:96`,
    `:1077-1084`), after the history has read the copy. Card numbers and
    security codes autofill copies, and a password manager page's user
    names and notes, are unmarked on every system: **does not hold** (read
    at the source alone; not seen under QEMU, where nothing on this base
    can read a selection's types);
  - (c) a password a page shows in the clear (`type="text"`) is ordinary
    text, copied unmarked (read, and seen: the claim copies and pastes it).

  The owner was asked clip-1 again (copiedsecrets' report, the question
  with its options) and answered on 2026-12-27 (D-20261227-1526-43,
  below).

## Amendment of 2026-12-27: clip-1 answered again, and a marked copy's time

The owner answered clip-1 again on 2026-12-27 (D-20261227-1526-43):
**our own browser marks a password itself when it copies one; where that
is not enough, a whole solution for the operating system, by what the
best systems do and what is the state of the art.** So:

- **The programs' marking stands as built** (the amendment above), by the
  owner's word (D-20261226-2101, D-20261227-1526-43).
- **The compositor's field ground stands too, by a reading, not by the
  owner's word:** his clause of 2026-12-26 that the desktop does not guess
  from the last field leaves room for the field a copy is made from, at
  the copy's own moment, to make the copy a secret (the coordinator's
  D-20261227-2119, "a reading, not the owner's word"; item 7's second
  ground, as the amendment above narrows it).
- **Today's Chromium stays named as what marks nothing**, and no
  work-around is built for it: it serves measuring and testing alone until
  the desktop's own browser stands (D-20261227-1526-16; roadmap of
  `03-webengine2`). Until then a copy from Chromium's password manager is
  ordinary text to the history, as the Consequences' last item says of
  every program that marks nothing.
- **What the browser does** (the sentence for its brief, `05-webmodule`):
  every copy of a password -- from its password manager and from a
  password field shown in the clear -- is offered beside its text under
  the mark (`atomos_wayland_protocols::selection::SECRET_MARK`) on the
  clipboard; a password field's selection, shown or hidden, is never
  offered to the primary selection at all. The browser keeps no timer of
  its own: the system clears the copy (next item).
- **The system clears a copied secret after two minutes, once, for every
  program** (the owner, D-20261227-2253-3, which decides with it that a
  shown password's selection is not pasted by the middle button elsewhere
  and that a program gets a copied secret only after a click or a key in
  it). Block `03-secretselectionend` builds all three; no program of
  atomos, the kit included, keeps a timer of its own. What the systems the
  owner names do -- each item says what was read and what is taken from
  the makers' documentation, which this session could not fetch:
  - Windows: a program writes zero into the clipboard history's and the
    cloud clipboard's formats, and the system keeps the copy out of its
    history and its cloud clipboard; it clears nothing by time. Read:
    Chromium writes them for a password (`clipboard_win.cc`:1024-1037,
    1160-1166 at 156.0.8078.159); the formats' names
    (`CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`) and what
    the system does with them are Microsoft's documentation, not read
    today.
  - macOS: a program offers the confidential type, which clipboard
    managers skip; the system clears nothing by time. Read: Chromium
    offers `kUTTypeConfidentialData` for a password ("the common
    convention on the Mac and on iOS that password managers tag
    confidential data with this type", `clipboard_constants.h`:133-137,
    `clipboard_mac.mm`:542-543); its value,
    `org.nspasteboard.ConcealedType`, is nspasteboard.org's convention,
    not read today.
  - KDE: a program offers `x-kde-passwordManagerHint`, which Klipper
    keeps out of its history. Read: `KeePassXC` 2.7.10, the version
    Debian 13 ships, carries the type and its setting "Clear clipboard
    after" (the strings of its program); Klipper's handling and that
    Plasma clears nothing by time are KDE's documentation, not read today.
  - Android: a program marks a clip `ClipDescription.EXTRA_IS_SENSITIVE`
    (API 33), whose preview the system hides, and the system clears the
    clipboard after a time, marked or not. Android's documentation, not
    read today.
  - The password managers clear what they copied: Chromium after 120 s
    (`passwords_private_delegate_impl.cc`:96, 1077-1084, read),
    `KeePassXC` after the seconds its person sets.
  So the systems mark and keep marked copies out of history and sync, and
  on the desktops the program that copied ends a copy's life on the
  clipboard, each by a time of its own; Android's system clears every
  clip. atomos marks and keeps marked copies out of its history, nothing
  syncs a clipboard, and its system clears a marked copy, one time for
  every program (D-20261227-2253-3).
- **Correction of item 7's list of conventions:** `wl-copy --sensitive`
  is not an option of wl-clipboard 2.2.1, the version Debian 13 ships
  (`wl-copy --help`; its manual names a `CLIPBOARD_STATE=sensitive` it
  "only ever" leaves unset, since Wayland's clipboard protocols do not
  tell it). `KeePassXC` stands as item 7's example.
