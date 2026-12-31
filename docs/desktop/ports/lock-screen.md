# Porting gnome-shell's lock screen

The porting specification of the atomos Desktop's lock screen
([the playbook](../porting.md), step 0.2; roadmap M22.11, its integration M22.109): the map of
upstream's files to Rust modules, every behaviour with its upstream line,
what is dropped, and the list of upstream's weaknesses the port fixes
(**F**) or leaves to a product decision (**D**). It was written from
gnome-shell 48.7 as Debian 13 ships it (`libshell-16.so`'s resources:
`js/ui/screenShield.js`, `js/ui/unlockDialog.js`, `js/gdm/authPrompt.js`,
`js/gdm/util.js`, the theme's `gnome-shell-dark.css`) and checked
against gnome-shell's `main` branch of 2026-12-21 (section 6), from the
desktop-quality research's security strand (SE-20 to SE-24, the lock
tests L1 to L15) and from the protocol `ext-session-lock-v1`. Where the
port departs from this plan, the crates' own documentation is right and
this page is the record of what was planned.

**What exists.** The first slice built the compositor's side of logind
(`logind.rs`: the lock, the unlock and sleep read, the inhibitor, the
hint) and the policy of when to lock and unlock (`screen_lock`); the
session lock of M22.5 (`desktop::lock`) holds the protocol's side. The
compositor's half of the integration (roadmap M22.109, the block
lockwiring, 2026-12-29) has the session carry out the policy's acts
(`session::locking`): it locks itself on logind's `Lock`, before sleep
and on Super+L, holds the `delay` inhibitor and tells `LockedHint` only
once a lock frame was presented on every output, and says and refuses
logind's `Unlock`; it does so only in a session that grants the lock
role (`shell::grant::grants`), which no image does until the lock
screen's unit has the role -- the block lockclient1, in the train that
also carries the unlock (10-loginforms) and the views (uilockview,
uipromptview) -- so that until then the lock engages in tests alone.
A lock client's lock is held by the session as its own as well, and its
client's unlock ends its own lock alone; where the person is
authenticated while a lock client's lock still holds the screen, the
session waits for that lock to let go -- locked, and logind told so --
and unlocks then (rules R22.36 as amended 2026-12-29). Still to come with
them: the lock screen itself, a program of
its own crate, and the unlock through the protected dialog.

## 1. Architecture

gnome-shell draws its lock screen in the compositor's own process, as a
St actor tree over every window. The atomos Desktop splits it in three, by
what each part may know and do:

| Part | Where | What it does |
|---|---|---|
| The lock itself | `atomos-compositor`: `desktop::lock` (the protocol, M22.5, and the session's own hold), `screen_lock` (when, and what logind is told) and `session::locking` (its acts carried out) | engages at once on logind's `Lock`, before sleep and on Super+L; draws nothing of the session and gives it no input while locked; tells logind `LockedHint`; holds the sleep inhibitor until a lock frame flipped; unlocks once the person was authenticated and no lock client's lock holds it |
| The lock screen | `atomos-shell lock`, a shell component (`atomos-shell-model::lock`, `atomos-shell`'s `lock_screen`; with M22.109) | the clock, the prompt, the conversation with the login daemon; unlocks its own lock through `ext_session_lock_v1` once the daemon said yes; the screen unlocks once the compositor's own hold has ended too (R22.36) |
| The password's check | `atomos-login`, the login daemon (M22.16) | PAM, the lockout; answers only the leader of the person's desktop session -- the compositor, judged by its pidfd -- which connects and hands the connected socket to the lock screen it starts, as it hands its Wayland socket (SE-17); a lock screen that connects itself is closed unanswered |

The lock screen knows nothing of the desktop: its role is to see the
session lock alone, not the desktop shell's private protocol (the desktop shell's access
rules, M22.5), so a lock screen that is compromised learns no window
title.

The person's idle policy -- dim, blank, lock after `idle-delay` -- is the
settings daemon's (roadmap M22.19), which locks through logind's `Lock`
as gnome-settings-daemon and gnome-session do for gnome-shell; it learns
that the person is idle from `ext-idle-notify-v1`, which the compositor
serves on the daemon's own connection alone (M22.71).

## 2. File -> Rust map

| Upstream (48.7) | Content | Rust target | Notes |
|---|---|---|---|
| `js/ui/screenShield.js` `_prepareForSleep`, `_syncInhibitor`, `_setLocked`, `Lock`/`Unlock` signals (lines 104-260) | lock before sleep; the `delay` inhibitor while the session is in front and not shown locked; `SetLockedHint` | compositor `logind.rs` (`Change::Lock`, `Change::Unlock`, `Change::Sleep`, `inhibit_sleep`, `set_locked_hint`), `screen_lock.rs` | F1, F2, F3 |
| `screenShield.js` `lock()`, `_lockScreenShown`, curtain and lightbox | the shield raised over the session, animated | compositor `desktop::lock` (the solid colour at once), the lock screen's window | F3 |
| `screenShield.js` `_onStatusChanged`, `STANDARD_FADE_TIME` | the idle fade and the lock after `lock-delay` | settings daemon (M22.19) | not here |
| `js/ui/unlockDialog.js` `Clock` (328-400) | time (`GnomeWallClock`, time only), date `%A %B %-d`, the hint after `HINT_TIMEOUT` (4 s) | model `lock.rs` (`HINT`), `atomos-shell`'s `lock_screen` | the time by `atomos-shell-model::clock` |
| `unlockDialog.js` `UnlockDialog` (486-929) | clock and prompt pages, a key or click shows the prompt (`vfunc_key_press_event`, the tap action), Escape and `IDLE_TIMEOUT` (2 min) back to the clock, `CROSSFADE_TIME` 300 ms | model `lock.rs` (`Page`, `PROMPT_IDLE`), `lock_screen` (a `GtkStack` crossfade of 300 ms) | |
| `js/gdm/authPrompt.js` (unlock mode) | the user widget, the password entry with the cancel button and the spinner, the caps-lock warning, the message line, the wiggle on failure, the preemptive answer | model `lock.rs` (`Effect`, `Notice`), `lock_screen` | F4, F5 |
| `js/gdm/util.js` `ShellUserVerifier` | GDM's reauthentication channel; `allowed-failures` (3); "Authentication error" | the login daemon over `de.ts13.atomos.Login`; model `ALLOWED_FAILURES` | |
| `gnome-shell-dark.css`: `.unlock-dialog-clock*`, `.login-dialog-prompt-entry`, `.user-widget`, `.caps-lock-warning-label`, `.login-dialog-message` | sizes, weights, colours | `atomos-shell`'s `data/style.css` | |

## 3. Behaviour

- **Locking.** The compositor engages the lock itself, from the next
  frame on: nothing of the session is drawn, no client of it gets input,
  every grab ends; of the compositor's own key bindings only the
  virtual-terminal switch works. Whether the settings daemon's media,
  brightness and power keys work while locked, as in gnome-shell's
  `LOCK_SCREEN` action mode, is decided where they are bound (M22.19). It then starts
  the lock screen, which takes the lock (`ext_session_lock_v1.lock`) and
  shows its window over every output.
- **The clock** shows the time, large, and the date; after 4 s without
  input the hint "Click or press a key to unlock" fades in.
- **An unlock takes two steps.** The lock screen's yes first asks logind
  for the sleep inhibitor; the session is drawn again only once it is
  held. A sleep that begins after the unlock then waits for the lock to
  be shown again.
- **A sleep under way.** An unlock after logind's `PrepareForSleep(true)`
  and before its `false` is undone at once: the lock stays engaged and
  the lock screen is started again. logind refuses the inhibitor once the
  sleep runs (`OperationInProgress`), which undoes an unlock that came as
  the sleep began, before `PrepareForSleep(true)` was read. An inhibitor
  refused for any other reason is logind's policy, which no retry
  changes: the unlock goes ahead without it. gnome-shell (`main`) cancels
  the conversation on `PrepareForSleep(true)`; the lock screen does the
  same.
- **The prompt.** A key or a click turns to the prompt: the person's
  picture and name, PAM's question ("Password"), the entry. The key that
  turned it is typed into the entry. Enter sends the answer; the spinner
  turns until the daemon answers. Escape, or two minutes without input,
  turns back to the clock and cancels.
- **A wrong answer** empties the entry, shakes it and says "Sorry,
  password authentication didn't work. Please try again." (GDM's words,
  with GDM's translations), or the PAM module's own error. After three in a row the clock shows again.
- **A lockout** of the login daemon (four failures an hour, machine-wide,
  M6.27) says when the next try is taken, and takes none before.
- **A crash.** A crash of the lock screen leaves the lock (F6); a crash
  of the compositor ends the session unless it restarts into the locked
  state (R22.39), which is what gnome-shell's `lockIfWasLocked` does
  after a crash of gnome-shell.
- **No password.** A person whose PAM stack asks nothing (upstream's
  password mode `NONE`, which gnome-shell shields without locking) is
  authenticated by the daemon's first answer: the first key unlocks.
- **Unlocking.** Only the daemon's word that the person is authenticated,
  for the conversation under way, unlocks; the lock screen then calls
  `unlock_and_destroy` and ends. *Amended 2026-12-29 (R22.36):* the word
  is given through the protected dialog, on which the compositor ends its
  own hold of the lock (`Session::person_authenticated`); the lock
  screen's `unlock_and_destroy` ends its own lock alone, and the screen
  unlocks once neither holds it.

## 4. Improvements

| # | Kind | Upstream | Here |
|---|---|---|---|
| F1 | fix | the sleep inhibitor goes when the shield's fade ends in the scene (`_setActive`, after `_lockScreenShown`), not when a frame without the session is on the screen, so a machine may sleep, and wake, showing the session (CVE-2016-1000002's class); `LockedHint` is set at once in `lock()` (`_setLocked`), before any frame of the lock is drawn: a false "locked" | both wait for the page flip of a frame drawn since the lock engaged on every lit output, or for nothing when no output is lit (SE-20, SE-22) |
| F2 | fix | logind's `Unlock` unlocks the screen (`screenShield.js:149`); logind lets every process of the session's person call `UnlockSession` without polkit, so any of them unlocks without the password | said and refused; only the daemon's word through the protected dialog unlocks (R22.36) |
| F3 | fix | the lock is raised by gnome-shell's JavaScript, whose garbage collector pauses for up to 200 ms; a sleep waits for it; 48.7 does not lock at all when an app holds a grab ("Unable to lock", dropped in `main`) | the compositor engages the lock itself; a sleep waits for one frame, not for a program to start (R22.48: 200 ms) |
| F4 | fix | the entry keeps its text across some turns of the conversation | emptied on every turn: a failure, a second question, a turn to the clock, an unlock (SE-24) |
| F5 | fix | a verdict that arrives after a cancel is taken | let go: each reply belongs to the conversation it was asked in |
| F6 | fix | a crash of gnome-shell is a crash of the session | a crash of the lock screen leaves the session locked on the solid colour; it is started again with the desktop shell's backoff (R22.38), and after its budget the next key or click starts it afresh (SE-21) |
| F7 | fix | `lock()` empties the clipboard and the primary selection by setting each to the empty text, so that nothing is pasted into the entry and shown by its peek; the empty text is a source of gnome-shell's own | both selections are emptied in the step that engages the lock, unset rather than set to an empty text (a paste finds nothing instead of an empty string, and the compositor serves no source of its own), their sources told `cancelled` and their earlier offers inert; while locked every request that sets a selection is cancelled, and the lock screen is never offered one whatever the seat holds; after the unlock there is none until the person copies again ([decision 0303](../../decisions/0303-the-selections-are-emptied-when-the-session-locks.md), the owner, 2026-12-22, superseding 0231; built 2026-12-24 by the block lockclipboardcode on M22.5's selections, its QEMU claim with the lock client, M22.109) |
| F8 | fix | an unlock while the machine goes to sleep is taken (48.7); `main` cancels the conversation on `PrepareForSleep(true)`, but a yes already on its way still unlocks, and an unlock as the sleep begins draws the session with no inhibitor | the unlock waits for a held inhibitor; one refused as the sleep runs, or an unlock after `PrepareForSleep(true)`, keeps the lock and starts the lock screen again (`screen_lock`, `Cause::Asleep`); so does an unlock while the session is away from the front (`Cause::Away`, 2026-12-31, D-20261230-0127), and a word that waits for the lock screen's lock is given up by a sleep or a leaving and never waits while either holds (`ScreenLock::takes_unlock`) |
| F9 | fix | `_syncInhibitor` reads logind's `Active` for the sleep inhibitor alone; a switch of the virtual terminal by key, or one another session or `loginctl activate` makes, locks nothing, so the session left in the background is as open on the return as it was | a session that leaves the front is locked at that moment, whichever way it left -- logind's `Active` turning false, a switch nobody announced included (`Cause::Left`) --, and where a key asks the switch, before logind is asked (`Cause::Switch`, decision 0269 point 5); away none of its outputs is lit, so `LockedHint` is told at the switch, and its first frame back is the lock's; a compositor started again while the session is away locks a session its predecessor left unlocked (D-20261230-0127, REQ-LOGIN-180 to REQ-LOGIN-182; built 2026-12-31, block frontleavelock) |
| D1 | decided | notifications with their titles (`details-in-lock-screen`) | app and count alone (Q-616, DQ-15); shown once the notification daemon is on `develop` (roadmap M22.11, after its integration M22.109) |
| D2 | left | the "Log in as another user" button | not shown: one person per machine until the walls between persons stand (REQ-LOGIN-175) and the greeter switches sessions (M22.17) |
| D3 | left | the blurred, dimmed wallpaper | the desktop's background colour, dimmed as upstream dims (0.65), until the desktop shell draws a wallpaper |
| D4 | left | MPRIS media controls on the lock screen (`main`) | not shown |
| D5 | left | "Swipe up to unlock" and the swipe | a tap turns to the prompt; the swipe follows with the touch gestures |
| D6 | decided | the settings `lock-enabled` (`org.gnome.desktop.screensaver`) and `disable-lock-screen` (`org.gnome.desktop.lockdown`) switch the lock off | the lock before sleep is always on, best by default; kiosk mode (M22.15) has no lock (the coordinator, 2026-12-21). **Amended 2026-12-24** ([decision 0340](../../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md), the owner): on a machine with a desktop session no lock is ever off -- before sleep, on the lid, Super+L, logind's `Lock`, after the person's absence and on leaving the front (F9, D-20261230-0127, 2026-12-31) -- and only the idle lock's delay is chosen, one to fifteen minutes (the bound the block proposes); no part of atomos reads, writes or defaults these two keys (rulebook R22.61, a lint) |

## 5. Tests

| Test (research) | What | Where |
|---|---|---|
| L1 | lock client death: still locked, solid colour, `LockedHint` true | compositor lock tests (`tests/lock.rs`) |
| L4 | input reaches only the lock screen | compositor lock tests |
| L5 | only the virtual-terminal switch of the compositor's keys | compositor lock tests |
| L7 | `PrepareForSleep(true)`: the inhibitor closes only after a flipped lock frame; `LockedHint` the same | compositor `screen_lock` property test; session tests with the fake logind |
| L9 | the entry empty after every turn | model property test |
| L11 | the daemon unavailable, a hang, a wrong kind of reply: stays locked | model tests; login daemon tests (M22.16) |
| L12 | `loginctl lock-session` locks; never a false "locked" | session tests with the fake logind |
| L14 | away from the front and back: locked as it left (D-20261230-0127), the first frame back is the lock's; a lock asked away is told `locked` only once shown back | compositor `tests/screen_lock.rs` (built 2026-12-31, block frontleavelock) |
| L2, L3, L6, L8, L10, L13, L15 | compositor restart, hotplug, capture, notifications, exhaustion, USB | roadmap M22.11, after its integration (M22.109) |

The tests of the first slice, in the repository, and how many rows each
has:

| Test | Rows | What |
|---|---|---|
| compositor `screen_lock` unit tests | 14 | the start, the front, a lock, sleep, an early unlock, a refused inhibitor, an unlock during sleep, an unlock as a sleep begins unread, a sleep refused to an unlocked session, a lock or a sleep while an unlock waits, an inhibitor held once no longer wanted, the causes; leaving the front locks, shown and told at once (2026-12-31), and an unlock away from the front undone |
| compositor `screen_lock` property test | 1 (256 cases of up to 64 steps, logind answering each inhibitor at random) | the hint follows the shown lock; an unlock only in front, with an inhibitor held or past logind's policy, never during sleep; locked while a sleep runs; once the session left the front, locked and shown for as long as it is away (2026-12-31); the inhibitor held exactly while wanted |
| compositor `tests/logind.rs` | 4 new of 17 | a lock, an unlock and sleep read from logind alone (forgeries by name turned down); the inhibitor a descriptor; an inhibitor refused as a sleep runs; `SetLockedHint` told, refusals said |

The tests of the integration (M22.109), with the code they test:

| Test | Rows | What |
|---|---|---|
| model `lock` unit tests | 9 | the clock and its hint; the prompt and a right answer; a wrong answer, and the third; Escape and the idle return; a stale verdict; an answer typed before the question; a second question and none; a lockout; a reply failed closed |
| model `lock` property test | 1 | only the daemon unlocks, and every turn empties the entry |
| shell `login` unit tests | 5 | the requests' wire form; a step read, and one of another shape; the daemon's errors; a connection closed unanswered, and the next one |
| compositor lock tests | L1, L4, L5, L7, L12 | as above |
| compositor `tests/screen_lock.rs` (built 2026-12-29) | 19, and 1 property (12 cases of up to 9 steps) | L12: logind's `Lock` locks, the hint and the inhibitor's release only after a lock frame; L7: a sleep locks within 200 ms of the session's time and waits for the frame; Super+L; logind's `Unlock` said and refused; an unlock during a sleep, and one as a sleep begins unread; a session started as a sleep runs; an inhibitor and a hint logind refuses; a session that leaves the front -- by a switch nobody announced -- locked then and told so, meeting the lock back in front (2026-12-31, L14); a switch by key locked before logind is asked, one logind refuses left locked; a lock asked away told `locked` only once shown back; an authentication away or asleep never waiting for a lock client's lock, and one waiting given up by the leaving; a compositor started again while the session is away locking a session its predecessor left unlocked, a session opened away opening unlocked; only a session that locks itself locked by leaving; a session come back locked holds the lock as its own, an authentication waiting for a lock client's lock; a lock client's lock held by the session until the person is authenticated, and a sleep that gives a waiting authentication up; a session without a seat locks and unlocks; only a session granting the lock role locks, a kiosk's and a greeter's made so after their lock was kept giving it up, and each other says once why it is not locked; the property: no frame from the sleep or the leaving on shows a window until an unlock in front after the wake, and away the session is locked and hinted so |
| compositor `tests/heads.rs` (built 2026-12-29) | 1 | L7 on two monitors: sleep let go and the hint told only once the second monitor's lock frame flipped, the first answering a hidden window's frames meanwhile |

## 6. Settings schema and command line

gnome-shell reads five keys for the lock; the port reads none of them
itself:

| Key | Upstream | Here |
|---|---|---|
| `org.gnome.desktop.screensaver lock-enabled` | lock before sleep and after idle | always on (D6) |
| `org.gnome.desktop.screensaver lock-delay` | the grace after the idle blank | the settings daemon's (M22.19): no grace, the lock at the delay the person chose within one to fifteen minutes (decision 0340) |
| `org.gnome.desktop.lockdown disable-lock-screen` | no lock at all | always on (D6) |
| `org.gnome.desktop.screensaver user-switch-enabled` | the switch-user button | no button (D2) |
| `org.gnome.desktop.notifications show-in-lock-screen` | notifications on the lock screen | D1 |

There is no command line: the compositor starts the lock screen as
`/usr/lib/atomos/atomos-shell lock`, the desktop shell's program with its role
as the one argument (Q-641), and nobody else may.

## 7. Translations

The lock screen's messages are in the desktop shell's domain, `atomos-shell`,
taken from gnome-shell's catalogues and, for the failure, from GDM's:

| Message | Taken from |
|---|---|
| "Click or press a key to unlock", "Unlock Window", "Cancel", "Password", "Authentication error", the date `%A %B %-d` | `gnome-shell.mo` |
| "Sorry, password authentication didn't work. Please try again." | `gdm.mo` |
| "Too many failed attempts. Try again in %d minute(s)." | atomos's own (the login daemon's lockout, M6.27): comes into the shell's template with M22.109, which translates it in every shipped language as R9.5 says (a GNOME catalogue, the memory over them, or atomos) |

Of gnome-shell's 91 languages, 53 have all seven taken messages, 38
part of them (measured 2026-12-21 from Debian 13's catalogues with
`msgunfmt`); the desktop shell's translation test is to list the gaps. Nothing is
dropped with what the port leaves out: the switch-user, MPRIS, swipe and
parental-controls messages are simply not taken.

## 8. Upstream's `main`

gnome-shell's `main` branch of 2026-12-21 against 48.7, as far as the
lock is concerned:

- `_setLocked` reads the inhibitor again, and `_syncInhibitor` counts a
  shown lock screen as ready: the inhibitor still follows the scene, not
  the screen (F1).
- `_prepareForSleep(true)` cancels the unlock dialog (F8); an idle lock
  is not started while a sleep is prepared.
- `lock()` no longer gives up when it cannot grab ("Unable to lock"), as
  here (F3).
- The lock screen shows MPRIS players (D4) and escapes notification
  titles' markup (with D1).
- The prompt gains a menu of unlock methods, web login and a parental
  controls shield (malcontent's timer): not ported; the login daemon
  decides how a person authenticates.
