# 0209 -- Work that writes holds the session off through GTK's path, asks before its last window closes, and shows its progress in the dock

**Date:** 2026-12-21 · **Status:** amended; accepted (roadmap M12.39 and
M12.40, the app side of M12.33) · **Amends:** [decision
0140](0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md)
· the owner's operations decisions of 2026-12-20, Q-629 (Q-b, Q-c) ·
**Amended by:** [decision
0335](0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md):
for a kind that runs in the operations service the app holds nothing off
and does not ask before its last window closes; the inhibitor and the
question stay for kinds not yet moved;
[0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md)
(2026-12-31, item 3: every inhibition held is a fact that its program is at
work, which atomos never chooses to end, freeze or page out for want of
memory, 0464 item 1)

## Context

Decision 0140 made long work one operation of the kit's application. It
held the application while work ran, inhibited the session's logout through
`gtk::Application::inhibit` once an operation had been shown -- any
operation, one that only read for a view as well -- and left the dock's
progress for later: the kit was to say nothing on the bus until R14.2's
amendment was recorded.

On 2026-12-20 the owner decided three things for the whole desktop (Q-629):

- **Q-c, inhibition as a standard of the desktop, through the kit.**
  Running file operations hold suspend off and make logout and shutdown
  ask; media playback, slideshows and web video hold idle and suspend off
  while they play; one kit interface, no path per app.
- **Q-c, closing an app while its file work runs asks**: "Still running:
  copy of ... [Keep running] [Cancel operations] [Back]"; closing a video
  or music app asks nothing.
- **Q-b, the dock's progress** is the standard `com.canonical.Unity.LauncherEntry`
  over D-Bus, the combined progress of all of an app's running operations,
  weighted by bytes; the dock accepts it only from the app the broker
  identifies.

Since then decision 0150 has recorded R14.2's amendment: GDBus in every
process with a GLib main loop.

The atomos Desktop has no GNOME session manager yet. In GNOME,
`gtk_application_inhibit` reaches `org.gnome.SessionManager`, which holds
the app's inhibitions, lists the busy apps in its end-session question, and
forwards LOGOUT and SUSPEND to logind as `shutdown` and `sleep` block
inhibitors (`gsm-systemd.c`). GTK 4.18, read from Debian's `libgtk-4.so.1`,
asks `org.gnome.SessionManager`, `org.xfce.SessionManager` or the portal's
`org.freedesktop.portal.Inhibit`, and for IDLE with a window also the
compositor's `zwp_idle_inhibit_manager_v1` on the window's surface. On
Wayland it hands the app a cookie of its own whatever the session answered
-- a refusal is a warning on standard error -- so an app cannot tell
whether anything holds. logind is what the machine's own sleep and
power-off honour -- the standby power-off after an hour among them (R21.4,
M19.9, M22.16).

## Decision

### The kit's inhibitor (M12.40)

`atomos_desktop_kit::inhibit::Inhibitor::hold(application, window, reason,
why)` holds what `reason` names off until the inhibitor is dropped (R23.15):

| `Reason` | GTK's flags | Who uses it |
|---|---|---|
| `Writing` | LOGOUT, SUSPEND | operations that write, a recording |
| `Playing` | IDLE, SUSPEND | a medium playing: video, music, a slideshow, a recording played back |
| `Unsaved` | LOGOUT | a document with changes not saved |
| `KeptAwake` | IDLE, SUSPEND | the person's keep-awake toggle in the quick settings (roadmap M12.41) |

*Amended 2026-12-25* (roadmap M12.41, block keepawake): the table gains
`KeptAwake`, a person's own request that the screen stay on and the
machine awake -- the quick settings' keep-awake toggle, as GNOME's
Caffeine extension holds it. It asks the session for `Playing`'s flags;
the variant names the person's choice in the code that holds it, and on
the bus the reason's words tell it apart from a medium playing. The shell
holds it with the kit's inhibitor like every app, in the top bar's
application and with no window -- the choice is the session's, not a
window's surface's --, and lets it go when the toggle is turned off or the
shell's component ends.

*Amended 2026-12-31* (decision 0464 item 3): the memory steward reads every
inhibition held, whatever its reason, as a fact that the program holding it
is at work, which atomos never ends, freezes or pages out for want of
memory.

- **GTK's standard path alone** (the owner's Q-c: "GtkApplication's
  inhibit ... via the standard portal/session path"). The inhibitor calls
  `gtk::Application::inhibit` with the reason's flags, the app's words and
  the window where there is one; the session -- its session manager or the
  Inhibit portal -- holds it, asks before it ends, and forwards it to
  logind for the machine, as gnome-session does. An app asks nothing of
  logind itself: it needs neither the system bus nor polkit's
  `inhibit-block-*`, which per-app confinement (M22.3) and least privilege
  keep from it, and every inhibition is held once, not once by the app and
  once more by the session's forwarding.
- **Released on every path.** The inhibitor owns GTK's cookie and gives it
  back in its `Drop`: a window closing, an early return and a panic
  unwinding all let go; the process's end closes its bus connection, and
  the session manager lets go of what that connection held. It holds its
  application weakly.
- **An application not registered** has no session to ask -- GTK fails an
  assertion and crashes on one -- and asks nothing. One whose session
  refuses holds nothing, which GTK warns of; either goes on unheld.
- **The apps on it.** The operations model holds one `Writing` inhibitor
  while work that writes runs; the Sound Recorder holds `Writing` while it
  records -- before, `SUSPEND` alone, so a logout lost the recording -- and
  `Playing` while it plays a recording; the Text Editor holds `Unsaved`
  while a page is modified. Their own inhibit code went, and a contract
  check (`check_kit_inhibitor`, with its breakers) fails any other call of
  GTK's inhibit, or `Inhibit` asked by name, in the kit and the crates on
  it. (*Amended 2026-12-23*, roadmap M0.86, decision 0259 §14: the check
  gave way to a construction -- GTK's `inhibit` and `uninhibit` refused by
  their resolved paths in `clippy.toml`, the kit's inhibitor alone
  excepted; an `Inhibit` asked by name over D-Bus has no construction yet
  and is held by review.)

### Operations: what holds off, and the question at closing (M12.39)

- **An operation has a scope**, `operations::Scope::{View, Write}`: what
  0140 called the work of a view and the work that writes, which the
  Archive Manager had as its own type and is now the kit's, given to
  `Operations::start`.
- **Only work that writes holds anything off**, once some of it has been
  shown (0140's one second), until the last of it ends. Reading an archive
  to show it loses nothing to a logout or a suspend. This amends 0140, which
  inhibited the logout for any operation shown.
- **Closing the app's last window while work that writes runs asks**, in
  every kit app through the kit: `program::application` connects the
  question to every window's close request, which runs before the window's
  own class handler. An `AdwAlertDialog` says "Operation(s) Still Running",
  that the work can keep running after the window closes and that a
  notification tells when it has ended, and lists the work in the
  indicator's rows -- pie, title, status, Cancel -- kept current; its
  answers are **Keep Running** (suggested, the default: the window closes and
  the work runs on, 0140's hold and notification), **Cancel Operation(s)**
  (destructive: the window closes, then every operation is cancelled --
  the close is the cause, so the window's close request runs before any
  work hears of the cancel, and work that ends at once ends as the close)
  and **Back** (the close response, Escape: the window stays). The owner's
  "Cancel operations" stays beside "Back", so that "Cancel" never means
  "dismiss" here.
  - It is asked only by the last window shown: with another open, the work
    stays in sight.
  - It is asked only about work that writes: an app that only plays or
    shows closes at once (the owner: media apps just close).
  - Work that ends while it is asked makes it moot: when none is left, it
    goes and the window's close is requested anew -- it closes, or asks
    about work that writes started in the meantime. The question is told
    of each end by the operations model itself; it connects no handler of
    its own to the operations it names.
  - **Work for a view stops with the app's last window shown**, in every
    kit app through the kit: as the last window shown hides or leaves the
    application, the kit cancels the work for views, which nobody is left
    to see; work that writes runs on as the question allowed. Only the end
    of work that writes is told in 0140's notification.
  - Quitting (`program::quit`, Ctrl+Q) closes every window through its
    close request, so it asks over the last window; quitting again while it
    is asked closes the question and asks it anew.

### The dock's progress (the app side of M12.33)

- The operations model weighs each operation by its size: an operation
  says its bytes with `Operation::progress_in_bytes(done, total)`, and the
  aggregate is the bytes done of all the bytes -- an operation of unknown
  size weighing the mean known size, or one where none is known. The
  indicator's pie and the dock show the same aggregate (one way).
- The kit emits `Update(s app_uri, a{sv} properties)` on
  `com.canonical.Unity.LauncherEntry` from the application's own object on
  the session bus, `app_uri` `application://<id>.desktop`, with `progress`
  and `progress-visible`, while the indicator shows work that knows how far
  it is; in whole percent, sent only when the percent changes or the
  progress shows or goes. No `count`: docks draw it as a badge of unread
  things. Checking the sender is the dock's and the broker's (M12.33).

### Tests

`atomos_desktop_testkit::session::Services` serves fakes of the session
manager and the notification server on the display's own session bus; the
session manager's fake holds an inhibition from its `Inhibit` until its
cookie is given back, and can refuse. The window tests read what it holds.

## Alternatives

- **logind asked by every app as well** (this decision's first form). It
  put the holder's name at logind before a session forwards anything, but
  it is a departure from the owner's Q-c: every app process would need the
  system bus and polkit's `inhibit-block-*`, against per-app confinement
  and least privilege, and once the session forwards GTK's inhibitions,
  logind would hold two inhibitors for every reason. The independent
  review of 2026-12-21 raised it; the kit now takes GTK's path alone.
- **`delay` mode at logind**, when the session forwards. A delay inhibitor
  only buys up to `InhibitDelayMaxSec` before sleep; a write half done
  after a suspend of hours is what the owner asked to prevent. GNOME's
  session forwards in `block` mode. The lid switch still suspends: logind's
  `LidSwitchIgnoreInhibited=yes`.
- **Inhibiting for every operation shown**, as 0140 did. Work for a view
  loses nothing to a logout or a suspend and would keep a laptop awake for
  a folder being listed.
- **Asking at every window's closing.** With another window of the app
  open nothing is lost, and the question would be noise.
- **"Cancel" as the destructive answer.** In GNOME's dialogs "Cancel"
  dismisses; beside the owner's "Back" it would be read both ways.
- **A `count` in the dock**, as M12.33's row first said: docks draw it as
  a badge of unread items, which running work is not.
- **The dock's progress after the shell's dock.** The app side has a
  reader to be tested against -- the test reads the signal from the bus as
  a dock does -- and the owner's Q-b decided the mechanism.
- **A real session manager in the window tests.** There is none of the
  atomos Desktop's yet, and a test must not hold the build machine's sleep
  off; the fake keeps the session manager's D-Bus contract.

## Consequences

- Every kit app holds the session off the same way, and a new reason is a
  variant and a row of the table above.
- An app says the scope of each operation it starts, and its byte sizes
  where it knows them, or the dock's progress counts it as an average.
- **Amended 2026-12-23** (roadmap M22.94, block endsession): the session's
  part is built and holds them -- `atomos-session-manager`, laid in the
  desktop image, serves `org.gnome.SessionManager`'s inhibit subset as GTK
  asks it and asks logind for each inhibition as one `block` inhibitor in
  the app's name with the mapping below, so the sentence that follows
  describes the image before it. The mapping is atomos's own, this
  record's table, not gnome-session's, which takes one `sleep:shutdown`
  block for suspend alone; whether the session's end maps to nothing at
  logind -- the session asks before it ends -- is before the owner (the
  coordinator, 2026-12-23). Two things still wait. The shell's
  end-session dialog: until it is laid, an end held off by an app is
  refused rather than asked; a dialog that lists busy apps is told to
  stay open a minute beyond the question's own time, so the session
  closes it unanswered before a countdown could end the session. And
  polkit: on today's image an app's inhibition holds nothing at logind
  until atomos's authority answers for polkit (01-authority) -- logind
  refuses a `block` inhibitor to a process other than root without
  polkit's daemon, which no image has -- and an idle suspend needs the
  same; the session manager says each refusal in the journal.
- **Amended 2026-12-28** (roadmap M22.94, block sessionends; the owner,
  2026-12-27 15:26, D-20261227-1526-19, answering cl3-1): a logout,
  power-off or restart with nothing held off comes at once, whoever asks
  and in whichever of gnome-session's `Logout` modes but `force`, which
  never asks; only an end that an app's work holds off -- `Writing` or
  `Unsaved`, this record's table, which has every app with running or
  unsaved work hold `LOGOUT` -- is asked of the person. Nothing is lost
  unasked so, as no work an app holds open goes without an inhibition
  (this round's reading of the table, which says "asks first" of the held
  case and nothing of the unheld one). Until the shell serves its
  end-session dialog (uiportshell4, on the own UI library), such an end
  is refused naming the busy apps -- the one departure left, this
  record's form of 2026-12-23 -- and the shell's menu does not offer it:
  under Restart, Power Off and Log Out it names each app by its desktop
  entry's name, with its own reason and what to do next. logind's own
  refusal of an end is passed on by its own name; an end logind did not
  answer is refused with the session manager's own error.
- **Until the session holds them, the apps' inhibitions reach nothing** but
  the compositor's idle inhibitor of a window that plays. The session's
  part -- the atomos Desktop's session (M22.16, in place of gnome-session)
  or the Inhibit portal (M22.44) serving GTK's request, its end-session
  question listing the busy apps, and the forwarding to logind in `block`
  mode with this record's own mapping (LOGOUT to `shutdown`, SUSPEND to
  `sleep`, IDLE to `idle`) -- is row M22.94, a blocker of the laptop
  desktop image: the image does not count as usable until the apps'
  inhibitions hold, so nothing ships in the gap (the coordinator,
  2026-12-21).
- The check on a running machine -- an inhibition of a kit app that writes
  listed by `systemd-inhibit --list` through the session's forwarding, gone
  after -- needs M22.94 and a desktop machine image (M12.1, block
  "desktopmachine"), and is part of stage 3 there.
- At the smallest window (360 by 294) libadwaita has no height to stack the
  question's three answers and shortens their labels side by side; in a
  window of a usual height they stack in full.
