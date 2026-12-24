# 0140 — Long work of every app is one kit operation, shown by one indicator, and work that writes outlives its window

**Date:** 2026-12-20 · **Status:** amended; accepted · **Amended by:**
[decision
0209](0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md):
only work that writes holds anything off, at logind and in the session;
closing the last window asks while it runs; the dock's progress is emitted,
weighted by bytes; [decision
0335](0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md):
work that writes runs in the operations service, beyond the app, which holds
nothing for it; the kit's operation stays the one face of it in the app

## Context

Before the desktop's unification each app showed its long work in its own
way. The Archive Manager, a port of File Roller 44.8, had a `GtkActionBar`
at the bottom of its window with the operation's message, a progress bar
and Stop (`win.stop`, Escape), and closing the window stopped every
operation in it, a half-written file removed. The Text Editor was to load,
save and print large files in its own way again. The owner asked on
2026-12-20 for "one central, Nautilus-like operations indicator,
everywhere", with long operations and loading states shown in it.

GNOME Files is the model and the only GNOME app that has one: since GNOME
46 its indicator sits at the bottom of the sidebar
(`nautilus-progress-indicator.c`), lists up to four operations with a
progress pie, opens a popover with each operation's progress and Cancel,
keeps a finished operation about three seconds, holds the application and
inhibits logout while operations run, and says a result in a toast with
one action. Its file operations continue when the window that started them
closes. GNOME has no system-wide indicator: Ubuntu's dock shows progress
through Unity's `com.canonical.Unity.LauncherEntry`, which GNOME refused
upstream. The HIG shows a spinner only after about three seconds and a
progress bar beyond about thirty, recommends no progress windows, and puts
background work in a thin `.osd` bar.

The kit is Apache-2.0 and derives from no GNOME code (decision 0103), has
no `unsafe` and therefore no Rust base class or GObject interface of its
own (R6.3), and may not speak on the session bus on its own account until
R14.2's GDBus amendment is recorded as a decision.

## Decision

Long work is the kit's, in `atomos_desktop_kit::operations` (the rulebook,
R23.5; K5 of the unification):

- **One model per application.** `program::application` makes the kit's
  own subclass of `adw::Application`, `AtomosKitApplication`, which carries
  the app's `Program` and its one `Operations`, a `gio::ListModel` of the
  operations shown. Every window of the app shows all of its work, and a
  kit widget finds the program and the operations from the window it is in;
  nothing is held in state of the process's own beside GTK's.
- **One operation per piece of work.** `Operations::start(title)` returns
  an `Operation`: its title, a status line (`say`), a fraction or none
  (`progress`; none is indeterminate), a state -- `Running`, `Finished`,
  `Failed`, `Cancelled` -- and a `gio::Cancellable` the person's Cancel
  cancels. The app ends every operation it starts, whatever happens.
- **One indicator, two placements.** `operations::Indicator` is placed at a
  header bar's end, just inside the primary menu, showing one pie of all
  the work (the mean of the fractions known, a spinner where none is), or
  at a sidebar's bottom, listing the first three operations by pie and
  title with an ellipsis for more. Either opens a popover of every
  operation shown, with its pie, title, status and Cancel. In a window with
  a sidebar the sidebar placement is used while the sidebar shows, and a
  header placement above the content while it is hidden (R23.1).
- **One second, three seconds.** An operation is shown once it has run for
  one second and stays three seconds after it ends.
- **The application held.** While any operation runs the application is
  held (`gio::Application::hold`); once one is shown, the session's logout
  is inhibited (`gtk::Application::inhibit`, "Operations are running"), so
  that work under a second never asks the session to wait. Work that ends
  while no window of the app is shown is told in one notification, sent
  when the last operation ends: one by its title and how it ended, several
  by their count. Cancelled work is not told: cancelling is the person's
  own doing, their window's closing or the app's quitting.
- **Writes run on, views stop.** Closing a window stops the work that
  serves its view -- reading an archive, testing it, opening a member,
  finding what an extraction would replace -- and lets the work that
  writes -- extracting, adding, deleting, renaming, saving as -- run to its
  end, its end said by the notification. Quitting (`program::quit`) cancels
  every operation still running once no window is left, and the
  application ends when the last has ended.
- **Results as toasts.** A result is a toast with one action ("Show the
  Files", "Open the Archive"), a newer toast replacing the one shown; a
  failure is said as R13.2 says it, and in the indicator.
- **The dock waits.** The model exposes its aggregate -- `count`,
  `fraction`, `determinate`, `active` -- for the dock. The kit emits
  nothing on the bus until R14.2's amendment is recorded; the dock's
  progress through `com.canonical.Unity.LauncherEntry` is roadmap M12.33,
  with the shell's dock.

The test kit's `operations::violations` fails a window with a progress bar
of its own outside the indicator and without `.osd`, or an indicator
outside the place its placement names.

## Alternatives

- **A progress bar in each app's window**, as File Roller had. Each app
  would draw, place and word its progress anew, and work of a window
  nobody looks at would be nowhere to be seen. It is what the owner asked
  to end.
- **A modal progress dialog.** It blocks the window for the length of the
  work, and the HIG recommends against progress windows; File Roller's
  long operations raised its window and took the focus (upstream issue
  250, the port's F30).
- **Stopping everything when a window closes**, as File Roller did. It is
  simpler -- no hold, no notification -- but a person who closes a window
  after starting an extraction of several gigabytes expects the files, as
  Files and every other file manager give them; and a write stopped half
  way has cost the time and produced nothing. Work that only serves the
  window's view has no one to serve once it closes, so it stops.
- **One indicator for the whole system**, in the shell. GNOME has none, the
  shell does not exist yet, and a person looks for the progress of an
  app's work in the app first. The dock's progress (M12.33) adds the
  system-wide view later, from the same model.
- **The dock's progress now, through `com.canonical.Unity.LauncherEntry`.**
  It needs the kit to emit a D-Bus signal of its own, which waits for
  R14.2's amendment, and a dock to read it, which waits for the shell
  (M22.13); emitting it before either would be code nothing tests against
  a reader.
- **The HIG's three seconds before anything shows.** One second is enough
  for nothing short to flash, and tells the person sooner that something
  long runs.

## Consequences

- Every app's long work looks, cancels and ends alike, and an app adds an
  operation in a few lines; the Archive Manager's action bar, Stop and
  Escape went, and the Text Editor, Files and Help's search index take the
  same model.
- An app must sort its work into what serves the view and what writes, and
  must end every operation it starts, or the application is never let go;
  the Archive Manager says it with its session's `Scope::View` and
  `Scope::Write`.
- A write's end may be said only by a notification, which the person may
  not see at once; its failure is said there, in words.
- The kit's application subclass is what every app runs as. Reversing the
  decision means taking the operations off it again and giving each app its
  own progress back; the dock's progress depends on the model staying.
