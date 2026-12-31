---
type: explanation
area: desktop
offscreen: [Copying a secret, How the parts fit together, What is still to come, Related]
awaiting:
  Notifications: M22.12
---

# The desktop shell

The desktop shell is what surrounds the apps: the bar along the top of the
screen, the activities overview, the dock and the window switcher. It is
GNOME Shell's layout, rewritten in Rust on GTK 4, with one part left out:
the grid of all apps. The dock holds every app instead.

{{#picture shell-overview}}

## The top bar

The bar runs along the top of every screen. At its left, **Activities**
shows one dot for each workspace, the current one wider; clicking it, or
the Super key, opens the overview. In its middle, the **clock** shows the
day and the time, and follows the minute exactly, a change of the time or
the time zone included.

{{#picture shell-top-bar}}

Clicking the clock opens the **date menu**: the month's calendar with
today marked, buttons for the month before and the month after, and the
date written out in full.

{{#picture shell-date-menu}}

## The quick settings

At the right end of the bar sits the **system menu**: its icons show the
battery's charge -- or a power symbol on a machine without a battery --,
the volume, a crossed-out bell while **Do Not Disturb** is on, and a
coffee cup while **Keep Awake** is on. Scrolling over the volume's icon
turns the sound up or down, two percent a step. With
*show-battery-percentage* set in the desktop's settings, the charge is
shown beside the battery as a number too. A click opens the quick
settings, laid out as in GNOME:

- **The system row** at the top: the battery's charge (a click opens
  Settings), the **Settings** button, and the **power button**, which
  opens the power menu below the
  row, with **Suspend**, **Restart…**, **Power Off…** and **Log Out…**.
- **The volume slider** of the sound's output, its icon showing headphones
  where they are what plays. Clicking the icon mutes the sound and
  clicking it again brings it back; dragging the slider to nought mutes it
  too.
  Where there is more than one output -- speakers and a headset, say --
  the arrow at its end opens a list of them, and the one chosen plays
  from then on.
- **The microphone's slider**, shown only while an app records -- the
  level meter of Settings' Sound page too, which listens to the
  microphone while it shows -- with the same icon, list and muting.
- **The brightness slider**, on a machine whose screen has a backlight.
  Dragging it sets the brightness as you go; the arrow keys move it by
  the same steps as the brightness keys, twenty from the darkest to the
  brightest, steps the eye sees as equal.
- **Do Not Disturb**, a button that holds back the banners of every
  notification but an urgent one; the notifications are kept all the
  same.
- **Keep Awake**, the button with the coffee cup beside it: while it is
  on, the screen is not dimmed or blanked and the machine does not
  suspend for your absence, as GNOME's Caffeine extension does. The cup
  in the bar says it is on, and its tooltip says so in words. It is off
  again at your next login and after the shell restarts: keeping a
  machine awake longer than you meant to costs its battery, and leaves an
  unlocked screen in front of whoever passes by. It holds off only what
  your absence would do: closing a laptop's lid still suspends it where
  it would have without Keep Awake. Ending your session once it has
  stayed locked for 24 hours, as at logging out, so that your keys leave
  memory while the machine runs on, is planned (roadmap M22.16).

{{#picture shell-quick-settings}}

The menu is used by the keyboard as by the pointer. Tab moves between its
buttons in their order and the arrow keys between its rows, Space or
Enter presses one -- the power button opens its menu, the first entry
taking the focus -- and Escape closes the power menu first, then the
quick settings. The menu fades in as it opens, as the date menu does,
unless animations are turned off.

{{#picture shell-power-menu}}

Each setting has one owner, and the menu only shows and asks it: the
brightness, the battery and the volume are the settings daemon's -- the
one part of the desktop that speaks to the sound server for the shell --,
Do Not Disturb is yours, kept with your other settings of the desktop
and followed by the notification daemon, suspending is the system's,
keeping awake is yours -- the shell asks the session to hold the blanking
and the suspend off, as every app does while it plays a video, and lets
go when you turn it off --, and restarting, powering off and logging out
are the session's, which asks first where an app is still busy. The
settings daemon is in no image yet (roadmap M22.72): until it is, the
menu shows no brightness, battery or volume, as it does for any owner
that is missing. What the
menu shows is what each owner said, so a brightness key pressed while the
menu is open moves its slider too, and a volume changed in Settings moves
the volume's slider. Where an owner is missing, its part of the menu is:
no volume where the sound server is not reached, no slider without a
backlight, no Restart, Power Off or Log Out until the session's manager
has answered that the session may end; where the system cannot suspend,
Suspend is shown greyed, with the reason why (roadmap M22.377); and no
power button where it would offer nothing.

{{#picture shell-quick-settings-desktop}}

```text
  quick settings   --brightness, battery,
  (in the top bar)   volume--------------->  the settings daemon
                                               |  the volume
                                               v
                                             the sound server (PipeWire)
                   --Do Not Disturb------->  atomos-notifications
                   --Suspend-------------->  logind (the system)
                   --Restart, Power Off,
                     Log Out-------------->  the session's manager
                   --Settings------------->  started by D-Bus activation
                   --Keep Awake----------->  the session's manager, which
                                             holds it at the system
```

## The activities overview

The Super key opens the overview and closes it again. Escape clears what
is typed in the search, and with nothing typed closes the overview. In the
overview:

- **Every window** of the current workspace is shown side by side, scaled
  down, each with its app's icon and its title under it, as GNOME arranges
  them. A click takes you to that window.
- **The window under the pointer** is lifted a little, outlined in the
  accent colour, and shows a **close button** on its top-right corner;
  clicking the button asks the window to close, and the overview stays
  open. Without the pointer, the arrow keys, Tab and Shift+Tab move the
  same highlight from window to window, and Enter takes you to the window
  highlighted.
- **A search entry** sits on top. Type, and the apps whose names match are
  shown, the results of the other apps under them. Enter opens the first,
  marked by a lighter band: the first app, or where no app matches, the
  first result -- a folder of yours too. Pressed before the results of
  what you typed have come, Enter waits for them, a spinner turning
  meanwhile. Typing right after Super goes into the search, every letter
  in the order typed, as in GNOME.
- **The workspaces** are shown as a strip of small pictures once there are
  more than two of them, and while you drag a window; a click switches to
  one.
- **The dock** runs along the bottom: every app, a dot under each that
  runs, and under an app that reports progress -- a download, a copy -- a
  bar of how far it got, with a count where the app gives one. A click
  starts the app, or brings its window to the front where it runs. The
  dock is shown in the overview only: it slides in from below as the
  overview opens and out again as it closes, and while you work in an app
  it is out of the way. Clicking it as it slides in counts where it
  comes to rest. While you search it slides out below too, leaving
  the screen to the results, and comes back when the search is empty
  again.

<!-- The dock slides out as the overview closes once the shell keeps the
     overview's window mapped while it is left (the firstoverview block,
     which this text lands after); until then it vanishes at once. -->

{{#picture shell-overview-search}}

## Workspaces

There is always one empty workspace after the last that holds a window,
as in GNOME: put a window on it, and a new empty one appears; a workspace
left empty goes once you leave it. The desktop slides from one workspace
to the next, the same slide whatever took you there, and a slide asked
for while one is under way turns from where the desktop is. With
animations turned off, the other workspace is simply there.

- **On the keyboard**, Super+Page Down and Super+Page Up go to the next
  and the previous workspace, Super+Home and Super+End to the first and
  the last; with Shift held, the window with the focus comes along.
- **Three fingers** on a touchpad, moved left or right, move the desktop
  under them, the next workspace coming in beside it. Let go past half
  way, or with a flick, and it goes on to that workspace at the speed of
  your fingers; let go before, and it goes back. Three fingers up open
  the overview under them, and down close it again.
- **The dots** at the left of the top bar follow the desktop as it moves:
  the dot of the workspace coming in grows as the other shrinks.
- **In the overview**, drag a window onto a workspace in the strip to move
  it there, or into the gap between two -- or onto the left edge of the
  first -- to give it a new workspace of its own there; the strip shows
  while you drag, however many workspaces there are, and a bar marks the
  gap. Let go anywhere else, and the window goes back. Turning the mouse
  wheel over the overview goes to the workspace before or after, and two
  fingers on a touchpad moved left or right move the workspaces under
  them, as three fingers do.
- **A second display** shows its windows on every workspace, as GNOME
  does by default: only the primary display, the one with the top bar,
  changes workspace.

{{#picture shell-workspaces-under-the-fingers}}

## The window switcher

Alt+Tab switches between apps, not between windows, as in GNOME: a
quick Alt+Tab goes straight back to the app used before; held a moment
longer, a popup in the middle of the screen shows one picture for each
running app, most recently used first, with a small arrow under an app
that has several windows. While Alt is held:

| Key | What it does |
|---|---|
| Tab, Shift+Tab | the next app, the one before |
| the key over Tab (Alt+\`) | the next window of the same app; with Shift, the one before |
| Left, Right | the app, or the app's window, beside the one chosen |
| Down | the chosen app's windows, in a row of their own below |
| Up | back from the windows to the apps |
| W or F4 | while the windows are shown, close the chosen one |
| Q | close every window of the chosen app |
| Enter or Space | switch now |
| Escape | cancel: nothing changes |

An app with several windows, chosen for half a second, shows its windows
below by itself; Down then chooses among them. Let go of Alt to switch.
An app chosen without a window of its own chosen brings the one you used
last. A window that closes while the popup is
shown leaves it, and the choice moves to the next.

{{#picture shell-switcher}}

## What the apps add

Apps can add to the desktop shell, each in one place made for it:

- **Live items** in the top bar, right of the clock: a timer of the Clocks
  that runs, a stopwatch, an alarm that rings, and the next alarm with the
  time it rings at. Each shows its icon and its time, which the desktop shell
  counts itself, or its name where it has none; a click opens its
  buttons -- pause, resume, reset, stop, snooze -- which the app carries
  out, so that a timer paused in the top bar is paused in the Clocks too.
- **Entries in the date menu**, under the month: the Clocks' world clocks,
  each its city and its time, and the weather of the place Weather shows.
  The menu shows what it was told last at once, and asks the apps again
  as it opens.
- **Search results** in the overview, under the apps, each app's results
  under its name and icon:
  - your files whose names match, under the Files' name and icon, and
    the Weather's places;
  - the Calculator's answer to a calculation or a conversion of units you
    type, such as `2*(3+4)` or `1 inch in cm` -- units by their English
    symbols, the words `in` and `to` alike; currencies are not converted
    yet;
  - the Clocks' places and their time there now, by a city's name, as
    `time in Berlin` or by a time zone such as `Europe/Berlin`;
  - the Settings' pages whose names, descriptions or search words match.

  Click a result to open it in its app -- a file as Files opens it, a
  calculation in a new tab of the Calculator, a place among the Clocks'
  world clocks, a page of the Settings; click the app's name to open the app's own search with what
  you typed. An app that does not answer within a second is left out of
  that search. The Calculator works out what you typed in a helper of its
  own that can open no file, make no connection and start no program, so
  that nothing typed there reaches anything else.

The files come from your search service, which knows the name of every
file and folder in your home -- not what is in them -- and keeps up with
each one made, renamed or removed as it happens:

- **Every name in your home is found**, and in the file systems of your
  own mounted inside it. Hidden files and folders, whose names start with
  a dot, are found too, after all the others.
- **Some folders are left out**, with everything in them, as nothing you
  look for is there and much of it changes all the time: a repository's
  own records (`.git`, `.hg`, `.svn`, `.bzr`, `.jj`), the packages a
  project fetched (`node_modules`), your caches (`~/.cache`), the trash
  (`~/.local/share/Trash`), and every folder that says it is a cache by a
  `CACHEDIR.TAG` file, as a build's output folder does. A stick or a
  shared folder mounted in your home is left out too: it is not yours
  alone.
- **The names are kept** in `~/.cache/atomos/search/names`, readable by
  you alone, so that a search answers at once when you log in while your
  home is looked through again. Removing the file costs nothing but that
  first look.

{{#picture shell-live-items}}

{{#picture shell-date-menu-entries}}

{{#picture shell-search-providers}}

Only the apps installed with the system can add to the desktop shell: an app
installed in your home cannot place anything in the top bar or among the
results. The desktop shell asks no app that is not running for its live items --
an app with something running stays running -- and nothing is asked over
and over: an app says when its items change.

```text
  the Clocks, Weather, Files ...           the desktop shell
  (each declares what it adds        --->  top bar: live items
   in its desktop entry)              <--- date menu: asks as it opens
                                      <--- overview: asks as you type
  a button the desktop shell shows    ---> the app carries it out
```

## Notifications

Apps send notifications to a daemon of their own,
`atomos-notifications`, through either of the two standard ways: the
freedesktop.org Desktop Notifications Specification, version 1.2, which
most programs use, and GTK's own, which `GNotification` uses. The daemon
keeps the list and the count of unread notifications, and writes them to
disk within a second of a change -- at most once a second, so that an
app sending without pause cannot wear the disk -- and before it stops. A
restart of the desktop shell or a log-out loses none of them; a crash of
the daemon itself loses at most the last second.

What the daemon keeps is bounded, so that a misbehaving app cannot fill
the screen or the disk: a title of 512 bytes, a body of 4096, three
buttons, 32 notifications for each app and 256 in all, the oldest going
first. A notification's text may be bold, italic or underlined, as the
specification allows; any other markup an app sends is removed before the
desktop shell sees it. An app can replace or withdraw only its own notifications,
and only the desktop shell may read the list or act on it. Notifications kept from
an earlier session belong to no app any more: you dismiss them.

## Copying a secret

Text you copy in one app pastes in another, by Ctrl+C and Ctrl+V, by
selecting it and pressing the middle mouse button, or by dragging it.
The desktop may keep an ordinary copy, but never one marked as a secret.

An app of atomos marks what it copies as a secret, such as a password
you reveal with the eye button of a password field and then copy or cut,
or the code of a Wi-Fi network in Camera. A marked copy pastes as any
other, so that you can paste a password where it is asked for, but a
clipboard history never keeps it. The desktop counts as a secret, too,
what you copy or select in a field that tells it that it holds a
password, a PIN or hidden text.

The desktop itself looks after a secret on the clipboard, the same for
every app (decision D-20261227-2253-3); no app keeps a timer of its own:

- Two minutes after you copy a secret, it is taken off the clipboard, as
  the lock takes everything off: pasting it then pastes nothing.
- An app gets a secret only after you pressed a key or a mouse button in
  it since the copy was offered to it: an app that reads the clipboard by
  itself as you switch to it with the keyboard or the overview reads
  nothing of a secret, while Ctrl+V or the menu's Paste pastes it as ever,
  as a middle click pastes a secret you selected. A click that switches to
  an app counts as your act in it: an app that reads the clipboard as you
  click into it gets the secret.
- Text you select in a password field pastes with the middle mouse button
  only within the app it was selected in.

While a password field hides its password, Copy and Cut do nothing there,
and a middle click pastes only its dots. Once revealed, its selection goes
to the middle mouse button within its own app alone, and can be dragged,
which the app cannot mark.

In Chromium, Copy, Cut and dragging do nothing in a password field. But
selecting a password there hands the password itself, unmarked, to the
middle mouse button. Whether another app you middle-click in can paste
it depends on Chromium telling the desktop that the field holds a
password, which has not been checked yet. A password a page shows in the
clear, after you press its eye button, is ordinary text. What Chromium's
own password manager copies is not marked on Linux, so it counts as
ordinary text. Chromium is there for testing until the desktop's own
browser comes, which marks the passwords it copies as the apps of atomos
do.

## How the parts fit together

Each part of the desktop shell is a process of its own, so that one that fails
does not take the others, or your apps, with it:

```text
  the system's service manager, with your session
     |  starts each as you, and again whenever one ends by itself
     +--> atomos-shell panel      the top bar, the date menu and the
     |                            quick settings
     +--> atomos-shell overview   the overview's search, workspaces,
     |                            window titles and dock
     +--> atomos-shell switcher   Alt+Tab's popup

  the session bus
     +--> atomos-notifications    the list, the unread count, Do Not Disturb
```

Each part is a service of its own, `atomos-shell-panel.service`,
`atomos-shell-overview.service` and `atomos-shell-switcher.service`, run
as you in your session and started once the compositor serves; the
compositor starts none of them. Each connects to the compositor twice: an
ordinary connection, for drawing its window, and a private one, over which
it learns the windows' titles and apps, the workspaces, which window has
the focus, and where in the overview each window is shown. The compositor
grants each its part by the service the process runs in -- something only
the system can set up, not you or an app -- so no app can open that
private connection, and the windows' pictures never leave the compositor:
the overview's scaled-down windows are drawn by the compositor itself,
with the desktop shell's titles and dock drawn over them.

A part that ends by itself -- a crash, or its connection to the compositor
lost -- is started again after a tenth of a second, then after longer
each time within your session, up to five seconds, and is never given up
while your session runs: the journal of its service says each restart and counts them. When
you log out the parts are stopped with the session, and the next session
starts them afresh.

What each part may do -- whom it runs as, what it reads and writes, what
it reaches, and what it may never do, each with its reason -- is written
from the same description its service is, and kept beside the service at
`/usr/share/doc/atomos/rights/<part>.md`. The pages of atomos's
repository show the same:
[`atomos-shell-panel`](https://github.com/nickhildebrandt/atomos/blob/main/docs/rights/atomos-shell-panel.md),
[`atomos-shell-overview`](https://github.com/nickhildebrandt/atomos/blob/main/docs/rights/atomos-shell-overview.md),
[`atomos-shell-switcher`](https://github.com/nickhildebrandt/atomos/blob/main/docs/rights/atomos-shell-switcher.md) and
[`atomos-shell-close-dialog`](https://github.com/nickhildebrandt/atomos/blob/main/docs/rights/atomos-shell-close-dialog.md).

Before each start of your session, `atomos-drawing.service` finds what
the machine draws with: its GPU, or, where there is none Mesa can draw on
-- a virtual machine's display, or a card without a driver of its own --
the processor. On the processor the parts draw with GTK's simplest
renderer, which keeps each part's own memory to some ten megabytes; on a
GPU they draw as every app does. A GPU whose driver takes a few seconds to load at boot is
waited for, up to ten seconds while the machine boots, so that a machine
with one never starts its session on the processor by accident. A GPU
whose driver loads later still -- more than thirty seconds after the
machine started, as firmware read from a slow disk can make it -- is not
waited for: the session starts on the processor, or, where the screen has
no card at all yet, fails to start until the system gives up and shows the
text consoles. The desktop does not come back by itself when the card
appears; restart the machine, and it starts on the GPU. Should the GPU's
driver crash while it is asked, your session does not start, and the
screen shows the text consoles, never a picture that does not answer. The
journal of `atomos-drawing.service` says what it found, and why. What
it may do is beside it too, and on the repository's page
[`atomos-drawing`](https://github.com/nickhildebrandt/atomos/blob/main/docs/rights/atomos-drawing.md).

The compositor can say what each frame cost -- each frame's record, and
each app whose connection ended -- but only where it was asked at its
start, and no shipped machine asks it yet: the machine's one switch for
detail comes with the diagnostic settings of a later release. Nothing
changes what a running compositor does, not a signal either. While the
screen is locked or the login screen shows, no frame is recorded: the
times between its frames would tell the rhythm of a password.

The desktop shell draws with the fonts the image brings and reads nothing of
your home but your settings: no font cache of yours. Fonts you install in
your home are not used by the desktop shell; your apps use them. The image
carries the caches of its fonts, icons, types and libraries, built for it
as it ships, so neither a part of the desktop shell nor an app reads them all
again as it starts.

The desktop shell starts no app itself. A click in the dock or Enter in the
search asks the app, on the session bus, to come up -- D-Bus activation,
as the Desktop Entry Specification describes it -- and where the app does
not run yet, the bus starts it as a service of its own, confined like
every app. Files opens a file in its app the same way. So the desktop shell
passes nothing of its own to an app, and an app that crashes takes
nothing of the desktop shell with it. An app that cannot be reached this way --
its desktop entry does not say `DBusActivatable=true` -- is shown neither
in the dock nor in the search.

```text
  dock or search --Activate(token)--> the app's name on the session bus
                                         |  not running?
                                         v
                    the bus starts the app's own service, confined
```

## What is still to come

This is the desktop shell's first part. Still to come:

- the notifications' banners and their list in the date menu;
- Super+M for the date menu;
- the clipboard history on Super+V, which keeps nothing while the screen
  is locked and never a password, and which no screenshot, recording or
  screen sharing shows: what you copied is yours to see alone;
- more of the quick settings: the network and airplane mode, the power
  profile and the location;
- what Keep Awake holds is honoured once two parts are there: the
  compositor telling the settings daemon of your absence -- until then
  nothing dims or blanks the screen by itself, kept awake or not -- and
  atomos answering the system's questions of rights in place of polkit,
  so that the system takes the session's hold: until then it refuses it,
  which its journal says, and the settings daemon, which honours only
  the holds the system takes, would not see it;
- Restart and Power Off wait for atomos answering the system's questions
  of rights in place of polkit: until then the power menu shows Suspend,
  Restart and Power Off greyed, and Log Out;
- a Lock button in the quick settings, once the compositor's screen lock
  follows the system's request to lock: until then there is none, so that
  no button looks as if it locked the screen and did not;
- the screenshot tool and the prompts for a
  password the system asks;

## Related

- [The atomos Desktop](index.md)
