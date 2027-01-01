---
type: overview
area: desktop
---

# Desktop apps

The atomos Desktop is the desktop a machine starts when its configuration
has a `desktop` block. Its apps are GNOME's apps rewritten in Rust, on
GTK 4 and libadwaita, GNOME's own toolkit and its library of adaptive
widgets. They look and behave as
GNOME's do: the same windows, the same controls, the same keys. What
changed is underneath: each app is written in a memory-safe language, and
bugs and weaknesses of the original are fixed.

[The desktop shell](shell.md) explains the bar, the activities overview, the dock,
the window switcher and notifications. This part has a page for each app
a desktop has:

| App | What it does |
| --- | --- |
| [Calculator](calculator.md) | Calculates, converts units and works in other number bases |
| [Clocks](clocks.md) | Shows the time in other places, rings alarms, measures time |
| [Sound Recorder](sound-recorder.md) | Records from the microphone and plays the recordings back |
| [Archive Manager](archive-manager.md) | Opens, makes and extracts archives such as ZIP and tar files |
| [Files](files.md) | Shows your folders, opens files, and copies, moves and renames them |
| [Text Editor](text-editor.md) | Edits plain text files, with highlighting for code |
| [System Monitor](system-monitor.md) | Shows the processes, the resources in use and the file systems; ends your own processes |
| [Console](console.md) | Runs your shell in tabs, outside the app's confinement |

The apps that are written but not in the images yet -- each waits for a
service of the system it needs -- have their pages too, each saying at
its top what it waits for.

## Starting the desktop

A machine whose configuration has a `desktop` block starts straight into
its person's session: there is no login screen yet, so the machine logs
in the one person its `desktop` block names, with nothing asked. Whoever
can reach the machine's keyboard uses it as that person, so keep such a
machine where only that person can. Its build says so and stops until the
machine's file acknowledges it, with that reason: the warning
`session-opens-unasked`.

**Which apps a computer has** is its project's to choose, and it need not
choose: a desktop has every app in the preceding table, and an app atomos
adds to the images later comes to it by itself. A project that wants
fewer leaves some out -- `without: [text_editor]` in the `desktop` block,
every other app still there -- or names the ones it wants, and only
those, `applications: [files, calculator]`. What an app needs comes with it: the Clocks bring the
service that rings their alarms. Settings, and everything the session
itself is, come with every desktop.

There is no dock or app overview yet either. Every app starts with the
session, each in a window of its own, and an app you close opens again
two seconds later, so that every app is always within reach. Alt+Tab
switches between the apps, the Super key shows every window side by side,
and Escape or Super again leaves that view; [the desktop shell](shell.md)
describes both.

{{#picture desktop-arranged}}

## Languages

Every app speaks your language in full, or not at all: an app offers a
language only when every message it can show is translated into it, and
the release of atomos is not signed while any message of a language it
offers is left in English.

Most translations are GNOME's own, made by GNOME's translation teams for
the original apps. The messages atomos adds -- a new button, a clearer
error -- are translated in two ways. Where another GNOME app's catalogue
says the same English message in the same sense, its team's translation is
taken. The rest
are atomos's own translations, made with a language model following each
team's terms and conventions and checked by an independent back-translation
of every message. No native speaker has reviewed them yet; each carries a
note saying so in the app's catalogue, so that a translator who reviews
one finds it.

## Camera, microphone, location and the screen

What the computer sees, hears and shows, and where it is, belong to the
person at it. On a computer people use, only you allow an app to use the
camera, the microphone, the location or a picture of the screen, at the
screen, when the app first asks. The project that builds the computer
never decides it for you: its configuration has no setting that allows
these or forbids them, and a build that tries one fails and says why. A
service of the system never has them either.

The question that asks you comes with atomos's protected dialog, a window
no app can draw over or answer for you, and that dialog is not built yet.
Until it is, every app that asks for the camera, the microphone, the
location or the screen is refused.

A machine nobody uses at a screen -- a camera at a door, a kiosk with no
login, a server -- is different: there the project's configuration says
which of its programs use which device, as for any other device.

## What every app has

Every app has a **main menu** in its header bar, the bar at the top of the
window, and F10 opens it. It always holds:

- **Keyboard Shortcuts**, which lists every key the app has, also opened
  with Ctrl+?.
- **Help**, which opens the app's page of this manual, also opened with F1.
- **About**, which names the app, its version and its licence, and the
  GNOME app it is rewritten from. Its Troubleshooting page holds the
  exact build, for a bug report.

An app that has settings has **Preferences** in its main menu too, opened
with Ctrl+, (Ctrl and the comma). An app without settings has no
Preferences.

Two keys close things:

| Keys | Action |
| --- | --- |
| Ctrl+W | Closes the window, or in an app with tabs, the current tab |
| Ctrl+Q | Quits the app, with all its windows |

### Finding a command

Shift+Ctrl+P, in every app, opens a search of the commands of the window:
every item of the menus in its header bar, every button there that runs a
command, and every command the app has a key for. Type a part of a name --
in Files, "hidden" finds "Show Hidden Files" -- and the best match is chosen
first; Up and Down choose another, Enter runs it, a click runs the one
clicked, and Escape or Shift+Ctrl+P again closes the search. Each command
shows the menu that holds it, or the part of Keyboard Shortcuts that lists
it, and its keys, so that next time you can use them directly.

A command runs as its key would, on the part of the window you were working
in. One that cannot run there just now, Undo with nothing to undo, is shown
greyed and cannot be chosen until it can run; one its menu leaves out while
it cannot run is left out of the search too.

## Clicking with the touchpad

A touchpad whose whole surface is its button, as on most laptops, clicks
by where you press it:

| What you do | What it is |
| --- | --- |
| Press the lower right part of the touchpad | A right click: it opens the menu of what is under the pointer |
| Press the middle of its lower edge | A middle click |
| Press anywhere else, with one finger or with two | A click |
| Tap with one finger | A click |
| Tap with two fingers | A right click |
| Tap with three fingers | A middle click |

The part that right-clicks is the right three eighths of the touchpad's
lower edge on most touchpads, about its last centimetre: where libinput,
which reads the touchpad, puts it, as GNOME does. Where a thumb rests on
the lower edge while another finger presses, the part the thumb rests on
decides: at the lower left the press is a click, as on Windows, but in
the middle of the lower edge it is a middle click, and at the lower right
a right click. A press with two fingers is a click, not a right click:
libinput decides a press either by where it is or by how many fingers
make it, never by both, and the atomos Desktop asks it for where. A tap
of two fingers is a right click all the same. A touchpad with buttons of
its own keeps them.

## The manual offline

Help opens the copy of this manual that is installed on the machine, in
your web browser. It needs no network connection, and it opens at the
page of the app it was asked from.

## Windows of every size

Every window works down to 360 by 294 pixels, the size of a phone's
screen, and rearranges its contents at three widths, so that the same app
fits a phone, a narrow window beside another and a whole screen.

{{#picture desktop-narrowest}}

## One way of moving

Every app, the top bar and the overview move the same way when what they
show changes, so that the desktop reads as one piece. A movement takes
200 ms. Something that fades eases in and out as a page fades; something
that moves slows as it arrives:

| What changes | How it moves |
| --- | --- |
| A view for another of its kind: a page of a view switcher, a panel of Settings chosen in the sidebar, a mode of the Calculator | The two cross-fade, in 200 ms |
| A view's state: empty, loading, its content, nothing found | The two cross-fade, in 200 ms |
| A page and the page it opens: a subpage of System in Settings | The new page slides in from the side, and back out again |
| The next step in a small window that pops up: a list, then the form that adds to it | It slides, as the steps of a menu do |
| A bar or a row's details shown | It slides out from its edge, or fades in where it is |
| The same view with new contents: another folder in Files | The new contents fade in as they arrive, in 200 ms |
| Something that goes: the line and column in Text Editor, the white of a picture taken | It fades out, in 200 ms |
| A bell in Console | The header lights up and fades back, in 200 ms |
| Something moving to another place: the next hours in Weather, the windows as the overview opens | It slides there, in 200 ms |
| Something that asks to be seen: a paused timer, a paused recording | It dims and brightens by turns, a second each way |
| A button's face, such as Start becoming Pause | At once |
| A tab for another | At once |

A picture of the screen flashes for 200 ms, and the next can be taken
as soon as the flash is over.

A change never waits for its movement: what you click during a
cross-fade is the new view, never the one that is fading away. When the
system's animations are turned off, the desktop's "reduce animation"
setting, every change happens at once.

{{#diagram the-desktop-s-one-motion}}

## The look comes from the system

The colour scheme, light or dark, and the accent colour are the system's
settings. Every app follows them as they change, and no app has a setting
of its own for them.

{{#picture desktop-dark}}

## Related

- [What is atomos](../overview/what-is-atomos.md)
