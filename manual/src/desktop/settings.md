---
type: reference
area: desktop
offscreen: [Start Settings at a panel]
---

# Settings

Settings shows how your computer is set up and lets you change what is
yours to change. It is a Rust port of GNOME Settings. Every page reads
its setting from the one service of the system that owns it, and a
change you make goes to that service. Settings never writes a
configuration file of its own or of another program.

Much of an atomos system is decided by its configuration -- the networks
it joins, its time zone, its keyboard layout. Settings shows those as
they are and says that the configuration owns them; they change with the
next version of the configuration, not here.

{{#picture settings-desktop}}

Like every app of the desktop, Settings takes its light or dark style
from the system ([The look comes from the
system](index.md#the-look-comes-from-the-system)). In the dark style:

{{#picture settings-dark}}

## Find a setting

The panels are listed in the sidebar, in groups. Press **Search** at the
top of the sidebar, or Ctrl+F, and type: the list keeps the panels whose name,
description or search words match every word you typed, accents and case
ignored. Date & Time, Users and About are parts of **System**; a search
lists them directly. Escape ends the search.

{{#picture settings-search}}

In a narrow window the list fills the window; choose a panel to open it,
and use the back button, or Alt+Left, to return.

{{#picture settings-narrow-page}}

## Network

Lists the wired networks of the system's configuration under **Wired**,
each with its state, in GNOME Settings' words, and its addresses: whether
it is connected, connecting or failed, switched off by the
configuration, missing from the computer, or not the configuration's.
**Status unknown** is a connection that is switched on but not set up:
the cable may be out, or the network may not have answered yet; this
version cannot tell which. The atomos Network Manager reports them;
they cannot be edited here.

{{#picture settings-network}}

## Power

Shows the battery's level and whether it is charging, and the power
modes your hardware offers -- **Performance**, **Balanced** and **Power
Saver**. Choose one, and the power service switches to it. A note under
the modes says when performance is held back -- by heat, or because the
computer is on a lap -- when a program holds a mode, and when the power
saver was turned on by a low battery.

{{#picture settings-power}}

## Keyboard

Lists the keyboard layouts of the system's configuration, by their names.

{{#picture settings-keyboard}}

## System

Leads to Date & Time, Users and About.

{{#picture settings-system}}

- **Date & Time** shows the date and time and the time zone, which the
  system's configuration sets; the clock is set by the time service, never
  by hand. Under **Time Format**, choose **24-hour** or **AM / PM**:
  every clock of the desktop follows.
- **About** shows the name of the system and the version of the image it
  runs, as the system states them itself.

{{#picture settings-datetime}}

{{#picture settings-about}}

## Not available yet

Wi-Fi, Bluetooth, Displays, Sound and Users are listed where you expect
them, and say that they are not available yet: their services' interfaces
come in later versions. Night light is not part of the atomos Desktop.

{{#picture settings-waiting}}

## When a service does not answer

A page whose service is not running, or does not answer within ten
seconds, says "The service that owns this setting does not answer." It
asks the service again, after two seconds at first and then less often,
up to once a minute, and fills in once the service answers.

{{#picture settings-unreachable}}

A page whose service refuses your account says "The service that owns
this setting does not let this account read it." In this version the
Network page says this: the atomos Network Manager lets an account that
is not listed for it read only the configured networks, not the links
and addresses the page shows. Which accounts may read them is still to
be decided.

{{#picture settings-denied}}

Settings opens at the panel you used last. The first time, it opens at
Network; where the Network page can show nothing, it goes on to the next
panel that shows your computer -- Power, then Keyboard -- without
remembering it, so that it tries Network again the next time.

A power mode the power service refuses, or does not answer within ten
seconds, is said in a message at the bottom of the window, and the mode
in force is chosen again.

## Start Settings at a panel

`atomos-system-settings power` opens Settings at the Power panel, or
shows it in the window already open. `--list` prints the names of the
panels, and `--search` opens the search with what follows it.
