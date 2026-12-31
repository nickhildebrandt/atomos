---
type: reference
area: desktop
offscreen: [Start Settings at a panel, Bluetooth’s known limits]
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

## Bluetooth

Shows the computer's Bluetooth adapter by its name, with a switch that
turns its radio on and off. While the radio is on, **Devices** lists the
devices paired with it and those found nearby, each with an icon of its
kind and whether it is **Connected**, **Disconnected** or **Not Set Up**.
The page searches for devices while it is open, and says **Searching for
devices…**; searching does not make the computer visible to other
devices. Choose a device to set it up, or to connect or disconnect it.
The settings daemon asks BlueZ, the Bluetooth service of the system, for
each change. With the radio off, the page says **Turn on to connect
devices**; with no adapter, or BlueZ not running, it says **No Bluetooth
Found**.

{{#picture settings-bluetooth}}

## Power

Shows the battery's level and whether it is charging, and the power
modes your hardware offers -- **Performance**, **Balanced** and **Power
Saver**. Choose one, and the power service switches to it. A note under
the modes says when performance is held back -- by heat, or because the
computer is on a lap -- when a program holds a mode, and when the power
saver was turned on by a low battery.

{{#picture settings-power}}

## Sound

Shows the sound server's devices in two groups, **Output** and
**Input**. Each has the device in use -- choose another in the list, and
it becomes the one your apps play to or record from -- and its volume: a
button that mutes it, and a scale up to 100 percent. Where a device has
more than one channel, the scale moves them together and keeps their
balance. A device you plug in or remove appears or leaves at once.
**No Output Devices** or **No Input Devices** says that the sound server
has none.

Where one device has more than one connection -- a laptop's speakers and
its headphone socket -- each is an entry of its own in the list, such as
**Headphones - Built-in Audio**. Where the sound card offers more than one
way to drive the device, **Configuration** chooses one, for example
stereo or surround. Each group's title has a level meter: the output's
shows what is playing, the input's what the microphone hears while the
page is open. An output with a left and a right channel has a
**Balance** slider; one with speakers in front and behind, **Fade**; one
with a subwoofer, **Subwoofer**.

**Test** beside the output's title opens **Test Speakers**: a button for
each speaker of the output, placed as the speakers stand round you. Press
one, and that speaker alone plays a second of even noise, so you can
hear whether it is connected and where it stands.

**Volume Levels** lists each app that plays or records sound, with its
own volume and mute button. Settings' own sound and the desktop's short
alert sounds are not listed. **No Sound Playing** says that no app plays
or records.

{{#picture settings-sound}}

Settings talks to PipeWire, the sound server of the desktop, through its
PulseAudio interface: the same interface the Sound Recorder lists its
microphones by, so both show the same names.

{{#diagram settings-sound}}

What the page shows is kept by the sound policy, `atomos-media-policy`,
which runs beside PipeWire in your session. It opens the sound cards
while your session is the one on the screen, and lets them go while
another person's is. A device you choose becomes the default, and when it
leaves, the best one left takes its place and the apps that played
through it move there. The policy keeps the device, its configuration,
connection and volume you chose, and each kind of app's volume, in your
home folder, and gives them back when the device comes again, after a
restart as well. A device that has played nothing for five seconds is
put to sleep to save power, and wakes when an app plays again.

## Keyboard

Lists the keyboard layouts of the system's configuration, by their names
in your language, as the keyboard data of the system translates them.

{{#picture settings-keyboard}}

## System

Leads to Date & Time, Users and About.

{{#picture settings-system}}

- **Date & Time** shows the date and time and the time zone, which the
  system's configuration sets; the clock is set by the time service, never
  by hand. **Automatic Date & Time** says whether the clock is
  synchronised: the time service sets it from time servers over NTS, which
  authenticates them, and the kernel marks the clock synchronised once
  they agree. Where the system's time and date service does not answer,
  or does not let your account read it, the row says **Unknown** and its
  line says which. Under **Time Format**, choose **24-hour** or **AM / PM**:
  every clock of the desktop follows.
- **Users** shows your name and picture, as accountsservice reports them.
  Your name is set by the system's configuration, or by your
  organisation's identity service; Settings does not change it. Your
  picture is decoded in a confined helper of its own, never by Settings
  itself, so that a picture made to break a decoder cannot reach
  Settings. Where no picture is set, or it cannot be read or decoded,
  your initials stand in its place; a picture changed while the page is
  open is shown at once.
- **About** shows the name of the system and the version of the image it
  runs, as the system states them itself.

{{#picture settings-datetime}}

{{#picture settings-users}}

{{#picture settings-about}}

## Not available yet

Wi-Fi and Displays are listed where you expect them, and say that they
are not available yet: their services' interfaces come in later versions.
Night light is not part of the atomos Desktop.

Bluetooth does not forget a device, show its battery or make the computer
visible yet. A device that asks a question to pair -- digits to compare
or to type -- cannot be set up yet: the dialog that asks it comes in a
later version. A device that pairs without a question, such as a
headset, is set up at once.

Sound offers no volume beyond 100 percent, which the atomos Desktop
leaves out, and no choice of alert sound yet: the desktop plays no alert
sounds, and tells so the apps that ask its settings portal, as sandboxed
apps do. Users does not change a picture yet. In this
version the desktop does not include accountsservice, so the Users page
says that its service does not answer.

{{#picture settings-waiting}}

## Bluetooth's known limits

The Bluetooth service runs as an account of its own, which may call back
only the objects programs register with it at names known in advance.
Until atomos's own message bus grants it what a program registers, two
things Bluetooth does elsewhere are not done:

- **The computer is not offered as a Bluetooth MIDI instrument.** The
  sound server's part that would let another device play the computer as
  a MIDI instrument names its objects anew each time your session comes
  back to the screen, so it is switched off. A Bluetooth MIDI keyboard or
  controller you connect to the computer is not touched by this: the part
  that finds it stays.
- **Advertising by hand is refused.** An advertisement made with
  `bluetoothctl`'s `advertise` is a program's own object, which the
  Bluetooth service may not call back.

## When a service does not answer

Most services a page reads are started by systemd when they are first
asked: a page opened before its service runs waits for it, and fills in
as soon as it answers. When a service stops or starts again while a page
shows it, the page asks it again at once and fills in anew.

A page whose service is not on the machine, or does not answer within
ten seconds -- when the page opens, or later, as when you change
something -- says "The service that owns this setting does not answer."
It does not ask again by itself: once the service is back, close the
Settings and open them again, and the page fills in.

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
panel that shows your computer -- Bluetooth, Sound, Power, then
Keyboard -- without remembering it, so that it tries Network again the
next time.

A power mode the power service refuses, or does not answer within ten
seconds, is said in a message at the bottom of the window, and the mode
in force is chosen again. A change of device, volume or muting the sound
server refuses is said the same way, and the page shows again what the
sound server holds. So is a Bluetooth switch the settings daemon
refuses, and the switch moves back.

## Start Settings at a panel

`atomos-system-settings power` opens Settings at the Power panel, or
shows it in the window already open. `--list` prints the names of the
panels, and `--search` opens the search with what follows it.
