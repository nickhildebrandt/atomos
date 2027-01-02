# 0217 -- atomos-system-settings and its page-to-service map

**Date:** 2026-12-21 · **Status:** amended; accepted (decided in the block of
roadmap M22.18 and reported; the scope of the Network Manager's
subscription is open, below; the review's round of 2026-12-21 settled the
slice with rows M22.75 to M22.78, Sound and Displays next; amended by
[decision 0241](0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md)
for Sound, Users, the clock's synchronisation and the layouts' names; amended
2026-12-24 by [decision 0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md):
the pages are 0340's list, the keyboard layouts the person's; amended
2027-01-02 by [decision 0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md) point 12: the time zone and the machine's
keyboard layout selected at the machine by an administrator); in the owner's register D-20261220-2252 (the owner, 2026-12-20 22:52) · roadmap
M22.18, M22.20, M22.75, M22.76, M22.77, M22.78, M22.124, M22.125,
M22.128, M22.129, M21.35 · Q-043 · port record: [`docs/desktop/ports/settings.md`](../desktop/ports/settings.md) ·
**Amended by:** [0241](0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md),
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md),
[0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md),
the owner's answers D-20261225-0414-6 and D-20261225-0425-2 (2026-12-25:
HDR is out altogether, so the Displays page has no HDR setting); [0302](0302-what-a-machine-says-of-itself.md) (proposed: About in two parts);
[0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(2027-01-02, point 12: the machine's keyboard layout and time zone)

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the interfaces the pages read, now `de.ts13.atomos.NetworkManager` and `de.ts13.atomos.Power` -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

> **Amended 2026-12-23** by [decision 0302](0302-what-a-machine-says-of-itself.md)
> (proposed; the owner, voice, 2026-12-23 03:22 and 03:24, decided that
> About shows what `atomos status` shows and that Settings is split into
> atomos and hardware likewise; the two parts' sources below are the study
> statusview's proposal, which 0302 records): About has two parts. Its
> atomos part reads `atomos-node`'s status socket (`de.ts13.atomos.Status`), the
> one service that owns what it shows, at the person's tier: every verdict,
> the machine's public facts. Its Hardware part reads the hardware library
> (`atomos-hardware`) directly, since no service owns the hardware's facts;
> for that part, the rule "through the one service that owns it" below is
> amended. The About row of the table below is superseded by this note
> (roadmap M22.254). The open point on who may follow the networks stays
> open.

**Amended 2026-12-25** (roadmap M21.35, linkcarrier; the coordinator's
ruling of 2026-12-25 on its review): the Network Manager's link model
carries the link's carrier (`carrier`, the kernel's `IFF_LOWER_UP`, read
at every look; the coordinator's ruling of 2026-12-25 on joining train C:
one carrier for every reader, the flag the kernel sets only for a running
link with its carrier, and never `IFLA_CARRIER`, which says a carrier of a
link that is down too), beside `up`, which is the administrative state as the
kernel says it (`IFF_UP`), and a VLAN device's or macvlan link's `parent`.
The kernel says the carrier of every link it has, on where a driver tracks
none; `null` is a link the kernel does not have. The Network page says
"Cable unplugged" for a link held up without a carrier that carries a
cable -- a card; a bond or a bridge where a member or port that carries
one names it as master; a VLAN device or a macvlan link on a link that
carries one -- before "Connected": upstream's
`panel_device_status_to_localized_string` says it of an Ethernet device
without a carrier in any managed state, since the addresses stay on a card
whose cable is out. A bridge without such a port (one for guests, say), a
link on a wireless card, and a dummy or `WireGuard` link are never said
unplugged; a wireless link's carrier, its association, is the Wi-Fi page's
(M22.77). A link held down has no carrier and says "Disabled", never
"Cable unplugged". The kernel's RFC
2863 operational state (`IFLA_OPERSTATE`) is not carried by the link model
-- `atomos-netlink` reads it for when a card transmits (roadmap M0.310),
and no page reads it -- an omission from
the brief the coordinator accepted on 2026-12-25, not the owner's word: it
follows the carrier through the kernel's link watch, later, and says beside
it `unknown` (a driver that tracks no carrier, which keeps it on), `dormant` (802.1X not yet authorised), `testing`, `notpresent` and
`lowerlayerdown`, none of which a page shows yet. The table's row below is
read with this.

## Context

The atomos Desktop needs the Settings a laptop is used with daily: its
networks, its battery and power mode, its keyboard, its date and time,
what system it runs. GNOME Settings (gnome-control-center) is the app the
desktop ports (decision 0103), but most of what it shows belongs to a
service of the machine, and GNOME Settings speaks to GNOME's: to
NetworkManager, UPower and power-profiles-daemon, to Mutter's display
configuration, to PulseAudio's and BlueZ's interfaces, to timedated and
localed, and it writes several of them -- profiles of NetworkManager, the
time zone, the input sources -- where atomos's own services, or its
configuration, own them.

Three facts of atomos shape the port:

- **Each setting has one owner** (one way, no relocation). The power
  mode is the atomos power service's, `de.ts13.atomos.Power` on Varlink
  (decision 0202); the networks are the atomos Network Manager's, which
  shows the networks the system configuration declares and, as decided
  for its first form, changes none of them; the time zone and the
  keyboard layouts are the system configuration's, set when an image is
  built and changed with a new version of it; there is no manual time.
  *(Amended 2027-01-02 by [decision
  0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
  point 12 (the owner, D-20261227-2253-14 and D-20261228-0305-9): the
  time zone and the machine's keyboard layout are machine settings, each
  among the values the image offers; where the project does not lock
  one, an administrator selects it at the machine through their one
  writer, whose clients are `atomos preference` and, where they are
  built, the Date & Time and Keyboard pages, the page changing nothing
  itself; a locked one is shown "Set by" its holder. timedated and
  localed stay and are read, their setters to refuse
  (D-20261231-0818-2). There is still no manual time.)*
- **One protocol a layer.** System services speak Varlink, the desktop
  speaks D-Bus; a desktop program that needs a system service speaks that
  service's own protocol. Interfaces of other projects the machine runs --
  systemd's localed -- stay theirs, D-Bus, read through GDBus as every
  GLib program reads them (decision 0150). What the C library already
  knows is asked of it, not of a service (Q-043): the time zone is
  `/etc/localtime`, the link the system configuration writes.
- **Night Light is not part of the desktop** (the rulebook, R1.6).

## Decision

1. **The crates** are `atomos-system-settings-model` and
   `atomos-system-settings`. `atomos-settings` is taken by the machine's
   own settings; "system settings" is the name the program has in its
   desktop entry's category and in the manual, and the program's binary is
   `atomos-system-settings`, its application ID
   `de.ts13.atomos.SystemSettings`.
2. **Each page reads, and where its owner allows writes, through the one
   service that owns its setting, and never writes a file:**

   | Page | Owner | Interface | What the page does |
   | --- | --- | --- | --- |
   | Wi-Fi | the Network Manager's wireless part (M21.31) | Varlink | waits: row M22.77 |
   | Network | the atomos Network Manager | `de.ts13.atomos.NetworkManager`, `Subscribe` of the kinds `network` and `link` | shows the wired networks the configuration declares, their state and addresses; changes nothing. A link's `up` is the plan's word, administratively up, not a carrier: a link held down says "Disabled", one being written towards the plan "Connecting", one up whose network is not configured "Status unknown" -- "Cable unplugged" waits for the carrier in the link model (M21.35) |
   | Bluetooth | a Bluetooth service of atomos | -- | waits: row M22.20 |
   | Displays | the compositor | `de.ts13.atomos.Compositor.Displays`, stated below | waits: row M22.76 |
   | Sound | PipeWire, through its own `PulseAudio` server (decision 0241) | the `PulseAudio` native protocol on `pulse/native` in the person's runtime directory, a client of atomos's own | shows the output and input devices and their volumes, live as devices come and go; sets the default device, the volume and the muting |
   | Power | the atomos power service | `de.ts13.atomos.Power`: `Subscribe`, `SetProfile` | shows the battery and the power modes, and sets the mode chosen |
   | Keyboard | the system configuration, as localed reports it | `org.freedesktop.locale1`, read; XKB's `evdev.lst` for the names, translated by xkeyboard-config's catalogues (decision 0241) | shows the layouts in the person's language; keeps them while localed, idle, has left the bus, and reads them again as it comes back |
   | Date & Time | the system configuration, as the C library reads it; the clock format the person's; the clock's synchronisation the time service's, as the kernel says it | `/etc/localtime` through GLib's local zone (Q-043); `org.gnome.desktop.interface` `clock-format`; `org.freedesktop.timedate1`'s `NTPSynchronized` | shows the date, the time and the zone; sets the person's clock format; shows whether the clock is synchronised, timedated's `NTPSynchronized`, asked each minute (decision 0241) |
   | Users | accountsservice (decision 0241) | `org.freedesktop.Accounts.FindUserByName`, the person's `org.freedesktop.Accounts.User` | shows the person's picture and name, read only |
   | About | the machine's own statement | `/etc/os-release`'s `PRETTY_NAME` and `IMAGE_VERSION`, as upstream reads it | shows the system's name and its image's version, not the Settings' own build, which an update of the desktop alone would change |

   **Amended 2026-12-24** ([decision 0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md),
   the owner): which pages exist is 0340's table, which the panel list
   is held to by a test; this table keeps each page's owner and
   interface. The Keyboard row's layouts become the person's, chosen
   from those the project supports, the configuration's one layout the
   machine's for the console and the login screen; Date & Time, Users
   and System show what the project decides and change none of it, the
   clock format staying the person's.

   A page that waits says so, "This setting is not available yet.", and
   its row names the work that brings it. A page whose service does not
   answer -- no socket, or no reply within ten seconds -- says "The
   service that owns this setting does not answer."; one whose service
   refuses the account (Varlink's `PermissionDenied`) says "The service
   that owns this setting does not let this account read it.". Either
   follows the service again, two seconds after the first failure and
   twice as long after each further one, up to once a minute, so that a
   page shows the service's state soon after it starts and a service that
   stays away is not asked without end. A mode the power service refuses,
   or does not answer within the ten seconds, is said in a toast and the
   mode in force is chosen again.

   **The first panel.** Where no panel was shown before, the window opens
   at the first panel that shows the machine: Network where its service
   answers; where its page says its service refuses the account or does
   not answer, the next panel whose service is there to read -- Sound
   (since decision 0241), Power, then Keyboard, then System -- each passed
   as its page says the same.
   A panel reached so is not remembered as the one last shown, so that
   each start tries Network again until it answers; a person showing a
   panel ends the search, and that panel is remembered.

   **The Displays interface (row M22.76).** The compositor serves it on
   the session's bus as atomos's own, under the compositor's name
   `de.ts13.atomos.Compositor` and object `/de/ts13/atomos/Compositor`,
   each call judged by the caller's pidfd against the units allowed --
   here the Settings' own, `app-de.ts13.atomos.SystemSettings.service` --
   as the compositor's privileged interfaces are (the portals' lane,
   M22.10, M22.82). No GNOME name with other semantics:
   `de.ts13.atomos.Compositor.Displays` has
   - `State() -> (u serial, a((ssss)a(siid)) monitors, a(iidub a(ss)) layout)`:
     each connected monitor by its connector, vendor, product and serial
     number, with its modes -- each its name, width, height and refresh
     rate -- and the logical layout: each logical monitor's position,
     scale, transform, whether it is the primary one, and its monitors by
     connector with the mode each shows -- as Mutter's `GetCurrentState`
     states them, without its properties of GNOME's own;
   - `Apply(u serial, u how, a(iidub a(ss)) layout)`, `how` one of verify,
     temporary or persistent, refused where `serial` is no longer the
     state's; a temporary layout goes back by itself after twenty seconds
     unless applied persistently, as upstream's "Keep Changes?" asks;
   - the signal `Changed()`, after which `State` is asked again.
   The persistent layout is the compositor's to keep, per set of monitors,
   as Mutter keeps `monitors.xml`; the Settings write no file of it.
   **Amended 2026-12-22** ([decision 0294](0294-the-hand-over-between-sessions-compositors.md)
   point 5, the owner): what the hardware changes only by blanking the
   screen -- resolution, enabled outputs and their arrangement, bits per
   colour, output format, HDR, a refresh rate the panel cannot change
   seamlessly -- is the machine's, kept for every person alike, so that a
   switch of person never sets a mode; the page changes it as it changes
   the machine's other settings. Scale, cursor size, colour, brightness
   and a seamless refresh rate stay each person's.
   **Amended 2026-12-25** (the owner, voice, 04:14 and 04:25;
   D-20261225-0414-6, D-20261225-0425-2): HDR is out altogether, with no
   HDR support and no code for it kept (D-20261225-0414-6); on screens,
   in programs and in the desktop it stays out, converting HDR videos
   aside (D-20261225-0425-2). So the Displays page offers no HDR setting,
   the machine's or a person's. "HDR" in the list above stands as the
   amendment of 2026-12-22, which counted it among the machine's
   settings because switching it blanks the screen.
3. **The model decides, the program draws.** Every page is a function from
   its owner's state to a view -- groups of rows, each row a value, a
   choice, a toggle group, a link, a notice or a level -- tested without a
   display; the program draws every view with one page widget of
   libadwaita's boxed lists, updating a row in place when only its values
   change, so that its focus is kept.
4. **Varlink on the main loop.** The program speaks Varlink over GIO's
   sockets on GLib's main loop (the rulebook, R12.1), each message read
   and written by `atomos-varlink`, a reply bounded to one mebibyte; a
   stream that ends, a service that restarts under another lineage, or a
   Network Manager that asks for `ResyncRequired`, is subscribed to again.
   A page's feeds end with its window: the window stops each page as it
   closes, so that no reply, timer or signal reaches a page no longer
   shown. XKB's list of layouts is read in parts on the main loop, bounded
   to one mebibyte.
5. **Upstream's words, upstream's translations.** The messages are
   upstream's wherever upstream has the words, so that its 113 catalogues
   apply; the port's own are listed in `po/untranslated.tsv` with their
   reason. Displays' description and keywords drop Night Light's.

## Open

- **Who may follow the networks.** The Network Manager's scope lets an
  account not listed for it call only `Configured`; the Network page
  subscribes to `network` and `link`, which the person at the seat cannot
  until the scope lets the seat's person read those kinds -- the same
  links and addresses any process reads from the kernel's netlink -- or
  M21.31 gives the desktop its own read. Until then the page says that its
  service does not let this account read it, and the window's first panel
  is the next that shows the machine. A product question, asked in the
  block's report and left open by the review's round.
- The Power page needs the power service of decision 0202 on the machine;
  until that lands it shows that its service does not answer.

## Consequences

- No page of the Settings writes a configuration file, and none changes
  what the system configuration owns: the time zone, the keyboard layouts
  and the wired networks are shown, with a line saying they are the
  system configuration's. *(Amended 2026-12-24 by 0340: the person's
  own keyboard layouts are the person's, as GNOME keeps its input
  sources; the configuration's layout stays shown as the machine's.)*
  *(Amended 2027-01-02 by 0410 point 12: the time zone and the machine's
  layout are machine settings, shown with their source and, where not
  locked, selected by an administrator through their one writer, never
  by a file the page writes.)*
- A new page is a model function, its owner's interface and a row in this
  table; the page widget, the search and the sidebar need nothing new.
- The Settings are an app of every desktop session (M22.124): in the
  desktop's bundle, started by the person's session as every app is, and
  held to its picture on a booted desktop machine.
- The helpers this port copies -- the menu button's name, the settings
  action a window removes as it goes, the translations' test -- are the
  kit's and its test kit's to hold once (M22.125).
- The program needs the desktop's own settings, `org.gnome.desktop.interface`
  of gsettings-desktop-schemas, which every desktop image carries, beside
  its own: without either it says which is missing where it was started,
  and fails, rather than opening a Date & Time page that cannot keep the
  person's clock format.

## Amended 2026-12-24: no wait before a service is followed again

Every makeshift in what atomos ships goes (the owner's rule of
2026-12-23 07:20, D-20261223-0720-2), and the power service is now
socket-activated (roadmap M12.50): systemd holds its socket from
`sockets.target` on and starts the service for a connection, which waits
in the socket's queue until the service accepts it. The waits of point 2
-- "two seconds after the first failure and twice as long after each
further one, up to once a minute" -- stood in for that, and are gone;
this replaces that sentence. A page follows its service so:

1. A call that cannot be made -- no socket, or one that refuses the
   connection -- is said on the page once, and the page follows the
   service no further. The Network Manager's socket, on an image without
   it, is said so, and never asked again.
2. A stream's replies are shown as they come; a stream that asks to be
   subscribed to anew is called again at once.
3. A stream that ends -- the service ends the connection, sends its final
   reply, an error or what the protocol does not allow, or no first reply
   within ten seconds -- is said where it ended in a failure. Where it
   ran -- it showed a reply that continues -- it is called again at once,
   and that connection is what starts a service that ended again. Where
   it ended before it ran -- the connection ended under it, or its one
   reply was final -- it is called once more, and a second such in a row
   ends the follow: a service that ends every stream so, failing or not,
   is not called as fast as the loop turns. A refusal, a broken reply or
   no first reply before it ran ends the follow at once. A service that
   keeps failing is bounded by its unit's restarts: once systemd gives its
   socket up, the connection fails and rule 1 ends the follow.

The Sound page follows PipeWire's `PulseAudio` server by the same rules:
its socket is the person's socket unit's, which starts the server for a
connection. A page that follows its service no further shows what it
said until its window is opened again.
