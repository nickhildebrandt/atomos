# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-control-center | git+https://gitlab.gnome.org/GNOME/gnome-control-center | 636312669359ad271317248032734f688c822da2 | 636312669359ad271317248032734f688c822da2 | GPL-2.0-or-later |

This crate, the model of the Settings of the atomos Desktop, is a port of
parts of **GNOME Settings** (gnome-control-center), repository
<https://gitlab.gnome.org/GNOME/gnome-control-center>: the panels and their
search, and what each page shows, without a screen.
`docs/desktop/ports/settings.md` says what the port keeps and changes.
GNOME is named here as the origin only.

The messages are upstream's words, kept by context and identifier so that
upstream's translations apply; the port's own are listed with their reason
in `crates/atomos-system-settings/po/untranslated.tsv`.

## Licence

GNOME Settings is licensed GPL-2.0-or-later (`COPYING`, `meson.build`, the
metainfo's `project_license`, the headers of its files). This crate is
GPL-3.0-or-later, as every port of the atomos Desktop is (decision 0103),
which upstream's licence allows; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Authors

As upstream's about dialog names them: The GNOME Project, "© 1998". The
headers of the files ported name Red Hat, Inc. (2010), William Jon McCann
(2008), Richard Hughes (2010-2015), Intel, Inc. (2010), Kalev Lember
(2013), Gotam Gorabh (2023), Thomas Bechtold (2012), Aleksander Morgado
(2013), Endless, Inc. (2016) and Georges Basile Stavracas Neto (2019).

## What atomos changed

- Each page is made of the state the one service that owns its setting
  reports (decision 0217): the atomos power service in place of UPower and
  power-profiles-daemon, the atomos Network Manager in place of
  NetworkManager, the settings daemon's `de.ts13.atomos.Bluetooth` in place
  of gnome-bluetooth's client of BlueZ, PipeWire's `PulseAudio` server
  spoken to by `atomos-pulseaudio` (decision 0241, a crate that ports no
  code and names the sources its wire format was read from), systemd's
  timedated and localed, and accountsservice.
- What the project decides is shown, never changed (decision 0340): the
  networks, the time zone, the machine's layouts and the person's name are
  read only, each with a line that says where it is set.
- The panels are the pages decision 0340 lists as built, in its order; a
  panel whose service has no interface yet is listed and says it waits.
- The search folds by the desktop's one folding (`atomos_matching::folded`,
  decision 0205): every mark that stacks on its base and every
  default-ignorable code point but the zero-width joiner and non-joiner,
  where upstream drops the combining diacritical marks' four blocks and the
  soft hyphen alone; the matches keep the sidebar's sections and order.
- The layouts are named from XKB's `evdev.lst`, in the person's language as
  xkeyboard-config's catalogue says them, as libgnome-desktop's
  `gnome-xkb-info.c` looks them up.
- The speakers' names are libpulse's
  (`pa_channel_position_to_pretty_string`), listed as the port's words
  since their catalogues are not upstream's; the Bluetooth page's device
  rows and their states follow gnome-bluetooth's
  `bluetooth-settings-widget.c`, whose words are listed as the port's for
  the same reason. The speaker test's sound is the port's own pink noise,
  Paul Kellet's published economy filter of white noise.
- The Appearance page is the background panel without its accent colours,
  with the departures `docs/desktop/ports/settings.md` names (11.8).
- What a page shows is a value (`view`, `text`), tested without a display.

## Not taken

- `gnome-control-center:panels/common/cc-util.c` -- `cc_util_normalize_casefold_and_unaccent`, the search's folding: the desktop's one folding instead (decision 0205)

## Files

- `gnome-control-center:panels/background/cc-background-panel.c` -> `src/appearance.rs` -- the style's two choices and the `color-scheme` they write, the background picture's keys: without the accent colours (docs/desktop/ports/settings.md, 11.8)
- `gnome-control-center:panels/background/cc-background-panel.blp` -> `src/appearance.rs` -- the page's rows and texts: without the accent colours
- `gnome-control-center:panels/background/cc-background-chooser.c` -> `src/appearance.rs` -- the pictures to choose from: the person's own and the desktop's
- `gnome-control-center:panels/background/bg-recent-source.c` -> `src/appearance.rs` -- the person's pictures newest first, their removal taken back by the toast's button: as upstream
- `gnome-control-center:panels/background/gnome-background-panel.desktop.in` -> `src/appearance.rs` -- the panel's name, description and keywords: as upstream
- `gnome-control-center:panels/bluetooth/cc-bluetooth-panel.c` -> `src/bluetooth.rs` -- the radio's switch, upstream's words for no adapter and for the radio off, and the devices' group: made of the settings daemon's `de.ts13.atomos.Bluetooth` in place of gnome-bluetooth's client of BlueZ, no pairing question asked here (decision 0226)
- own -> `src/command_line.rs`
- `gnome-control-center:panels/system/datetime/cc-datetime-page.c` -> `src/datetime.rs` -- the date and time row, its two formats, the time zone row, the time format and the words of Automatic Date & Time: the zone and the time read only, the switch a line of timedated's `NTPSynchronized` (roadmap M22.128)
- `gnome-control-center:panels/system/datetime/cc-datetime-page.blp` -> `src/datetime.rs` -- the page's rows: shown, not edited, where the configuration owns the setting (decision 0340)
- `gnome-control-center:panels/keyboard/cc-input-list-box.c` -> `src/keyboard.rs` -- the input sources as XKB's list names them: `evdev.lst` read in place of libgnome-desktop's `evdev.xml`, each name in the person's language (roadmap M22.129)
- `gnome-control-center:panels/keyboard/cc-keyboard-panel.blp` -> `src/keyboard.rs` -- the panel's input sources: shown, not edited, as the configuration owns the layout (decision 0340)
- own -> `src/lib.rs` -- the crate's modules and the listing of its messages
- `gnome-control-center:panels/network/net-device-ethernet.c` -> `src/network.rs` -- a wired network's row, its state and its addresses: made of the atomos Network Manager's model in place of NetworkManager's, read only (A-10)
- `gnome-control-center:panels/network/panel-common.c` -> `src/network.rs` -- `panel_device_status_to_localized_string`, a device's state in words: kept, "Cable unplugged" as the Network Manager's link model says it
- `gnome-control-center:shell/cc-panel-loader.c` -> `src/panel.rs` -- each panel's identifier, icon and category: the pages decision 0340 lists as built, in its order
- `gnome-control-center:shell/cc-panel-list.c` -> `src/panel.rs` -- `filter_func`, the search: folded by the desktop's one folding (decision 0205), the matches in the sidebar's order (the port record's D2)
- `gnome-control-center:shell/cc-shell-model.c` -> `src/panel.rs` -- a panel's name, description and keywords searched: folded by the desktop's one folding (decision 0205)
- `gnome-control-center:shell/cc-search-provider.c` -> `src/panel.rs` -- the panels the shell's search finds: by the window's own search, in the sidebar's order (decision 0262)
- `gnome-control-center:panels/power/cc-power-panel.c` -> `src/power.rs` -- the page, its battery and power-mode groups and their notices: made of the atomos power service's state (decision 0202)
- `gnome-control-center:panels/power/cc-battery-row.c` -> `src/power.rs` -- the battery's level and state: the batteries taken together, as the service reports them, without a time left
- `gnome-control-center:panels/power/cc-power-profile-row.c` -> `src/power.rs` -- the power modes in upstream's order with their descriptions: chosen through the service (`SetProfile`)
- `gnome-control-center:panels/sound/cc-sound-panel.c` -> `src/sound/mod.rs` -- the output and input groups and upstream's words for a direction without devices: made of what PipeWire's `PulseAudio` server says (decision 0241)
- `gnome-control-center:panels/sound/cc-sound-panel.blp` -> `src/sound/mod.rs` -- the page's groups: the applications' volumes a group of the page, as GNOME Settings showed them until 46
- `gnome-control-center:panels/sound/cc-device-combo-row.c` -> `src/sound/mod.rs` -- a direction's devices, each port an entry: as upstream's `GvcMixerUIDevice` lists a card's ports
- `gnome-control-center:panels/sound/cc-volume-slider.c` -> `src/sound/mod.rs` -- the volume and its button: to 100 percent, no volume above it (the owner's ruling D-20261224-0550)
- `gnome-control-center:panels/sound/cc-profile-combo-row.c` -> `src/sound/mod.rs` -- the profiles of a device's card: only those that hold the device's port
- `gnome-control-center:panels/sound/cc-balance-slider.c` -> `src/sound/mod.rs` -- the balance and its range: shown where the channels have it
- `gnome-control-center:panels/sound/cc-fade-slider.c` -> `src/sound/mod.rs` -- the fade and its range: shown where the channels have it
- `gnome-control-center:panels/sound/cc-subwoofer-slider.c` -> `src/sound/mod.rs` -- the subwoofer and its range: shown where the channels have it
- `gnome-control-center:panels/sound/cc-level-bar.c` -> `src/sound/mod.rs` -- the meters' key and smoothing: fed from a stream of the device's peaks on the page's own connection
- `gnome-control-center:panels/sound/cc-output-test-wheel.c` -> `src/sound/mod.rs` -- the speakers a test offers and their places: on a plan of five columns and three rows
- `gnome-control-center:panels/sound/cc-speaker-test-button.c` -> `src/sound/mod.rs` -- a speaker's icon: kept, its sound the port's own pink noise in place of a recorded voice (decision 0241)
- `gnome-control-center:panels/sound/cc-volume-levels-page.c` -> `src/sound/mod.rs` -- the applications' volumes: a group of the page, not a page of its own
- `gnome-control-center:panels/sound/cc-stream-row.c` -> `src/sound/mod.rs` -- a stream's row and upstream's filter of its own and pavucontrol's streams: kept as upstream filters them
- own -> `src/sound/tests.rs` -- the Sound page's model's tests
- `gnome-control-center:panels/system/cc-system-panel.c` -> `src/system.rs` -- System's rows leading to its subpages: shown, never changed, Region & Language, Remote Desktop and Software Updates left out (decision 0340)
- `gnome-control-center:panels/system/cc-system-panel.blp` -> `src/system.rs` -- the rows' order and lines: each row's line its subpage's description
- `gnome-control-center:panels/system/about/cc-about-page.c` -> `src/system.rs` -- About's software information: the operating system's name and its image's version alone, as `os-release` states them
- `gnome-control-center:panels/system/about/cc-about-page.blp` -> `src/system.rs` -- About's rows: no hardware details, device name or "Support GNOME" row
- own -> `src/text.rs` -- what a page says, new in the port (decision 0217)
- `gnome-control-center:panels/system/users/cc-user-page.c` -> `src/users.rs` -- the person's name and picture: read only, the person's own account (roadmap M22.78)
- `gnome-control-center:panels/system/users/cc-user-page.blp` -> `src/users.rs` -- the page's rows: the password, fingerprints, automatic login, administrator and language rows not ported (roadmap M22.78)
- own -> `src/view.rs` -- what a page shows, new in the port (decision 0217)
- own -> `src/waiting.rs` -- the page of a panel that waits or whose service does not answer, new in the port
