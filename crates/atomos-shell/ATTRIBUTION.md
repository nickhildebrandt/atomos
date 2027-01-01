# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 9f080c5995282071e9c42c5e1e44ff40330c0cde | 9f080c5995282071e9c42c5e1e44ff40330c0cde | GPL-2.0-or-later |
| gnome-desktop | git+https://gitlab.gnome.org/GNOME/gnome-desktop | 44.1 | 44.1 | LGPL-2.0-or-later |

This crate, the shell of the atomos Desktop -- its top bar, overview,
window switcher and close dialog -- is a port of **GNOME Shell** to Rust
and GTK 4: the behaviour and look of the tree the manifest follows
(<https://gitlab.gnome.org/GNOME/gnome-shell>). Its clock's formats are
**gnome-desktop**'s `GnomeWallClock` (`libgnome-desktop/gnome-wall-clock.c`,
<https://gitlab.gnome.org/GNOME/gnome-desktop>). GNOME is named here as the
origin only; the product is the shell of the atomos Desktop.

What is ported, file by file, is in `docs/desktop/ports/shell.md` and in
the list of files below; the values of `data/theme/gnome-shell-sass/`
(`_colors.scss`, `_default-colors.scss`, `_palette.scss`, `_drawing.scss`,
`_common.scss` and the widgets' files) are in `data/style.css`, which cites
them line by line. What the shell decides without a screen is the sibling
crate `atomos-shell-model`, which carries its own `ATTRIBUTION.md`.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, `meson.build`).
`gnome-wall-clock.c` and gnome-desktop's catalogues are LGPL-2.0-or-later
(`COPYING.LIB`), which allows its code to be conveyed under the GPL. This
crate takes all of it under **GPL-3.0-or-later**, as the "or later" of both
licences allows, and as decision 0103 requires of every crate that ports
GNOME; the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors

- GNOME Shell: the GNOME Shell developers, as its repository's history and
  `gnome-shell.doap` name them. Its JavaScript files carry no copyright
  lines of their own.
- gnome-desktop's wall clock: Colin Walters and the gnome-desktop
  developers, as `gnome-wall-clock.c`'s header names them.
- The translations under `po/`: the translators named in the header of each
  upstream catalogue -- gnome-shell's and gnome-desktop's, as Debian 13's
  `gnome-shell-common` and `libgnome-desktop-4-2t64` install them
  compiled -- merged into this crate's template. Their e-mail addresses are
  left out.

### Icons

The icons the tests' fixture desktop entries name (`folder`, `computer`,
`input-gaming` and their like) are the system's Adwaita icon theme's, read
where it is installed; the crate carries no icon file of upstream's. The
keep-awake coffee cup in `data/resources/` is the shell's own.

## What atomos changed

- Each component -- the top bar, the overview, the window switcher, the
  close dialog -- is a GTK 4 process of its own, `atomos-shell <role>`,
  started by a system unit of the person's session, never by the
  compositor; one failing takes no other with it, and its unit starts it
  again, where upstream's shell crashing takes the session.
- The compositor is its own program: it tells the desktop over its private
  protocol, `atomos_desktop_shell_v1`, a group at a time, and grants each
  component its role by the unit it runs in; it draws the windows in the
  overview and the captions the overview hands it, owns the switcher's
  keyboard and choice, and decides when the close dialog shows.
- No app is forked: each is launched by D-Bus activation through the
  desktop's one launcher (decisions 0238, 0239) and runs in its own unit.
- The dock holds every app, in one fixed order -- by name, folded --
  with no favourites, pinning or reordering, and shows the Unity launcher
  API's progress, count and urgency, each update accepted only for the
  sender's own app.
- What apps provide the shell -- search results, the top bar's live items,
  the date menu's entries -- is declared by their desktop entries'
  `Implements=` in the image alone and read bounded (decision 0262), in
  the place of upstream's search-provider files and its world-clock and
  weather sections.
- The quick settings read each setting from its one owner on the buses:
  the brightness, the battery and the sound the settings daemon's
  (decision 0215), Do Not Disturb the notification daemon's, the power
  menu the session manager's; an action that cannot be taken is shown
  greyed with why, Log Out wherever the session manager answers, and keep
  awake is a quick toggle of the shell's own.
- The clock is woken by the kernel on the minute and at once where the
  time or the zone is set, rather than by a timeout that drifts.
- The close dialog's default is Wait, not Force Quit, so that a key meant
  for the frozen app ends nothing.

## Not taken

- `gnome-shell:js/ui/appFavorites.js` -- the dock's order is fixed, by name, which the person neither changes nor pins to: there are no favourites
- `gnome-shell:js/ui/status/network.js` -- the network's quick toggle is a later part of the quick settings' slice (`docs/desktop/ports/shell.md`, section 3b)
- `gnome-shell:js/ui/status/rfkill.js` -- airplane mode is that same later part of the quick settings' slice
- `gnome-shell:js/ui/mpris.js` -- the media controls (MPRIS) are a later slice (roadmap M22.79)
- `gnome-shell:js/ui/screenshot.js` -- the screenshot tool is the compositor's and the portal's (decision 0219), not the shell's

## Files

- own -> `src/app_item/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/appDisplay.js` -> `src/app_item/mod.rs` -- `AppIcon`'s running and focused marks: the launcher API's progress and count added, which upstream does not read
- `gnome-shell:js/ui/dash.js` -> `src/app_item/mod.rs` -- `DashItemContainer`'s item: one item for the dock, the search and the switcher alike
- own -> `src/application.rs` -- the program: one component per process, each its unit's role (decision D-20261222-2030)
- own -> `src/calendar/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/calendar.js` -> `src/calendar/mod.rs` -- `Calendar`'s month and cells in the locale's words: the days not interactive, as no calendar server is there
- `gnome-shell:js/ui/dateMenu.js` -> `src/calendar/mod.rs` -- `TodayButton`'s weekday and date: as upstream's
- `gnome-shell:js/ui/windowPreview.js` -> `src/caption.rs` -- `WindowPreview`'s icon and title, drawn once into pictures the compositor shows: the compositor draws the windows
- `gnome-shell:data/theme/gnome-shell-sass/widgets/_window-picker.scss` -> `src/caption.rs` -- the icon's shadow and the caption's style, drawn by GSK: no St
- `gnome-shell:data/theme/gnome-shell-sass/_common.scss` -> `src/caption.rs` -- the tooltip's look the caption extends, drawn by GSK: no St
- own -> `src/caption_item/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/windowPreview.js` -> `src/caption_item/mod.rs` -- a window's icon and title as a list item: the compositor draws them with the window
- `gnome-shell:js/ui/closeDialog.js` -> `src/close_dialog/imp.rs` -- Force Quit, Wait and Escape as Wait: the compositor ends the app or asks it again
- `gnome-shell:js/ui/closeDialog.js` -> `src/close_dialog/mod.rs` -- `CloseDialog`'s words and buttons, Wait the default: an Enter meant for the frozen app ends nothing (gnome-shell#5781)
- own -> `src/command_line.rs`
- own -> `src/connection.rs` -- the client of the compositor's private protocol, atomos's own
- own -> `src/date_menu/imp.rs` -- the subclass and its lists bound
- `gnome-shell:js/ui/dateMenu.js` -> `src/date_menu/mod.rs` -- `DateMenuButton` and `TodayButton`: the world clocks' and weather's sections replaced by the providers' entries (decision 0262)
- `gnome-shell:js/ui/calendar.js` -> `src/date_menu/mod.rs` -- the month paged by the header's buttons: commands as actions (R4.4)
- own -> `src/day_item/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/calendar.js` -> `src/day_item/mod.rs` -- a cell's text and its style classes: a list item, not an actor
- own -> `src/handed.rs` -- the person's settings judged as the unit hands them over
- own -> `src/journal.rs`
- own -> `src/launch.rs` -- D-Bus activation through the desktop's one launcher (decisions 0238, 0239), where upstream forks through GIO
- own -> `src/launcher_entry.rs` -- the Unity launcher API on the bus, which gnome-shell does not read
- own -> `src/lib.rs` -- the library's modules
- own -> `src/main.rs`
- `gnome-shell:js/ui/panel.js` -> `src/messages.rs` -- the system menu's accessible name: looked up in the shell's domain (R9.3)
- `gnome-shell:js/ui/closeDialog.js` -> `src/messages.rs` -- the close dialog's title: looked up in the shell's domain (R9.3)
- `gnome-shell:js/ui/status/volume.js` -> `src/messages.rs` -- the volume icon's Mute and Unmute: looked up in the shell's domain (R9.3)
- `gnome-shell:js/ui/searchController.js` -> `src/overview/imp.rs` -- Escape clears the search, then leaves the overview, as `_onStageKeyPress`; the areas and the input region told after each allocation: the compositor draws the windows
- `gnome-shell:js/ui/overviewControls.js` -> `src/overview/mod.rs` -- `ControlsManager` without the windows: the compositor draws them beneath a transparent window
- `gnome-shell:js/ui/workspacesView.js` -> `src/overview/mod.rs` -- the windows' area left free for the compositor: it lays the windows itself
- `gnome-shell:js/ui/search.js` -> `src/overview/mod.rs` -- `ListSearchResults` and `ListSearchResult`, each provider's section: providers declared by their desktop entries (decision 0262)
- `gnome-shell:js/ui/status/volume.js` -> `src/panel/imp.rs` -- a scroll over the volume moves it two percent, as `OutputIndicator`'s scroll-event; the menus made at their first opening: R16.2
- `gnome-shell:js/ui/panel.js` -> `src/panel/mod.rs` -- `Panel`, the Activities button and the system area: the providers' live items and keep awake added (decision 0262, roadmap M12.41)
- own -> `src/provided/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/remoteSearch.js` -> `src/provided/mod.rs` -- the search providers asked as the person types, an answer to a query no longer shown passed over: live items and date-menu entries added (decision 0262)
- `gnome-shell:js/ui/search.js` -> `src/provided/mod.rs` -- the search's sections as list models: the views bind to them (R4.2)
- own -> `src/provided_item/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/search.js` -> `src/provided_item/mod.rs` -- a result's title, icon and description: live items and date-menu entries share the item (decision 0262)
- `gnome-shell:js/ui/remoteSearch.js` -> `src/providers.rs` -- the providers asked over the bus, each with a deadline: declared by `Implements=` in the image alone, not by `.ini` files (decision 0262)
- own -> `src/quick_menu_toggle/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/quickSettings.js` -> `src/quick_menu_toggle/mod.rs` -- `QuickMenuToggle`: the menu's open state the quick settings menu's alone
- `gnome-shell:js/ui/status/system.js` -> `src/quick_menu_toggle/mod.rs` -- `ShutdownItem`, an item whose press opens its menu: as upstream's
- own -> `src/quick_settings/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/status/system.js` -> `src/quick_settings/mod.rs` -- the battery and the power menu: each from its one owner on the buses (decision 0217)
- `gnome-shell:js/misc/systemActions.js` -> `src/quick_settings/mod.rs` -- the session manager's actions and their availability: an action that cannot be taken shown with why (roadmap M22.377)
- `gnome-shell:js/ui/status/brightness.js` -> `src/quick_settings/mod.rs` -- the brightness slider: the settings daemon's `Brightness` and steps (decision 0215)
- `gnome-shell:js/misc/brightnessManager.js` -> `src/quick_settings/mod.rs` -- the brightness's one owner: the settings daemon, not the shell (decision 0215)
- `gnome-shell:js/ui/status/volume.js` -> `src/quick_settings/mod.rs` -- the output's and the input's levels, muting and devices: the settings daemon's sound, not Gvc (decision 0215)
- `gnome-shell:js/ui/status/doNotDisturb.js` -> `src/quick_settings/mod.rs` -- Do Not Disturb: the notification daemon's state, not a GSettings key
- own -> `src/quick_settings_menu/imp.rs` -- the subclass, keep awake held and the power entries' hindrances, atomos's own (roadmap M12.41, M22.377)
- `gnome-shell:js/ui/quickSettings.js` -> `src/quick_settings_menu/mod.rs` -- `QuickSettingsMenu`'s grid and submenus: a submenu a `GtkRevealer` under its row (decision 0257)
- `gnome-shell:js/ui/status/system.js` -> `src/quick_settings_menu/mod.rs` -- the system row and its power menu: Lock waits for the compositor (roadmap M22.109)
- `gnome-shell:js/ui/status/volume.js` -> `src/quick_settings_menu/mod.rs` -- the volume's sliders and their devices' menus: on the settings daemon's sound (decision 0215)
- `gnome-shell:js/ui/status/brightness.js` -> `src/quick_settings_menu/mod.rs` -- the brightness slider: one backlight, no menu of monitors (decision 0215)
- `gnome-shell:js/ui/status/doNotDisturb.js` -> `src/quick_settings_menu/mod.rs` -- the Do Not Disturb toggle: a stateful action (R4.4)
- own -> `src/resources.rs` -- the shell's own icons as a GResource
- own -> `src/role.rs` -- the component a process is, one per role (R22.38)
- own -> `src/search_section/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/search.js` -> `src/search_section/mod.rs` -- `ListSearchResults`: a provider's name and icon, its results opened in it (decision 0262)
- own -> `src/state/imp.rs` -- the subclass's properties alone
- `gnome-shell:js/ui/search.js` -> `src/state/mod.rs` -- the app results' one row: as `GridSearchResults._getMaxDisplayedResults`
- `gnome-shell:js/ui/overviewControls.js` -> `src/state/mod.rs` -- the strip hidden while searching: told to the compositor
- `gnome-shell:js/ui/windowPreview.js` -> `src/state/mod.rs` -- a caption's text, `_getCaption`: the app's entry's name, else the title, else the identifier
- own -> `src/switcher/imp.rs` -- the subclass's template children alone
- `gnome-shell:js/ui/altTab.js` -> `src/switcher/mod.rs` -- `AppSwitcherPopup`'s look: the compositor chooses and keeps the keyboard
- `gnome-shell:js/ui/switcherPopup.js` -> `src/switcher/mod.rs` -- `SwitcherPopup`'s box and highlight: never focused, the pointer never chooses (R21.7)
- own -> `src/wall_clock/imp.rs` -- the subclass's properties alone
- `gnome-desktop:libgnome-desktop/gnome-wall-clock.c` -> `src/wall_clock/mod.rs` -- `GnomeWallClock`'s format and wake: a `timerfd` cancelled where the time is set, the desktop's one system clock (decision 0331)
- `gnome-shell:js/ui/panel.js` -> `src/workspace_dots/imp.rs` -- `WorkspaceIndicators`' dots measured and drawn: by GTK's measure and snapshot, the position eased by the kit's move (R20.6)
- `gnome-shell:data/theme/gnome-shell-sass/widgets/_panel.scss` -> `src/workspace_dots/imp.rs` -- the dots' spacing: a constant, no St
- `gnome-shell:js/ui/panel.js` -> `src/workspace_dots/mod.rs` -- `WorkspaceIndicators` and `WorkspaceDot`: their geometry the engine's (`atomos_shell_model::workspaces`)
- own -> `src/workspace_item/imp.rs` -- the subclass's properties alone
- own -> `src/workspace_item/mod.rs` -- a workspace as a list item, atomos's own
