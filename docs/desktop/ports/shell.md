# Porting specification: the desktop shell's top bar, overview, switcher and close dialog

`atomos-shell` and `atomos-shell-model`, the first slice of the desktop
shell (roadmap M22.12, M22.13): the top bar with the Activities
button, the workspace dots, the clock and its date menu; the activities
overview with its search, workspace strip, window captions and dock; and
the Alt+Tab window switcher; and the close dialog over an app that does
not respond (roadmap M22.283). Ported from gnome-shell main (commit
`9f080c59`), checked against 48.7 as Debian 13 ships it; the clock's
formats from gnome-desktop 44.1's `GnomeWallClock`. The quick settings
and the system menu are ported from gnome-shell main at `119761e` (roadmap
M22.12's quick-settings slice, its first part, section 3b), the volume
from `js/ui/status/volume.js` at gnome-shell main (the slice's second
part, section 3b). The notification list is a later slice.

## 1. Architecture map

gnome-shell is one process inside Mutter, drawing with St and Clutter. The
atomos Desktop's compositor is its own program; the desktop shell is one program,
`atomos-shell <role>`, run once per role, each a process of its own
(R22.38), each with one undecorated GTK 4 toplevel under the application
identifier `de.ts13.atomos.DesktopShell` (`NON_UNIQUE`). Each role is a system
unit of the person's session, `atomos-shell-<role>.service`, run as the
person in `user-<uid>-session.slice` and started by the system's service
manager once the compositor serves -- never by the compositor
(D-20261222-2030, D-20261223-0720-3, D-20261223-0822). It connects twice
to the socket `WAYLAND_DISPLAY` names: for GTK, and for the private
protocol (`crates/atomos-wayland-protocols/protocols/atomos-desktop-shell-v1.xml`),
whose global the compositor offers only to a connection whose process
runs in that unit, in that slice (`atomos-compositor`'s `shell::grant`, by
`atomos-peer`); the private protocol tells the
desktop -- windows, focus, workspaces, the overview's and the switcher's
state, the window the close dialog is shown over, and the windows whose
captions the overview shows with their slots' widths (`captions`) -- and
carries the desktop shell's requests back, the overview's captions among them
(`set_caption`).

| Upstream | Here |
|---|---|
| Mutter's objects, `Shell.WindowTracker`, `Shell.AppSystem` | `atomos-shell-model::desktop`: the protocol's state, a group applied at its `done`; `atomos-shell::connection`: the socket watched on GLib's main loop, the global bound without a roundtrip |
| `js/ui/panel.js` `Panel`, `ActivitiesButton`, `WorkspaceIndicators`, `WorkspaceDot` | `panel` (template `panel.ui`), `workspace_dots` (a widget of its own: measure and snapshot, the position moved by the kit's move, the one duration of 200 ms on ease-out cubic, decision 0257); `atomos-shell-model::workspaces` |
| `js/ui/dateMenu.js` `DateMenuButton`, `TodayButton` | the panel's clock `GtkMenuButton`, its popover made at the first opening (R16.2); `date_menu` (template `date_menu.ui`) |
| `js/ui/calendar.js` `Calendar` | `atomos-shell-model::calendar`, the `calendar` ViewModel, cells in `GtkFlowBox`es |
| gnome-desktop `GnomeWallClock` | `atomos-shell-model::clock`, `wall_clock` (a `timerfd` on `CLOCK_REALTIME` with `TFD_TIMER_CANCEL_ON_SET`, a file monitor on `/etc/localtime`) |
| `js/ui/overviewControls.js`, `workspacesView.js`, `workspace.js`, `dash.js` | `overview` (template `overview.ui`): the window is transparent and takes input only where its widgets are; its parts -- the search, the strip, the workspace's area and the dock -- laid by `atomos-shell-model::overview` (gnome-shell 51.0's `ControlsManagerLayout`, `_computeWorkspacesBoxForState` and `Dash._adjustIconSize`: every distance a share of the height below the top bar) through its overlay's `get-child-position`, the dock's icon size by a style class; the windows themselves are the compositor's, laid into the area the overview sends (`set_overview_areas`), the workspace as tall as that area and of the work area's shape (`workspace.js`'s preferred width) |
| `js/ui/windowPreview.js` | the captions: for each window the compositor says the overview shows (`captions`: the workspace shown's, and one asked to close from it while it fades, from the opening until the leaving has ended, none while it is closed), the overview draws its app icon and title (`caption`, at the display's scale, the title no wider than the window's slot) into two surfaces of its own and hands them to the compositor once (`set_caption`), letting them go when the window is shown no more, so that nothing is drawn for a window nobody sees in it; the compositor draws them with the window at every frame of its motion -- the icon across the window's bottom edge by 0.7 of its 64 pixels, grown with the overview's passage as `_updateIconScale`; the title 6 pixels under it on the highlighted window alone, faded in as `showOverlay`, above the shell and whole on the output (the owner, 2026-12-24 14:50) |
| `js/ui/search.js`, the app provider | `State::search`: `g_desktop_app_info_search`, eight results, started as the dock's apps are; a result's activation as the dock's (`State::activate`): an app whose windows the compositor told -- whether its item is the dock's or a result of the search, which knows nothing of them; a window is told as the app whose unit its client's process ran in as it connected, never as the ID the window set, so a program that sets another app's ID makes that app neither run nor come to the front (finding foldtrainx-1, 2026-12-30) -- is brought to the front by the compositor (`ActivateApplication`), the person's act on the shell (R22.88), and one with none is started by D-Bus activation with a token (block focusbyinput, 2026-12-29: before, a search result for a running app asked the app over D-Bus, and Files then opened a second window) |
| `js/ui/remoteSearch.js`, `search.js` `ListSearchResults` | `providers`: the image's entries that declare a provider by `Implements=` (decision 0262), asked over GDBus; `atomos-shell-model::provided`: every answer read within its bounds or refused whole; `provided`: the ViewModel of the live items, the date menu's entries and the search's sections, `provided_item`, `search_section` |
| (none: upstream's world clocks and weather are fixed sections of the date menu, read from the Clocks' and Weather's settings) | `provided`'s date entries, asked as the date menu opens (`de.ts13.atomos.DesktopShell.DateMenu1`), each zone's time drawn by the desktop shell |
| (none: gnome-shell shows no app's running timer) | `provided`'s live items in the top bar (`de.ts13.atomos.DesktopShell.LiveItems1`), each a menu of its app's buttons |
| `Shell.App.launch` (`js/misc/util.js`, GIO's `g_app_info_launch`) | `launch` over `atomos-activation` (decision 0239), the desktop's one launcher, which Files opens files by too: D-Bus activation, nothing forked and no unit made (section 3a) |
| `js/ui/workspaceThumbnail.js` `ThumbnailsBox._updateShouldShow` (lines 703-707, `NUM_WORKSPACES_THRESHOLD` at line 16) | `atomos-shell-model::workspaces::strip_shown`: the strip shows for more than two workspaces, as upstream's with dynamic workspaces; hidden, it is told to the compositor as an area of no size, which draws no strip |
| `js/ui/dash.js` (not `appFavorites.js`) | `atomos-shell-model::dock`: every app by its name, folded as the search folds it (the atomos Desktop has no app grid), then running windows without an entry, then the programs of no app -- each the windows of one process, which the compositor numbers (`program`), under the neutral program icon and its newest window's own title, raising its window by its number, never an app by a name (finding foldtrainx-1, 2026-12-30) -- a fixed order, which the person neither changes nor pins to (the owner, 2026-12-24 14:50); the Unity launcher API's progress, count and urgency (`launcher`, `launcher_entry`), and an app marked urgent as well while a window of its wants the person's attention, as the compositor tells it (`Item::urgent`, R22.88; block focusbyinput, 2026-12-29) |
| `js/ui/switcherPopup.js`, `altTab.js` | `switcher` (template `switcher.ui`): the entries and the choice are the compositor's, which owns the keyboard; the window never takes the focus |
| `js/ui/quickSettings.js` `QuickSettingsMenu`, `QuickSettingsLayout`, `QuickToggle`, `QuickSlider`, `QuickToggleMenu` | `quick_settings_menu` (template `quick_settings_menu.ui`): the grid's rows from `atomos-shell-model::quick_settings::rows`, a submenu a `GtkRevealer` under its row, one open at a time (`quick_settings::submenu`) |
| `js/ui/quickSettings.js` `QuickMenuToggle`, `status/system.js` `ShutdownItem` | `quick_menu_toggle`: a toggle and the arrow that opens its menu, or, with no action, an item that opens its menu itself (the power menu's) |
| `js/ui/panel.js` `QuickSettings`, `SystemIndicator` | the panel's `quick_settings` `GtkMenuButton` with its indicators, its popover made at the first opening (R16.2) |
| `js/ui/status/system.js`, `js/misc/systemActions.js` | `quick_settings` (the `ViewModel`): the battery and the power menu's owners on the buses; `atomos-shell-model::quick_settings` (`Availability`, `Action`, `PowerMenu`, `battery_icon`, `power_icon`) |
| `js/ui/status/brightness.js`, `js/misc/brightnessManager.js` | the slider on the settings daemon's `Brightness`, `StepUp` and `StepDown` (decision 0215) |
| `js/ui/status/volume.js` `OutputStreamSlider`, `InputStreamSlider`, `StreamSlider`, `Indicator` | the output's and the input's sliders with their devices' menus on the settings daemon's `de.ts13.atomos.SettingsDaemon.Sound` (decision 0215 amended 2026-12-24); `atomos-shell-model::quick_settings` (`Sound`, `Stream`, `Direction`, `scrolled`) with `atomos-device-presentation`'s icon; the top bar's volume icon |
| `js/ui/status/doNotDisturb.js` (a GSettings key) | the notification daemon's `SetDoNotDisturb` and `StateChanged` (`atomos-shell-model::quick_settings::Toggle`) |
| `js/ui/closeDialog.js` `CloseDialog`, Mutter's `meta_window_check_alive` | `close_dialog` (template `close_dialog.ui`): a component of its own, shown over the window the compositor names (`close_dialog`); the ping, its bound, the darkening and Force Quit's signal are the compositor's (`compositor.md`, "A client that stops answering") |
| `data/theme/gnome-shell-sass/` | `data/style.css`, the dark variant's values, each rule citing its file and line |

The ViewModels (`State`, `Calendar`, `WallClock`, `AppItem`,
`CaptionItem`, `WorkspaceItem`, `DayItem`) are GObjects with derived
properties; the templates bind to them with `<binding>` and `<lookup>`
(R4). Everything that decides is in the GTK-free model crate.

## 2. The protocol client

- A group is applied only at its `done`; what changed is computed by
  comparing the desktop before and after, so that a value changed and
  changed back within a group is no change.
- Bounds: 4096 windows, an app identifier of 255 bytes, a title of 1024,
  at most `2 * 4096 + 4` pending events in a group; an overview state other
  than 0 or 1 is a broken protocol. A broken group ends the component,
  which its unit starts again; a component going on would show a
  desktop that is not so.
- Window 0 is ignored; strings are cut at a character boundary. A
  caption of a window the compositor does not know is ignored; a caption's
  surface that has a role already is a broken protocol.
- The connection is the compositor's socket `WAYLAND_DISPLAY` names, made
  before GTK opens anything and closed on `exec`; the compositor grants it
  the part's role by the unit of the process that connected
  (`shell::grant`), and the first round trip's answer says which role it
  was given. The desktop shell starts no process, so no app can inherit it
  (section 3a).

## 3. Windows

- The top bar: black, the Activities button with the dots, the clock in
  the centre. The date menu: the weekday and date, the month with its
  arrows, the six-week grid, the week numbers where
  `org.gnome.desktop.calendar show-weekdate` says so.
- The top bar's live items, right of the clock: each the icon and the
  time its app's provider tells -- a count down or up drawn by the desktop shell
  from an instant on the boot clock, woken once a second only while one
  runs, or the time of day of a moment, the next alarm's -- the kit's
  round swatch of the label colour the person gave what it shows, where
  they gave one (decision 0262, amended 2026-12-23), and a menu of its
  app's buttons (pause, resume, reset, stop, snooze), each an application
  action the app runs.
- The date menu's entries under the month: each provider's world clocks
  and weather, asked as the menu opens; a zone's time drawn by the desktop shell in
  the person's 12- or 24-hour format.
- The top bar draws no background of its own: the compositor fills its
  place, black on the desktop and the overview's #222226 in it, by the
  overview's progress (gnome-shell's panel turns transparent over
  `#overviewGroup` in the overview, `_panel.scss:98-102`, on a CSS
  transition of its own; here it follows the overview's one value).
- The overview: the search entry, the workspace strip, the middle area
  (the compositor's windows with the captions it draws, or the results while
  searching -- the apps, then each provider's section, its icon and name
  over five results, in the providers' order --, or "No results"), the
  dock. Escape clears the search, then
  leaves the overview, wherever the keyboard is in it -- the search, the
  dock after a click, an app found, the strip, or nothing of the window's
  own --: one rule, the window's (`Overview::escape`), bound on the window
  and run by the search's own Escape too, as gnome-shell's
  `_onStageKeyPress` hears the stage; GTK hands a key to the widget with
  the keyboard and those above it first, so a menu or popover open in the
  overview takes its own Escape before. A text cleared puts the keyboard
  back in the search. Enter launches the first result. The dock keeps its
  place in the layout and is told the compositor with the areas
  (`set_overview_areas`), which moves it: in from below and out below
  with the windows' passage, and out below while the search shows its
  results (decision 0257, amended 2026-12-29); meanwhile the dash takes
  neither the pointer nor the keyboard's focus, and the results are held
  above it (`clip-overlay`).
- The switcher: a row of icons and the chosen entry's name, as upstream's
  `AppSwitcherPopup` draws it. What it does is the compositor's model's
  (the desktop rulebook's R21.7, the owner's of 2026-12-23): the pointer
  never chooses by hovering, where upstream's `SwitcherList` follows it;
  a click on an entry or on a window of an application's list is only
  reported (`click_switcher_application`, `click_switcher_window`, which
  the compositor serves; the component sends them with M22.153), and the
  compositor raises or lists; an application's list of windows marks the
  one letting go of Alt raises.
- The close dialog: upstream's `MessageDialogContent` -- "“%s” Is Not
  Responding" with the app's name, "You may choose to wait a short while
  for it to continue or force the app to quit entirely" -- and the buttons
  Force Quit and Wait, in gnome-shell's words, styles and order. The app
  is named by its installed entry's name, else its window's title, else
  its identifier. Shown while the compositor names a window, hidden at 0;
  Wait (`wait_for_window`) and Force Quit (`force_quit_window`) name that
  window, and closing the dialog, Escape among the ways, is Wait. The
  compositor places it centred over the window, directly above it, and
  gives it the keyboard that window would have.

## 3a. Starting an app

The desktop shell never forks an app and makes no unit for one: an app is
launched by D-Bus activation (decision 0238; the Desktop Entry
Specification, "D-Bus Activation"), by the desktop's one launcher,
`atomos-activation` (decision 0239), which Files opens a file in its app
by too.
A launch is `org.freedesktop.Application.Activate(platform_data)` on the
session bus, at the app's well-known name -- its desktop file ID without
`.desktop` -- and the object path made of it (`.` a `/`, `-` a `_`),
called asynchronously on the connection the desktop shell keeps once it reached
the bus. gnome-shell's `g_app_info_launch` activates an entry that says
`DBusActivatable=true` the same way.

- **Which apps**: only an entry that says `DBusActivatable=true` and whose
  ID is a well-known name is offered, in the dock and in the search, and
  started; any other is listed by GIO and shown by the desktop shell nowhere
  (M22.134 makes every atomos app activatable).
- **The platform data**: the activation token the launch context gives,
  under `activation-token` (GTK 4) and `desktop-startup-id` (GTK 3), as
  GIO writes it, so that the app's window may take the focus; nothing
  else.
- **Where the app does not run**, the bus starts it through the service
  its D-Bus service file names (`SystemdService=`): the app's own installed
  and confined user unit, in `app.slice`. Nothing of the desktop shell's -- its
  environment, its private socket variables least of all -- reaches the
  app; the app is no process of the desktop shell's.
- **The outcome**: an app that came up leaves the overview where it was
  not left since the launch was asked (`State::closings`, counted at the
  ask): one left meanwhile and opened again is no launch's to close; an
  entry that is gone or not activatable, a bus not reached yet, or an app
  that could not be started or refused is said to the journal (R13.2),
  with its details, the activation token is withdrawn, and the overview
  stays -- and says it to the person, over the dash, in gnome-shell's own
  words, "Failed to launch “%s”" with the app's name (translated from
  gnome-shell's catalogues), and why on the line below, in one sentence
  of the port's for each kind of failure (`messages::launch_failure`:
  the app no longer installed, not started by the desktop, the session's
  services not reached, the app not started). A launch holds nothing
  open: Escape leaves while it waits and after it failed, and takes
  nothing unread away -- the failure of a launch asked in an overview is
  kept until the overview is next opened, and said there once more; one
  that comes after that overview was left is said at the next opening,
  or in the one that shows, once. A launch that came up takes away a
  failure said in the overview it leaves, which was seen there, and one
  of its own app, no longer true. Said in the overview, not as a
  notification, since the session bus a notification travels by may be
  what is missing (the shellglue brief, item 4), and no banner draws one
  yet (the coordinator, 2026-12-30, on the review of overviewescape).
  gnome-shell leaves the overview at the click and says every failure in
  its own message tray (`shell_app_activate_full`,
  `shell_global_notify_error`); the port to the own UI library does so
  too -- the overview left at the press, the failure in the shell's own
  banner, which needs no notification server -- and replaces this line
  (uiportshell3, clarity round 25).
- **One way**: the Console's host-spawn service is the one caller of the
  service manager's `StartTransientUnit` (R22.35); the contract stage
  refuses the method named anywhere else, the desktop shell's launch module among
  the files its breakers hold.

## 3b. The quick settings

The system area's button opens the quick settings menu, a popover of the
top bar's window, as the date menu is: no role and no protocol of its
own. Its one name is gnome-shell's accessible name, **System**
(`atomos_desktop_vocabulary::nouns::SYSTEM`), which the manual calls the
System menu and Keep Awake's reason names (amended 2026-12-28, clarity
round 14); the power menu's Suspend, Restart, Power Off and Log Out are
the desktop's session acts, set in code as command labels
(`atomos_desktop_vocabulary::acts`), with no ellipsis, where gnome-shell's
"Restart…", "Power Off…" and "Log Out…" promised the question each asks
(R23.6, R23.8). Its button shows Do Not Disturb's icon while it is on, then keep
awake's coffee cup while it is on (M12.41), then the battery's icon --
the power icon where there is no battery -- and the charge where
`org.gnome.desktop.interface show-battery-percentage` says so,
gnome-shell's order.

- **The items.** `atomos-shell-model::quick_settings::Item` is every item
  the menu can hold, in gnome-shell's order, each a row marked built of
  the rulebook's R21.9 (the one list of the tiles and buttons, built,
  planned and left out, with their owners and carriers); `rows` lays
  those shown into two columns (`QuickSettingsLayout._getRows`), a
  whole-width item alone in its row, toggles two to a row. A toggle
  alone in its row keeps its column, an empty half beside it, as
  gnome-shell's grid keeps a lone toggle to its column. *Amended
  2026-12-28* (the coordinator's ruling of 2026-12-25 on the block
  keepawake's review held that every half toggle was shown and paired,
  so that the grid had no empty half, until the first toggle shown only
  sometimes brought it back with a window test of the odd count): that
  toggle is Do Not Disturb, shown only where an image lays its daemon
  (`Item::laid`, R21.9; the coordinator, 2026-12-28), so keep awake is
  alone in its row on every image today, beside the empty half, and the
  window test `a_toggle_is_shown_where_its_service_is_laid_and_alone_keeps_its_column`
  holds it. A later row adds its toggle or
  slider as a variant, and the compiler then asks for its arm in
  `quick_settings_menu::shown`, the menu's `widget_of`, `Item::has_submenu`
  and, for a menu toggle, `QuickSettingsMenu::submenu_of`: the network and
  airplane mode (the third part), the power profile (M12.51) and the
  location (M12.67); Bluetooth has none, left out of atomos 1.0
  (decision 0406, R21.9). Keep awake (M12.41) is the first
  such toggle: `Item::KeepAwake` after Do Not Disturb, the power profile's
  place before it.
- **Keep awake** (M12.41; the owner, 2026-12-20; new in the port, GNOME's
  Caffeine extension as a quick toggle) is the person's own, not an
  owner's: the `ViewModel` holds one inhibition of the kit's
  (`inhibit::Inhibitor`, decision 0209's `KeptAwake`: IDLE and SUSPEND)
  in the top bar's application and with no window -- the person's choice
  is the session's, as Caffeine's is, not a window's surface's -- as every
  app holds the session off (R23.15), and the session holds it and
  forwards it to logind. The inhibitor held is the toggle's state -- there
  is no second record of it --, taken only in a registered application,
  let go as the toggle is turned off and as the `ViewModel` ends; the
  process's end -- the shell's restart, the session's end -- closes its
  bus connection, and the session manager lets go of what it held. A
  component started anew starts it off, as Caffeine starts each session.
  Its icon, a coffee cup, is the shell's own in its GResource (R10.3,
  decision 0109): Adwaita has none.
- **Each setting from its one owner** (decision 0217), over the buses
  (Q-629): the brightness and the battery from the settings daemon
  (`de.ts13.atomos.SettingsDaemon.Power`, decision 0215; `GetAll` as its
  name gains an owner, then its `PropertiesChanged`), and the volume from
  the same daemon's `de.ts13.atomos.SettingsDaemon.Sound` the same way; Do Not Disturb from
  the notification daemon, which answers the owner of
  `de.ts13.atomos.DesktopShell` alone -- the top bar asks the bus for that name
  once (`RequestName`, queued, never replacing and never replaceable), and
  asks the daemon's `State` as the daemon's name gains an owner and as the
  bus hands it the name (`NameAcquired`) while the daemon's name has one --
  never a name nobody owns, which a start where the shell comes first said
  at warning (roadmap M22.420); Suspend, Restart, Power Off and Log Out from
  the session manager (`org.gnome.SessionManager`'s `Suspend`, `Reboot`,
  `Shutdown`, `Logout(1)`, `CanSuspend`, `CanReboot`, `CanShutdown`
  answering gnome-session main's `ActionAvailability`), as gnome-shell main
  asks them, Log Out in gnome-session's `no confirmation` mode (section 9,
  item 15); what holds the session's end off from the same owner, as
  GNOME Shell's end-session dialog reads it (`InhibitedActions` and its
  `PropertiesChanged`, `GetInhibitors` read again at each `InhibitorAdded`
  and `InhibitorRemoved`, each inhibitor's `GetFlags`, `GetAppId` and
  `GetReason`). The shell makes no call on the system bus (roadmap M22.377).
  The desktop shell ends the session no other way. Every call is made with
  `NO_AUTO_START`: the menu starts no owner.
- **What is shown is what the owners said.** A slider dragged writes
  `Brightness` and shows the value at once; while writes run, the daemon's
  announcements of earlier values -- the echoes of earlier writes -- are
  not shown, which would pull the slider back under the person's hand, and
  the last write answered, the daemon's last word is
  (`atomos-shell-model::quick_settings::Slider`). A key steps it by the
  daemon's own `StepUp` and `StepDown`, and the slider moves as the daemon
  announces the brightness reached. The grid is laid out again only as the
  backlight comes or goes, so the slider keeps its drag and its focus. The
  Do Not Disturb toggle shows what was asked while the daemon answers, and
  the daemon's word after: each asking has its ticket, and an answer is its
  own asking's (`Toggle`), so that a refusal of a later asking leaves what
  the daemon took of an earlier one, even for on, off and on again before
  the first answer. The toggle cannot be used while the daemon's state is
  not known. The power menu's owners are asked again each time the menu
  opens, as polkit's answers change without a signal (`ShutdownItem`'s
  `forceUpdate`).
- **Suspend is the session manager's**, as gnome-shell main has it
  (`systemActions.js`: `CanSuspend`, `Suspend` of `org.gnome.SessionManager`;
  roadmap M22.377, which moved it from logind once M22.94 served it). The
  session manager asks logind's `Suspend` interactively, which honours its
  inhibitors, the apps' among them. It takes `Suspend`, `Shutdown` and
  `Reboot` from the top bar's unit alone, read of the caller's
  credentials on the bus, and refuses every other client with
  `AccessDenied` (`atomos-session-manager`'s `caller`).
- **An answer the session manager could not give shows its entry greyed,
  with why** under its name -- "Not allowed on this computer" where the
  question was refused (`AccessDenied`: logind's refusal, which the session
  manager passes on), "The computer did not answer" otherwise --, never
  hidden as if the machine could not, and never offered to fail once
  chosen (roadmap M22.377; the model's `Answer`, `Hindrance`). An owner
  that does not know the question (`UnknownMethod`) offers nothing. The
  panel says to the journal what the menu's entries show whenever it
  changes, read of the entries' widgets -- shown or not, sensitive or
  not, and the reason under the name ("the power menu's entries: Suspend
  greyed (Not allowed on this computer), ..."), not of the model they are
  made from --, the record the desktop's QEMU test judges. A question that
  failed is said to the journal only where its failure is not the one
  said last, in the panel and in the session manager alike: each opening
  of the menu asks again, and a refusal known adds nothing.
- **The session's end is offered on an answered call, never on a name.**
  The session manager's answer to `CanShutdown` offers Restart, Power Off
  and Log Out at all, each then as its `Can` method says (Log Out
  whatever they say); an owner of `org.gnome.SessionManager` that does
  not serve them -- one serving only the inhibitions -- offers none, and
  its refusal is said to the journal. M22.94 (01-endsession, amended
  2026-12-23) serves gnome-session's five methods together.
- **An end is offered only where it can be carried out**
  (`PowerMenu::offers`, block sessionends), as Lock is not offered until
  it locks: an end with nothing held off comes at once, which takes the
  session manager alone; one an app's work holds off is asked of the
  person in the shell's end-session dialog, which the shell does not
  serve until the own UI library's (uiportshell4), so while an app holds
  it, Restart, Power Off and Log Out are greyed, and under each the apps
  are named by their desktop entries' names -- the dock's -- with their
  own reasons and what to do next ("Files: Operations are running",
  "Finish its work, or close it first."). An action refused when it is
  chosen -- logind's word, passed on by its name -- is said under its
  entry, which stays offered, until it is chosen again; a refusal that
  comes with a hold is said by the hold instead, and what holds the end
  off is read again at every refusal, so that a hold the shell had not
  heard of -- its first reading failed -- is said, not "The computer did
  not answer". Log Out has its reason line as the other three have
  theirs (a label in the existing template, the small mend of a defect a
  person meets that the own-library order of 2026-12-26 allows).
- **No Lock** until the compositor locks the screen on logind's `Lock`
  (M22.109): a control that looked as if it locked and did not would leave
  a machine open. M22.109 adds the button, with its `LockedHint` case.
- **The volume** (the slice's second part, roadmap M22.12 and M22.19):
  the settings daemon is the session's one client of the sound server
  for the shell (decision 0215 as amended 2026-12-24, decision 0241's
  amendment of the same day) -- the top bar links no sound library and
  holds no socket of the sound server's, and the volume keys, which the
  daemon will serve (02-mediakeys), share its functions. `Item::Output`
  and `Item::Input` follow the system row, each a whole-width slider:
  its icon a button that mutes and unmutes (accessible as "Mute" or
  "Unmute", upstream's `iconLabel`), the scale in percent of
  `PA_VOLUME_NORM` written as it moves -- the daemon mutes at nought and
  raises a silent device it unmutes to a quarter, as `StreamSlider` does
  --, and an arrow opening its devices' menu where there is more than one
  device (`menuEnabled`), headed by the desktop's nouns "Output Device" or
  "Input Device" -- Settings' own, where gnome-shell says "Sound Output"
  and "Sound Input" (clarity round 3, root D1) --, its entries the
  Settings' entries, each device or each usable port of one, named alike
  (`atomos_settingsd::sound::choices`, decision 0215 as amended 2026-12-28), the
  default checked, a choice made the server's default on its port; made again as a
  device comes or goes, the menu keeps the focus on the device that had
  it, or gives it to the first where that device is gone. The slider shows
  nought while its device is muted; a drag is not pulled back by the
  daemon's echoes (`Slider`, the brightness's mechanism); a muting shows
  what was asked until the daemon announces it, never its call's answer,
  which can come after a later announcement. Each slider's icon is the
  desktop's one icon of a volume (`atomos-device-presentation`), the
  Sound page's: its level's third, muted its own icon at any level and a
  silent device the lowest level's -- where gnome-shell draws the kind of
  device, speakers or headphones, the same at any level and muted. The
  output's slider shows with an output; the input's only while anything
  records (the
  daemon's `Recording`) -- the Settings' level meter too, which keeps the
  microphone open: upstream's `_maybeShowInput` passes over the volume
  controls by the `application.id` each gives itself, which any program
  can take to record unseen, so none is passed over here (block
  soundpage2, 2026-12-26). The top bar shows the output's level icon
  (the same icon, `getIcon`'s thirds) between Do Not Disturb and the
  battery, and a scroll over it moves the volume 2 % a step
  (`scrolled`, `SLIDER_SCROLL_STEP`), over the icon alone as upstream's.
- **Submenus are one mechanism.** An item that `Item::has_submenu` names
  its submenu and the `QuickMenuToggle` that opens it in one place,
  `QuickSettingsMenu::submenu_of`; the menu keeps one open at a time
  (`quick_settings::submenu`), lays it under its row, dims the rest, and
  closes it on Escape. `QuickMenuToggle` is upstream's: a toggle running
  its setting and an arrow opening its menu, each named for a screen
  reader, the opener carrying the expanded state; with no action, the
  item opens its menu itself, as the system row's power item does; a
  slider opens its devices' menu by its arrow, `submenu_of` naming the
  opener -- a toggle's or the arrow -- and the revealer alike. A menu
  closes as its slider hides or its devices fall to one. The network's
  and the power profiles' toggles are its next users.
- **Motion** (decision 0257): a submenu expands in place under its row,
  pushing the rows below down as gnome-shell's overlay does --
  disclosure, the `GtkRevealer`'s own slide -- and the rest of the grid is
  dimmed to 60 % of its brightness meanwhile (`_setDimmed`, at once: no
  program's stylesheet sets a transition, §5d.49). The popover fades in
  as it opens, as the date menu's does -- the kit's `motion::opening`, a
  kind decision 0257 was amended for on 2026-12-23 -- and closes at once.
- **The keyboard**: Tab moves through the controls in the grid's order,
  and the arrow keys between the rows; a submenu's toggle opens it by
  Enter or Space, the focus going to its first action, which Enter runs;
  Escape closes it before the menu, the focus back on its toggle.
- **Settings** is `de.ts13.atomos.SystemSettings`, started by D-Bus
  activation with the activation token as the dock starts an app
  (section 3a); its button is hidden where the entry is not installed or
  not activatable. The battery's button opens the Settings too.

## 4. Settings read

- No schema of its own: the dock's order is fixed (section 1), and
  gnome-shell's `favorite-apps` has nothing here to set (the owner,
  2026-12-24 14:50).
- `org.gnome.desktop.interface` (`clock-format`, `clock-show-weekday`,
  `clock-show-date`, `clock-show-seconds`, `show-battery-percentage`),
  followed live, and
  `org.gnome.desktop.calendar show-weekdate`: gsettings-desktop-schemas',
  the desktop's own settings every GNOME program reads, not GNOME Shell's.
  Without them the clock shows GNOME's default format and the calendar no
  week numbers.

The desktop shell writes none.

## 5. Command line

`atomos-shell ROLE`, ROLE one of `panel`, `overview`, `switcher` and
`close-dialog`, read by its tree in `atomos-arguments`' model
(`atomos_shell::command_line`, D-20261223-0659-4) before anything starts:
a role by any prefix that names it alone, as gnulib's `argmatch` takes a
word; no role, two, or a word that names none refused in GNU's words --
the roles listed -- with status 2, before any display, font or bus is
opened (2026-12-26, desktopgrammar; before, the program's own message
with 1); `--help` and `--version` as every atomos program answers them. A
`WAYLAND_DISPLAY` that names no socket, a socket that cannot be reached,
or a compositor that grants the process no role, is refused on standard
error or in the journal with exit code 1. A component whose connection ends says so to
the journal and ends with exit code 1, as GDK ends it where its own
connection ends first: every end a component comes to by itself is a
failure, which its unit starts it again after (100 ms growing to 5 s,
never given up); at a session's end its unit is stopped first.

## 6. Tests

- `atomos-shell-model`: 77 unit tests and nine property tests (any events
  keep the desktop in bounds; any update keeps the launcher entries in
  range; a sender leaving drops exactly the entries it last updated; every month's grid is six weeks in a row around it; any list a provider
  sends is read within its bounds or refused whole; a running count never
  runs backwards, a countdown never up; the quick settings' grid holds
  every item shown once, in the menu's order, within its columns; a
  brightness the settings daemon publishes -- for any backlight, after a
  drag or any number of its steps -- is shown and asked back as the same
  percent, with the daemon's own `backlight.rs` as the oracle; the
  volume's icon rises with its level and a scroll keeps it within 0 to
  100).
- `atomos-shell`: 18 unit tests (the role, the launcher signal's reading,
  the system clock's timer and zone, the protocol's generated code, the
  messages, the quick settings' names held to the daemons' own); 71
  window tests on the harness's headless display -- the switcher, the
  close dialog (its words, Wait focused and the default, each choice's
  request, Escape a Wait, hidden at 0), the
  overview and its strip's threshold, the top bar and date menu, the
  protocol against the compositor's own server and spoken by hand, the
  binary on its command line and started as its unit starts it, against a
  display that grants it no role, launcher entries
  leaving with their sender over the test's bus, the German catalogue,
  the kit's conformance call, and every launch against the testkit's fake
  activatable app on the test's bus (`Activate` with the token under both
  keys and none without one, the name the app's alone, a refusal and an
  app not on the bus with the token withdrawn, a refusal through the
  overview, no bus, and an entry not activatable -- the fixture's
  Terminal, listed by GIO -- neither in the dock nor in the search nor
  started), and the providers against fake providers on the test's bus
  (the declared entries alone, a live item's count and its buttons run as
  the app's actions, the date menu asked as it opens, the overview's
  sections narrowed and opened, a late or unreadable answer passed over,
  no bus, each component's way), and the quick settings against fakes of
  their owners on the test's bus -- the settings daemon served from its
  own introspection, a notification daemon answering the owner of
  `de.ts13.atomos.DesktopShell` alone, and the testkit's session manager, served,
  refusing every question as logind refuses it today, or serving the
  inhibitions alone, leaving and coming back (the
  owners' state shown, a desktop without battery or backlight, the
  brightness dragged, stepped and told, a drag not pulled back by the
  daemon's echoes, the slider keeping its focus as it moves, Do Not
  Disturb asked, refused, told, told in another shape and the desktop shell's name
  lost and handed back, each owner's actions and their absence, the
  session's end offered on an answered call alone, an answer it could not
  give shown greyed with why and asking nothing, the keyboard alone --
  the Tab chain, an arrow key, the power menu opened and Suspend run by
  keys --, a menu toggle's setting and arrow, the Settings by activation,
  no bus, the top bar started with them; the volume the daemon's, its
  writes, mutings and refusals, the input shown while an app records, a
  slider's menu choosing its device and keeping its focus as devices come
  and go, a scroll over the top bar's icon), the close dialog; six
  translation tests. Twenty-one reference pictures with their accessibility
  trees (`tests/golden/`), the quick settings' among them in English and
  German, muted, with the output's devices open, with the input
  recording, the top bar's volume icon, and the close dialog's.
- Fuzz targets: `drive_shell_desktop` (any events against the model's
  client) and `drive_launcher_entries` (any run of launcher updates and
  senders leaving the bus).
- Line coverage of both crates' own source is 100 % by the coverage
  stage's measure.

## 7. Translations

The catalogues are gnome-shell's and gnome-desktop's own, taken from Debian
13's compiled catalogues (`gnome-shell-common` 48.7,
`libgnome-desktop-4-2t64` 44.1), merged into the domain `atomos-shell`
with its template: 91 languages, of which 45 translated every message
at the port; `LINGUAS` names the desktop's languages, `atomos_gettext::languages` (D-20261227-2016; R9.5),
each translating every message. Of the desktop shell's own messages, "Workspace %d" and the close
dialog's four -- its title, its description, Force Quit and Wait -- are
gnome-shell's too, and translated where gnome-shell's catalogue has them;
the accessible
names of the providers' lists -- "Live Items", "World Clocks and Weather",
"Search Results of the Apps" -- are new, and every language of `LINGUAS`
translates them, as R9.5 says.
The volume's messages -- "Volume", "Microphone", "Open menu", "Mute" and
"Unmute" -- are gnome-shell's own, every one translated in some catalogue,
taken from the `gnome-shell-common` 48.4 package in the build cache; the
devices' headings "Output Device" and "Input Device" are the desktop's
nouns (`atomos-device-presentation`), their translations taken from GNOME
Settings' catalogues (main, 636312669359), as the Settings' own are.

## 8. Dropped, and why

- The app grid, its folders and its pages: the dock holds every app (the
  owner, 2026-12-20).
- Window thumbnails and workspace thumbnails: the compositor draws the
  windows in the overview; the strip shows one tile per workspace.
- The search providers' `.ini` files under `gnome-shell/search-providers`:
  a provider is declared by its desktop entry's `Implements=`, the Desktop
  Entry Specification's own key, and the image's data directories alone
  are read (decision 0262). Settings' and the Calculator's providers are
  later slices (M22.52).
- The world clocks and weather read from the apps' settings by the desktop shell
  (upstream's `WorldClocksSection`, `WeatherSection`): the apps tell their
  entries themselves (decision 0262).
- The notification list in the date menu, the media controls (MPRIS,
  M22.79): later slices. Of the quick settings, the network and airplane
  mode (the third part), and the toggles of later rows (section 3b).
- The volume menu's "Sound Settings" item: it asks the Settings'
  `app.show-panel` for `sound` once the quick settings are ported onto the
  library (M22.576), as the battery's button asks for `power` (below).
- The sound played as the volume changes (`_notifyVolumeChange`'s
  feedback): the shell plays no sound.
- Overamplification (`allow-volume-above-100-percent`): the daemon's
  level ends at 100 % of `PA_VOLUME_NORM`.
- A device item's icon, and its origin beside its port on the machine's
  own card (`StreamSlider` via Gvc's `UIDevice`): each entry is named as
  the Settings name it, the port alone where no other entry shows it on
  the machine's own card, else the port and the card ("Analog Output –
  C-Media USB Headphone Set"), with gnome-shell's en dash.
- The top bar's microphone icon while an application records
  (`InputIndicator`): the privacy indicator's (07-privacyindicator,
  decision 0274 §7), so that one place says the microphone is in use.
- The system row's screenshot button: the screenshot tool is the
  compositor's and the portal's (decision 0219), a later slice.
- Switch User: the greeter (M22.17) has no switching of a running
  session yet, and it stays out until it has (R21.9).
- The brightness slider's submenu of one slider per monitor
  (`BrightnessSliderMenu`): the settings daemon drives the panel's one
  backlight (decision 0215).
- gnome-shell's lockdown settings (`org.gnome.desktop.lockdown`) and its
  `always-show-log-out`: no atomos machine sets them; Log Out is offered
  wherever the session manager answers, where gnome-shell hides it for a
  single local account.
- The battery opens the Settings, not their Power panel at once: the
  Settings' `app.show-panel` (upstream's `launch-panel`, decision 0262
  point 5) opens a panel by its word, and the quick settings' port onto
  the library (M22.576) asks it for `power`, as R21.9 says.
- Upstream's events in the calendar (Evolution Data Server): none on the
  atomos Desktop; the days are not interactive, as upstream's are only with
  an event source.

## 9. Improvement list

Legend: **F** = fixed without asking (a bug), **D** = a change a person
sees, which needs a product decision.

1. **F** A component of the desktop shell crashing takes no other with it, and
   its unit starts it again (R22.38; the coordinator's ruling of 2026-12-23 22:15); upstream's shell
   crashing took the session.
2. **F** The clock is woken by the kernel on the minute, and at once when
   the time or the zone is set, rather than by a timeout that drifts
   (R21.1).
3. **F** The apps are read after the first frame, and again whenever one
   is installed or removed (R12.4).
4. **F** No app is forked by the desktop shell: each is launched by D-Bus
   activation and runs in its own installed and confined unit, and
   inherits nothing of the desktop shell's (section 3a).
5. **D** The dock shows every app (the owner's decision of 2026-12-20), in
   one fixed order -- by name, folded -- with no favourites, no pinning
   and no reordering (the owner, 2026-12-24 14:50).
6. **D** The Unity launcher API's progress, count and urgency on the dock,
   which gnome-shell does not read and dash-to-dock does. An entry is its
   last sender's, and goes when that sender's unique name leaves the
   session bus (`NameOwnerChanged` with no new owner), as dash-to-dock
   drops a remote's: an app that crashes mid-download leaves no progress
   bar behind.
7. **F** The brightness slider's keys step by the settings daemon's own
   twenty perceptual steps, the brightness keys' (decision 0215), where
   gnome-shell's slider moves by its own fixed fraction of the range.
8. **F** Do Not Disturb is the person's setting of the desktop's, kept
   across sessions in the desktop's preferences, not a GSettings key: the
   toggle and the Settings change the one value, which the notification
   daemon follows (*Amended 2027-01-01*, desktopsettings); an answer to
   the toggle is matched to its own asking by its ticket.
9. **D** Log Out is offered wherever the session manager answers, where
   gnome-shell hides it for a single local account (section 8).
10. **F** The brightness slider is not pulled back while it is dragged:
    the daemon's echoes of earlier writes are not shown while writes run.
11. **D** An action the session manager could not say may be taken is
    shown greyed with why under its name (section 3b), where gnome-shell
    hides it (`_updateHaveSuspend`'s `catch`): the person sees that the
    machine has the action and that the computer does not let it be taken
    now, rather than a menu that lost an entry (roadmap M22.377).
12. **D** The close dialog's default is Wait, not Force Quit: Enter waits,
    so that a key meant for the frozen app ends nothing (gnome-shell#5781:
    with Force Quit the default, an Enter meant for the app ends it). Force
    Quit is a deliberate click, or Tab and Space.
13. **F** Wait asks the app again at once, and the dialog comes back only
    when that question too goes unanswered for the bound; upstream shows it
    again after a fixed time whether or not the app was asked
    (gnome-shell#7110).
14. **F** An app that answers late, however late, is shown as responding
    again at its answer, with no input needed; Force Quit ends the app's
    whole unit, read from the control group of the process the kernel
    named at the connection, where it runs in an app's own, else that
    process alone, through its pidfd, and closes the connection, so that a
    window held by a forked process goes too (mutter#1822, mutter#4038;
    the compositor's porting record, "A client that stops answering").
15. **D** The dock goes out below while the search shows its results and
    comes back when it is emptied, and comes in from below and goes out
    below with the windows' passage, moved by the compositor on the
    passage's own clock (the owner, 2026-12-29 20:49; decision 0257,
    amended): gnome-shell keeps its dash in place while it searches; here
    the results' cards and the dash's plate, of one colour, lay one above
    the other (seen by the owner on the test laptop).
16. **D** Log Out, Restart and Power Off end the session at once where no
    app's work holds it off, and are asked only where one does (the
    owner, 2026-12-27 15:26, D-20261227-1526-19): Log Out is asked as
    gnome-session's `Logout(1)`, `no confirmation`, where gnome-shell asks
    `Logout(0)` and its dialog asks the person every time, and the session
    manager reads `Shutdown` and `Reboot` alike. Until the shell serves its
    end-session dialog, an end held off is not offered, its entry naming
    the apps (section 3b).

## 10. Against the rulebook

- R4 (MVVM): the model crate decides, the ViewModels bind, the templates
  show.
- R12.4: nothing blocks the main loop -- no roundtrip on the socket, the
  zone read on a worker thread.
- R16.2: the date menu is made when first opened.
- §23 (interaction patterns): the kit's conformance call is made; the desktop
  shell's departures -- no primary menu, no app keys -- are asserted with
  their reasons (`tests/window/conformance.rs`).
- Known gap: the reference picture of the date menu is drawn in a window
  of its own, as Weston's headless output maps a grabbing popup only on a
  person's input event; a test checks that the popover holds the same
  menu.

## 11. Interaction review

The desktop shell against the rulebook's §23 and gnome-shell main (`9f080c59`),
2026-12-21 (R23.14).

| Pattern | The desktop shell | Upstream main | State |
|---|---|---|---|
| Header (R23.1) | none: the top bar is the desktop shell's own surface | the same | kept |
| Primary menu (R23.2) | none; the clock's date menu and the quick settings, the system menu among them | the same | kept |
| Keys (R23.9) | Escape anywhere in the overview, Enter in the search; Super and Alt+Tab are the compositor's to bind, and tell the desktop shell over the protocol | Super, Alt+Tab, and Super+V and Super+M (`toggle-message-tray`) in Mutter's and gnome-shell's bindings | departure, for one key: Super+M opens the date menu in a later slice; Super+V, upstream's other binding for it, opens the clipboard history (Q-648, roadmap M22.161) |
| Widths (R23.7) | the windows are the compositor's to size: the top bar spans the output, the overview fills it | the same | kept |
| Search (R23.4) | the overview's entry, focused when it opens | the same | kept |
| Long work (R23.5) | none | none | kept |
| Dialogs (R23.8) | the close dialog: a window of a component of its own, over another program's window, so no `AdwAlertDialog`, which needs a parent window in the same program; its content is upstream's `MessageDialogContent`, Wait the default | `CloseDialog`, a `ModalDialog` in gnome-shell's own stage, Force Quit the default | departure: Wait the default (section 9, item 7) |
| Preferences (R23.10) | none: the desktop's settings | none | kept |
| Help (R23.11) | none yet: the manual's page on the desktop shell is a later step | Help in the system menu | departure, a later slice |
| About (R23.12) | none: the desktop shell is no app | none | kept |
