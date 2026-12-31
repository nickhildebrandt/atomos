# 0262 -- Apps contribute to the shell as declared providers, one interface a kind

**Date:** 2026-12-22 · **Status:** amended 2026-12-31 by 0457 (the ground
of the commands' point 7: an AI interface is built, on a way of its own);
accepted (the owner, voice, 2026-12-22 ~13:45: "one provider for search and
other shell things, so our apps always work perfectly with the shell"; the
design left to the evidence, ~13:58) · **Paragraphs:** §5, §13a · rulebook
R4.6, R12.3, R14.1, R18.2, R21.1, R22.4, R22.5, R22.36, R23.16 · roadmap
M22.12, M22.50, M22.52, M22.60, M22.154, M22.288 ·
**Builds on:** [0138](0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)
(the Clocks' alarm service),
[0150](0150-atomos-dbus.md) (GDBus in every GLib process),
[0205](0205-the-central-search-s-names-index.md) (apps as
`org.gnome.Shell.SearchProvider2` providers, the shell's side improved),
[0206](0206-the-weather-app-and-its-forecast-service.md) point 8,
[0238](0238-apps-are-launched-by-d-bus-activation.md) (an app reached by
its well-known name),
[0267](0267-one-overview-shape.md) (the label colours a live item carries,
amendment of 2026-12-23) · **Amended 2026-12-23** by
[0329](0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md):
a kind more, actions on files, offered by Files and the viewers; what an
installed entry declares read once for the shell and Files
(`atomos-shell-interface::declaration`) · **Amended 2026-12-24** by 0329
point 2 (the coordinator's ruling): an entry declares only where its file
lies beneath the image's read-only `/usr` · **Amended 2026-12-25** (block
onepalette): a live item's label colour is `atomos-palette`'s `Accent` ·
**Amended 2026-12-26** (block commandsearch2, the shell's half of
D-20261224-1434-8; amendment below): a kind more, the commands of the app
in front, found from the overview's search, served below the app's path
(point 1 amended); a provider kept by its name and its path ·
**Amended by:** [0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
(2026-12-31, D-20261231-1818, which replaces D-20261224-1434-6: the
commands' point 7 stands on the AI interface's own way, not on its
absence) · **Amendment proposed 2026-12-31** by the coordinator (block
searchfocus, below point 3; awaits the owner, Q-736): search results and
the commands served as `de.ts13.atomos.DesktopShell.SearchProvider1`,
GNOME's methods with the activation token in the time stamp's place

## Context

The owner asked for one modular way by which an app contributes to the
shell -- search results, live items such as a running timer, entries of
the date menu such as world clocks and the weather, media controls, quick
actions, notifications -- so that every app of the desktop meets the shell
the same way, and Weather's and the Clocks' integrations are not each a
coupling of their own.

What upstream does, and why it is not taken whole:

- **GNOME** has one mechanism per feature, each a coupling of its own: the
  search through `org.gnome.Shell.SearchProvider2` and a key file in
  `gnome-shell/search-providers/`; the world clocks by the shell reading
  `org.gnome.clocks`' GSettings key and libgweather; the weather by the
  shell running libgweather itself, told the Weather app's places by
  `org.gnome.Shell.WeatherIntegration`; timers not at all (a running timer
  shows only as Clocks' notification when it ends). The shell depends on
  each app's private settings schema.
- **KDE Plasma** has KRunner's D-Bus runners (`org.kde.krunner1`, declared
  by a desktop file) and StatusNotifierItem for tray icons, which carry an
  app's own menu, not structured state.
- **Apple's Live Activities** (iOS 16.1) show an app's ongoing task on the
  Lock Screen and the Dynamic Island: the app hands the system a small,
  bounded state, and the system draws it, a timer counting by itself
  from a date the app gave -- the app is not woken each second.
- **The Desktop Entry Specification** (1.5, "Interfaces") has `Implements=`:
  a desktop entry lists the D-Bus interfaces its app serves "on the same
  object path" as its `org.freedesktop.Application`, the app being
  `DBusActivatable`; an interface may ask for a group of keys of its own
  name. That is a standard declaration, already read by everyone who reads
  desktop entries, for exactly this.

What atomos already holds: Weather serves `SearchProvider2` (M22.60); the
Clocks' timers and alarms live in their alarm service on the session bus,
`de.ts13.atomos.Clocks.Alarms`, which says every change whole by `Changed`
(decision 0138); notifications are served by `atomos-notifications` over
the two standard interfaces (M22.12); the dock reads
`com.canonical.Unity.LauncherEntry` (decision 0209).

## Decision

1. **A provider is declared by its desktop entry's `Implements=`** (the
   Desktop Entry Specification, "Interfaces"), and served on the session
   bus by the app's well-known name -- its desktop file ID without
   `.desktop` -- at the app's object path, the one its
   `org.freedesktop.Application` is at (decision 0238); but the commands
   of the app in front, at `<the app's path>/commands` (amended
   2026-12-26, below: one path cannot hold the app's own
   `SearchProvider2` and the commands' both). No key file of a
   second format, no `gnome-shell/search-providers/`: the one file the
   shell reads anyway says it. Weather's `.search-provider.ini` goes.
   A helper that is no app (the Clocks' alarm service) declares itself by
   its own hidden desktop entry (`NoDisplay=true`), as it does already.
2. **The shell trusts only what is declared, where the image put it**: an
   entry declares only where its file lies beneath the image's read-only
   `/usr`, named without a `..` (amended 2026-12-24 by 0329 point 2) --
   never the person's (`XDG_DATA_HOME`), nor a directory a process of the
   person's adds to `XDG_DATA_DIRS` -- and a signal is taken only
   from the connection that owns the declared name. Who may own a name is
   the bus broker's policy (decision 0240, M22.37); until a confined app
   is refused the `de.ts13.atomos` names, any process of the person's could
   own an app's name first -- the same hole decision 0240's row names for
   the shell's own name, closed by the same row.
3. **One interface a kind; a standard where one exists:**

   | Kind | Interface | Declared |
   |---|---|---|
   | Search results | `org.gnome.Shell.SearchProvider2` (GNOME's, its semantics kept) -- proposed amendment below, awaits the owner (Q-736) | `Implements=` |
   | Live items: an ongoing task -- a running timer or stopwatch, a ringing alarm, the next alarm | `de.ts13.atomos.Shell.LiveItems1` | `Implements=` |
   | Date-menu entries: world clocks, the weather | `de.ts13.atomos.Shell.DateMenu1` | `Implements=` |
   | Media controls | `org.mpris.MediaPlayer2` (MPRIS 2.2) | `Implements=` and the player's `DesktopEntry` property |
   | Quick actions | the Desktop Entry Specification's `Actions=`, run by `org.freedesktop.Application.ActivateAction` | the entry itself |
   | Notifications | `org.freedesktop.Notifications` 1.2 and `org.gtk.Notifications` (decision 0205's rows, M22.12) | GNOME's `X-GNOME-UsesNotifications=true`, which Settings lists |
   | Actions on files, which Files and the viewers offer (added 2026-12-23, [decision 0329](0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md)) | the app's own action, run by `org.freedesktop.Application.ActivateAction` with the files' URIs | `Implements=de.ts13.atomos.FileAction1` and the entry's group of that name |
   | The commands of the app in front, found from the overview's search (added 2026-12-26, amendment below) | `org.gnome.Shell.SearchProvider2` (GNOME's semantics kept) at `<the app's path>/commands` -- proposed amendment below, awaits the owner (Q-736) | `Implements=de.ts13.atomos.DesktopShell.Commands1` |

   atomos's own two interfaces are named under the shell's name, as GNOME
   names the interface its shell asks of apps, and carry their major
   version in the name, as the D-Bus API design guidelines ask
   (`SearchProvider2`, `Notifications1`). Before 1.0 the version is never
   raised for compatibility (decision 0082): a change breaks, and every
   provider is changed with it.

   > **Amended 2026-12-27** (roadmap M22.262, block desktopshell): the
   > shell's name is `de.ts13.atomos.DesktopShell`, so that "the atomos
   > Shell" names the adopted fish alone (D-20261223-0426), and the two
   > interfaces are `de.ts13.atomos.DesktopShell.LiveItems1` and
   > `de.ts13.atomos.DesktopShell.DateMenu1`, renamed with every provider
   > and no former name kept (decision 0082). The component this record
   > calls "the shell" is the desktop shell, its word in every current
   > text (CONTRIBUTING's glossary).

   > **Proposed amendment: a proposal of the coordinator's, 2026-12-31**
   > (block searchfocus, roadmap M22.793; it awaits the owner, whose
   > question is [Q-736](../QUESTIONS.md); the two rows of the table
   > above stay as the owner has them until the owner answers). Search
   > results, and the commands of the app in front at
   > `<the app's path>/commands`, are served as
   > `de.ts13.atomos.DesktopShell.SearchProvider1`, atomos's own
   > interface under the desktop shell's name, as this point names
   > atomos's own interfaces:
   >
   > - *GNOME's methods and their meaning kept*: `GetInitialResultSet`,
   >   `GetSubsearchResultSet`, `GetResultMetas`, `ActivateResult` and
   >   `LaunchSearch` ask and answer what GNOME's
   >   `org.gnome.Shell.SearchProvider2` asks and answers.
   > - *The token in the time stamp's place*: `ActivateResult` and
   >   `LaunchSearch` end in `s activation_token`, the
   >   `xdg_activation_v1` token of the person's act (empty for none),
   >   where GNOME's end in `u timestamp`, an X11 time stamp no Wayland
   >   compositor reads; the provider hands it on, so that the window the
   >   result opens has the keyboard at once (the rulebook's R22.88).
   > - *GNOME's own interface said and not taken*: an image's entry whose
   >   `Implements=` names `org.gnome.Shell.SearchProvider2` is no
   >   provider; the desktop shell says it to the journal
   >   (`shell-search-provider-not-taken`) and asks it nothing.
   > - *The reason*: one name must not carry two signatures. Under
   >   GNOME's name, a provider or a caller that follows GNOME's text
   >   would be answered `org.freedesktop.DBus.Error.InvalidArgs` by
   >   every one that follows ours, and the other way round; under its own
   >   name the difference is said where a reader of the introspection
   >   meets it. A new name starts at version 1, by the version rule
   >   above.
   >
   > The code serves this since 2026-12-31, by the coordinator's ruling
   > on the review of the block searchfocus. Where the owner answers Q-736
   > the other way -- GNOME's interface exactly, no token --, the name and
   > every provider go back with it, and a window opened from the search
   > may need a click before it takes the keyboard.
4. **The two own interfaces have one shape**, the alarm service's
   (decision 0138): `GetItems() -> aa{sv}` and the signal
   `ItemsChanged(aa{sv})`, every item whole after any change, never a
   delta. An item is a dictionary:

   | Key | Type | What |
   |---|---|---|
   | `id` | `s` | the provider's own, unique in its list |
   | `title` | `s` | what it is: the timer's name, the city |
   | `subtitle` | `s` | a line more: "Clear sky, 14 °C" |
   | `icon` | `s` | a themed icon's name |
   | `counts-down-to` | `x` | a running countdown: its end in `CLOCK_BOOTTIME` nanoseconds |
   | `counts-up-from` | `x` | a running count: the `CLOCK_BOOTTIME` nanosecond it would have been nought, before the boot for a count begun in an earlier one |
   | `stands-at` | `x` | a count held: the nanoseconds it shows |
   | `zone` | `s` | a clock: an IANA time zone, whose wall time the shell shows |
   | `at` | `x` | a moment of the wall clock, in seconds since the Unix epoch: shown as the time of day it falls at, in the person's zone and format, never counted (the next alarm) |
   | `colour` | `s` | the label colour the person gave it (decision 0267): a word of `atomos-palette`'s accents, any other word refusing the item (amended 2026-12-23 and 2026-12-25, below) |
   | `urgent` | `b` | it asks for attention: an alarm ringing |
   | `action` | `s` | what a click on it does: a detailed action name, `app.show-timer::<id>` |
   | `buttons` | `a(ss)` | at most three buttons: a label and a detailed action name each |

   At most one of the five keys of time. **The shell draws the time
   itself**, from the one moment the provider gave, as a Live Activity's
   timer counts: a provider says a running countdown once, not each
   second, and is woken by nothing while it runs. `CLOCK_BOOTTIME` is the
   clock the Clocks count by (decision 0110): it goes on through a suspend,
   as a kitchen timer does, and no change of the wall clock moves it.
5. **An action is the app's own action**, run by
   `org.freedesktop.Application.ActivateAction` on its name and path --
   the way a notification's button runs one (`org.gtk.Notifications`) --
   so a provider adds no method for what the person does: pausing a timer
   from the top bar is the alarm service's `pause-timer` action, the same
   one its own window could run. The shell parses the detailed name with
   GIO's own rule (`g_action_parse_detailed_name`) and refuses an action
   under any group but `app.`.
6. **Nothing is polled, and nothing is started for nothing.**
   - Search providers are started by the bus when the person types (the
     call activates them), each call with a deadline (1 s; a provider
     past it shows nothing for that query), and the answers to a query
     typed over are dropped as they come (a counter of the queries: a
     provider's own work cannot be cancelled over the bus, so a
     `Cancellable` would end only the shell's wait). A query that narrows the last
     -- as many terms, each starting with the term before -- asks
     `GetSubsearchResultSet` with the provider's last results, as GNOME's
     `_isSubSearch` does. Each provider's section is shown as it answers.
   - Live items are read from the providers that run: the shell asks
     `GetItems` of a declared provider when its name gains an owner and
     listens to `ItemsChanged`; a provider that leaves the bus takes its
     items with it. **A provider with a live item keeps itself on the bus
     while the item lives** -- the alarm service does already while a
     timer runs; the Clocks' window hides when it is closed, so that the
     application, and its stopwatches' items, stay until the person quits
     it -- so the shell never starts a provider to find out whether it has
     one.
   - Date-menu entries are asked of the declared providers when the date
     menu opens -- the menu shows what it was told last at once and
     replaces it as answers come -- and followed by `ItemsChanged` while
     the provider runs.
   - The shell wakes once a second only while a running count is shown,
     at the second's edge; otherwise the minute's timer of the clock
     (R21.1) is the only wake (R22.5).
7. **What another process sends is untrusted** (R18.2): every
   identifier, icon name, zone and action is bounded, an item list is held
   to 16 items a provider, a list with an item that does not read is
   refused whole and said to the journal, and the reader is fuzzed
   (`read_provided_items`). A text shown -- a title, a subtitle, a
   button's label, a result's name and description -- is cut at its bound
   (512 bytes) at a character's boundary instead, as the shell's protocol
   client cuts a window's title: an app's long name for a timer (the
   Clocks allow 1000 characters) must not hide its other items. A result's
   icon is a themed icon's name alone: a file or a URI as an icon would
   have the shell open what a provider names.
8. **The lock screen** shows of a live item its icon and its time alone,
   never its title, subtitle or buttons, as it shows a notification's app
   and count alone (R21.2, R22.36); no date-menu entry and no search. A
   setting of the person's that shows more is the owner's question
   (Q-number on request, below), not built.
9. **The code**: the item, its bounds, its reading, the declaration's
   reading and the search's narrowing are the shell's engine's
   (`atomos-shell-model::provided`, GTK-free, fuzzed); the interfaces'
   names and introspection, an item list as a `GVariant` both ways, and
   the serving of an item list on a connection are `atomos-shell-interface`,
   which the shell and every provider share, as the Clocks and their
   service share `atomos-clocks-interface`. It is GPL-3.0-or-later, as the
   shell and the apps are (decision 0103): no Apache-2.0 crate needs it.

## The first providers (M22.154)

- **The Clocks' alarm service**: a live item for each ringing alarm
  (urgent, first) and each running or paused timer; buttons pause or
  resume, and reset a timer, stop and snooze an alarm, through the
  service's actions; and the next alarm -- on, not ringing, the soonest,
  a snoozed one included -- as an item whose time is the moment it rings
  (`at`), shown as a time of day, without buttons (the owner, 2026-12-22
  ~13:35: "the next alarm" shown in the shell). An alarm set stands in the
  top bar as long as it is on, as a phone's status bar shows it.
- **The Clocks**: a live item for each stopwatch that runs or holds a
  count, with pause, resume and reset; the world clocks as date-menu
  entries, each its city and zone.
- **Weather**: a date-menu entry of the place it shows -- the forecast the
  forecast service holds (`Held`), never a request -- and its search
  provider, now declared by `Implements=` and served at the app's path.
- **Files**: a search provider over its own search (GNOME Files'
  `nautilus-shell-search-provider` over its search engine), in the home,
  with a budget of its own below the shell's deadline.

  > **Amended 2026-12-24** (roadmap M22.48, block searchserve): Files is
  > no provider any more. The one provider of files is the person's search
  > service, `atomos-search serve` (decision 0205), declared by a hidden
  > entry of its own (`de.ts13.atomos.Search.desktop`, `NoDisplay=true`)
  > that bears Files' name and icon, so the section reads as it did; the
  > shell asks it alone, and there is never a second section of the same
  > files. A result is opened, and the search launched, by asking Files
  > through its application actions `open-file` and `search` (decision
  > 0238): the service links no GLib, and a folder opens in Files as
  > before. This turns the recommendation under Consequences round: the
  > service is the provider, and becomes Files' own engine too with
  > M22.54. A result's identifier, a file's URI, is read by the shell up
  > to 12,352 bytes (a path of `PATH_MAX` bytes, each percent-encoded),
  > not a text's 512 (point 7), so that a deep path or one of names in
  > another script is shown.
- **The shell**: the top bar's live items, each a button with its time and
  a popover of its buttons; the date menu's entries; the overview's
  providers' sections under the apps.

## Consequences

- The shell reads no app's settings schema and no app's files: the world
  clocks reach it through the Clocks, the weather through Weather.
- A new kind is a new interface name and a new key in the same table, not a
  new mechanism.
- Files' results and the central search's (decision 0205's M22.48, which
  plans `atomos-search serve` as a provider of its own) would be two
  sections of the same files. Recommended: the search service becomes
  Files' engine (M22.54), and Files stays the one provider of files, as
  Nautilus is GNOME's.

## Left open

- **MPRIS** in the date menu, with the Video Player (M22.79) that first
  plays media; **quick actions** in the dock's menu and the search
  (M22.50); both declared here, neither built.
- **The lock screen's** showing of live items: the lock screen's row
  (M22.11).
- **The image**: no image yet starts the shell (M22.124) or holds the
  providers' bus files (M22.134), so the QEMU claim -- a timer started in
  the Clocks shows in the top bar, and pausing it there pauses the Clocks
  -- waits for those rows. Until then the contract is held from both
  sides on private buses: the shell's window tests against fake providers
  that speak the interfaces, and each provider's tests against the
  interfaces' reader, the alarm service's with its real schedule.

## Amendment (2026-12-23, block timercolour): an item's label colour

The owner's rule of 2026-12-22 -- the app and the shell are always in
step -- asks that a timer the person coloured in the Clocks show its
colour in the top bar too. A live item gains one key, `colour` (`s`):
the label colour the person gave what it shows (decision 0267), by its
word, as the app's own record keeps it. It is a general key, not the
Clocks': every provider may say it, and the Clocks' alarm service says it
for its timers, its ringing alarms and the next alarm, the Clocks for
their stopwatches.

- **One palette, one type.** The nine words and their `Colour` are the
  leaf crate `atomos-label-colour`'s, which the desktop kit draws (as
  libadwaita's accent colours), an app's model keeps and the shell's model
  reads; no crate holds a list of its own (CONTRIBUTING §5). *(Amended
  2026-12-25, below: the type is `atomos-palette`'s `Accent`.)*
- **Read as a name, not as a text.** A word that is no colour's refuses
  the item, and so its list, as a zone that is no name does (point 7): a
  provider that says one has a fault to be seen, not a colour to guess.
- **Drawn as a mark.** The top bar marks a coloured item with the kit's
  round swatch before its time, in libadwaita's standalone colour of the
  dark style, at 3:1 at least on every fill of the bar's buttons (WCAG
  2.2, 1.4.11), which the shell's tests measure; its text stays the bar's
  white. A text written in the colour would fall below 4.5:1 on the fills
  of a pressed button (libadwaita's red about 4.0:1 on the active fill,
  3.4:1 on the open and hovered one). The colour is never the only
  carrier of a meaning: the item keeps its title -- the bar's tooltip, its
  menu's heading and its accessible name.
- **The date menu** shows no colour: its entries are world clocks and the
  weather, which carry none (decision 0267); a `colour` on an entry is
  read by the one reader of an item and not drawn.
- **The lock screen** (point 8) shows no colour: it shows an item's icon
  and time alone, and a colour the person chose says something of what
  they named.

## Amendment (2026-12-25, block onepalette): the palette's one home

The nine words and their type moved into `atomos-palette` as its
`Accent`, beside each accent's sRGB bytes, which the compositor draws and
the portal tells apps by. `atomos-label-colour` held
the nine by their words while `atomos-palette` held them by their names
and bytes, and a test held the two lists equal; one type now gives both,
and the leaf crate and its test are gone. A live item's `colour` is read
by `Accent::of_word` and said by `Accent::word`, as before: the words on
the bus are unchanged.

## Amendment (2026-12-26, block commandsearch2): the commands of the app in front

The owner's "every function of an app is found by search: in the app and
from the shell's search, like KDE's command bar and macOS 26's
Spotlight" (2026-12-24 14:34, D-20261224-1434-8; nick-bericht P8) has
its app's half in every app's command search (the rulebook, R7.5;
roadmap M22.410). Its shell's half is a kind of this record's providers,
as the actions on files are (0329), not a mechanism of its own. Prior
art: macOS 26's Spotlight finds and runs the menu items of the app in
front; Ubuntu's Unity HUD searched the app in front's exported menus
from the shell; GNOME has neither.

1. **Declared by `Implements=de.ts13.atomos.DesktopShell.Commands1`**, a
   declaration as `FileAction1` is, not a D-Bus interface of its own:
   an app that declares it serves `org.gnome.Shell.SearchProvider2`
   (proposed amendment below point 3, awaits the owner, Q-736),
   GNOME's semantics kept, over the commands of its active window, at
   `<the app's path>/commands` -- beside its own search provider at its
   path, so that Files' file results and Files' commands are two
   objects (`atomos_shell_model::provided::Kind::Commands`,
   `object_path`). Every app built on the desktop's application layer
   declares it; no entry does before that layer serves it (point 6).
2. **What the app answers** (`atomos_shell_model::commands`), from its
   active window as it is at the call, never from a list kept:
   - `GetInitialResultSet` the identifiers of the commands whose titles
     every term matches and that can run now, ranked as the app's own
     command search ranks them -- one ranking for both,
     `atomos_matching::Pattern::fuzzy_ranked` -- at most 64;
     `GetSubsearchResultSet` the same within the shell's last results;
   - a command's identifier is its detailed action name (`win.undo`,
     `win.view::basic`): what its key is set for and what it runs;
   - `GetResultMetas` its title, and as its description its place (the
     menu or the section of the shortcuts dialog that holds it) and its
     keys, those it has, parted by a middle dot;
   - `ActivateResult` runs the command named only where the window has
     it and it can run now, after the overview has given the window its
     focus back, from the widget with the focus, as its key would;
     any other identifier runs nothing;
   - `LaunchSearch` presents the window and opens its own command search
     with the terms typed, one space between each.
3. **Asked of the app in front alone.** The overview asks the provider
   of the app whose window has the focus
   (`atomos_shell_model::desktop::Desktop::focused_application`), where
   its entry declares the kind, beside the declared search providers,
   with the same deadline (1 s) and the same bounds
   (`atomos_shell_model::provided`). The call never starts an app (0239
   makes every app's name one the bus can start): it carries D-Bus's
   `NO_AUTO_START`, and an app that has just quit shows nothing.
4. **A provider is kept by its name and its path** (`provided::Provider`):
   what the overview keeps of each search provider -- what it answered
   last, which a narrower text is asked within, and the place of its
   section -- is kept by both (`atomos_shell_model::search::Search`),
   so that one app's two providers are two sections and never one
   narrowing within the other's results.
5. **Its section** stands first among the providers' sections, after the
   apps found: the app in front is what the person works in, and its
   commands the most specific results. It is headed by the app's name
   and icon and a word that tells it from the app's own results, a
   message of the shell's (GNOME has none to take).
6. **Who builds what.** The model -- the kind, the provider's answers,
   the overview's search state and the one ranking -- is built
   (`atomos-shell-model`, `atomos-matching`). The server and the
   overview's section are not built on GTK: the owner's order of
   2026-12-26 12:11 (one UI library of our own replaces GTK, libadwaita
   and GLib; no new GTK view and no new GLib or GIO code) gives them to
   the library -- the application layer serves `Commands1` for every
   app from its typed actions (uiapplication3), the shell's overview
   asks and draws it (uiportshell3). Until then no app declares the
   kind: a declaration with nothing serving it would have the shell ask
   in vain at every key.
7. **No AI interface** (D-20261224-1434-6): the commands are offered to
   the shell's search the person types into, as menus are offered to a
   screen reader; no program acts through them on its own.
8. **Who may ask: proposed, not in force** (block commandsearch2, for
   the coordinator's ruling together with the UI library's application
   layer). Until it is ruled, the commands keep 0262's open semantics, as
   every other provider does: any connection of the person's bus may call
   them, and the protocol's tests run so.
   - *Why it is asked.* A command reaches more than `ActivateAction`
     does -- the window's actions and a document's own group besides the
     application's, where point 5 refuses every group but `app.` -- and
     its titles can name what the person works on. Today GTK's
     `GtkApplicationWindow` exports its `win.` actions over
     `org.gtk.Actions` to any process of the person's all the same, so the
     rule closes nothing while that export stands.
   - *The two halves, settled together.* (a) The app answers the commands
     only where the caller, judged by its pidfd (decision 0216,
     `atomos-peer`; the bus's `ProcessFD`), runs in the shell's overview
     unit (`atomos-shell-overview.service`), and refuses every other; and
     (b) the UI library exports no window action on the bus unasked, so
     that no other way reaches what (a) guards. Without (b), (a) keeps a
     window's command titles from other processes, but not its actions.
   - *Its carrier* is the UI library's application layer
     (uiapplication3), which serves `Commands1`; the protocol's test on a
     private bus then runs as the overview's unit, or fakes it in the test
     world, and a call from another unit is refused.

## Amendment (2026-12-31, decision 0457): the commands and the AI interface

[0457](0457-one-optional-ai-interface-over-the-model-context-protocol.md)
records the owner's D-20261231-1818 (one optional AI interface serves the
whole system), which replaces D-20261224-1434-6, the ground of point 7 of
the commands' amendment above ("No AI interface"). Point 7's rule stands,
on another ground: the commands of the app in front are offered to the
shell's search the person types into, and no program acts through
`Commands1` on its own. An AI client reaches an app's actions through
their declared faces -- the action's command, run by atomos-mcp or by the
client's own shell under its lease, or an act on the window's View socket
the compositor hands in (0457 points 3, 4, 6 and 7) -- the same
declarations the commands are served from, never through the shell's
provider.
