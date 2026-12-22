# Porting GNOME Settings 52.alpha: the first slice

The porting specification of `atomos-system-settings` and
`atomos-system-settings-model` ([the playbook](../porting.md), step 0.2),
for the first slice of roadmap M22.18: the shell and the pages a laptop
needs daily. [Decision 0217](../../decisions/0217-atomos-system-settings-and-its-page-to-service-map.md)
says which service owns each page's setting; this page says what of
upstream each part ports, what it drops and what it improves.

It was written from GNOME Settings' `main` branch at 52.alpha, commit
`6363126` (2026-12-18), its source read for the parts below, and its issue
tracker read for them (section 11). The crates' own documentation says
what each module is now, and `ATTRIBUTION.md` beside each manifest what it
ports. Where the code departs from this page, the code's documentation is
right and this page is the record of what was planned.

## 1. Architecture map

### 1.1 Upstream structure (52.alpha)

- One program, `gnome-control-center`, in C: the shell (`shell/`, the
  application, the window, the panel list and its search, the panel
  loader) and one directory per panel (`panels/*/`), each a `CcPanel` that
  talks to its own service -- NetworkManager through libnm, UPower and
  power-profiles-daemon over D-Bus, timedated and localed over D-Bus,
  Mutter's display configuration, PulseAudio through libgvc, BlueZ through
  gnome-bluetooth. The parts this slice ports are about 9 400 lines of C.
- Upstream needs GTK 4.23 and libadwaita 1.8 (`meson.build`); Debian 13
  has GTK 4.18 and libadwaita 1.7 (the rulebook, §2). Of the shell's
  widgets -- `AdwApplicationWindow`, `AdwBreakpoint`, `AdwHeaderBar`,
  `AdwNavigationSplitView`, `AdwNavigationView`, `AdwNavigationPage`,
  `AdwToolbarView` -- all are in 1.7; upstream's sidebar, a `GtkListBox`
  of its own, is the kit's sidebar here (the rulebook, R4.5), and its
  `AdwShortcutsDialog` the kit's shortcuts dialog (R7.4).
- Upstream's interface definitions are Blueprint (`*.blp`); the port's are
  GtkBuilder XML (the rulebook, R4.3).

### 1.2 File -> Rust module map

Model crate `atomos-system-settings-model` (no GTK, every input bounded,
every reader a `read` with a fuzz target):

| Upstream | Content | Rust target | Notes |
|---|---|---|---|
| `panels/*/gnome-*-panel.desktop.in`, `shell/cc-panel-loader.c` | each panel's identifier, name, description, keywords, icon and category | `panel` | eleven panels of this slice; Displays without Night Light's words |
| `shell/cc-panel-list.c`, `shell/cc-shell-model.c` | the search: every word of the query against name, description and keywords, folded and unaccented | `panel::matches` | folded by the desktop's one folding, `atomos_matching::folded` (decision 0205; 2026-12-22): every mark that stacks on its base dropped (Hebrew's points, Arabic's vowel marks, Thai's tone marks too), where upstream drops the combining diacritical marks' four blocks alone, and the soft hyphen U+00AD kept, where upstream drops it (block 04-foldignorables drops it); each word parted at white space before it is folded; its order is the sidebar's (11.1, D2) |
| `panels/power/cc-power-panel.c`, `cc-battery-row.c`, `cc-power-profile-row.c` | battery level and state; the power modes and their notices | `power` | the atomos power service's state in place of UPower's and power-profiles-daemon's |
| `panels/network/net-device-ethernet.c`, `panel-common.c` | a wired network's row, state and addresses | `network` | the atomos Network Manager's models; read-only |
| `panels/system/datetime/cc-datetime-page.c` | date and time, time zone, time format | `datetime` | the zone read-only; no manual time |
| `panels/keyboard/cc-input-list-box.c` | the input sources by XKB's names | `keyboard` | read-only; XKB's `evdev.lst` read with a bound of 20 000 lines |
| `panels/system/cc-system-panel.c`, `about/cc-about-page.c` | System's rows; About's software information | `system` | |
| -- | a page that waits, a service that does not answer | `waiting` | new in the port |
| -- | what a page shows: groups, rows and their kinds | `view`, `text` | new in the port (decision 0217, point 3) |

Program crate `atomos-system-settings`:

| Upstream | Content | Rust target | Notes |
|---|---|---|---|
| `shell/cc-application.c`, `main.c` | the application, its command line | `application`, `main` | the kit's program; `--list`, `--search`, a panel's name |
| `shell/cc-window.c`, `cc-window.blp` | the window, sidebar, search, navigation, narrow layout | `window`, `data/ui/window.ui` | the kit's sidebar |
| the panels' `CcPanel` subclasses | one widget each | `page`, `row_item`, `data/ui/page.ui` | one page widget for every view |
| libnm, the D-Bus proxies of the panels | the services | `varlink`, `feeds`, `sources` | Varlink over GIO on the main loop; GDBus for localed; the C library's zone and `os-release` through GLib |
| `shell/org.gnome.Settings.gschema.xml` | `last-panel`, `window-state` | `settings`, `data/de.ts13.atomos.SystemSettings.gschema.xml` | the kit's window keys in place of `window-state` |
| `shell/shortcuts-dialog.blp` | the shortcuts | `keys` | the kit's dialog, upstream's messages |

## 2. Formats

The program reads no file of its own beyond its settings; what it reads
from outside is read by the model and fuzzed (`fuzz/targets/read_settings_answers.rs`):

- **The power service's state**: the parameters of `org.atomos.Power`'s
  `GetState` and `Subscribe` replies, `{"state": {...}}`, as the service's
  interface defines them (decision 0202).
- **The Network Manager's answers**: the parameters of
  `org.atomos.NetworkManager`'s `Subscribe` replies -- generation,
  lineage, snapshot, objects -- each object of the kinds `network` and
  `link` taken in; an answer of another lineage, or a generation that went
  back, makes the page subscribe again.
- **XKB's list**: `/usr/share/X11/xkb/rules/evdev.lst`, its `! layout` and
  `! variant` sections, a name a line; refused naming the line where a
  line is malformed or a variant names no layout, and past 20 000 lines;
  the file is read in parts on the main loop and refused past one
  mebibyte.

## 3. Windows and dialogs

- **The window** (980 by 640, at least 360 by 294): a split view of the
  sidebar and the page. The sidebar's header holds the search toggle
  (Ctrl+F) and the primary menu (the kit's standard group); under it the
  search entry, then the panels in four sections by category --
  Connectivity, Devices, Details, System -- as upstream orders them. At
  600 sp and narrower the split view collapses: the sidebar is a page of
  boxed lists, and a panel opens in its place.
- **A page**: a navigation page whose content is either libadwaita's
  preferences groups of boxed-list rows, or a status page. System's
  subpages -- Date & Time, Users, About -- open within the content's
  navigation view, with a back button; the sidebar lists them only while
  a search finds them, as upstream does.
- **Rows**: a value (a dimmed label at the end), a choice (a radio button
  at the start, the row activating it), toggles (libadwaita's toggle
  group at the end, upstream's Time Format row), a link (the row leading
  to a page), a notice (an information icon and its sentence) and a level
  (a level bar and its value).
- **Toasts**: a change the owning service refused.
- **CSS**: `row levelbar { min-width: 120px; }`, from upstream's
  `shell/style.css`.

## 4. Settings

`de.ts13.atomos.SystemSettings`: `last-panel` (upstream's key and words),
and the kit's `window-width`, `window-height` and `window-maximized`. The
clock format is the desktop's `org.gnome.desktop.interface`
`clock-format`, which the Date & Time page sets through a settings action.

## 5. Actions and keys

`app.quit` Ctrl+Q, `window.close` Ctrl+W, `win.search` Ctrl+F, `app.help`
F1, `app.shortcuts` Ctrl+?, Alt+Left back, Escape to leave the search;
`win.show-panel(s)` opens a panel by its word, `win.power-profile(s)` and
`win.clock-format(s)` are the pages' choices.

## 6. Command line

`atomos-system-settings [PANEL]`, with `--version`, `-l`/`--list` (each
panel's word, a line each) and `-s`/`--search TEXT` (the window opened
with the search filled). A panel the program does not know is refused,
named, with exit status 1; without its settings schema, or the desktop's
`org.gnome.desktop.interface`, the program names the one missing and
exits 1. Upstream's `--verbose` is the journal's levels here.

## 7. Tests

- The model: 55 unit and property tests across `panel`, `power`,
  `network`, `datetime`, `keyboard`, `system`, `waiting`, `view` and
  `text`, and the search's table test (`tests/search.rs`, ten rows); one
  fuzz target with six seeds.
- The program: 15 unit tests (Varlink's replies, refusals, calls where a
  reply belongs, a reply of the limit and one a byte longer, an ended
  connection, a call written to a closed one and a stream's final reply
  that ends it; the journal's
  lines of a setting or resource that failed; the machine's sources); the window tests
  (`tests/window.rs`, harness = false, on a headless display and a
  private bus): 37 tests -- each page fed by a fake service on a Varlink
  socket or a fake localed on the bus -- which leaves it, idle, and
  comes back -- the power mode set,
  refused and left unanswered, a service that does not answer and one
  that refuses the account, the network stream subscribed to again after
  a new lineage and after `ResyncRequired`, the date on a fixed clock and
  its next minute, a closed window untouched by a later change of the
  clock format, an XKB list absent, malformed or overlong, no bus at all,
  the sidebar, its search and the narrow layout, the desktop's
  conformance, the keyboard reaching every control, the dark and high
  contrast styles, German, the shortcuts dialog and the command line --
  a second launch handed to the first, and a first without either schema,
  on a display and bus of its own -- with 16 reference pictures and accessibility
  trees, About's of an os-release and the zone's of the tests' own, so
  that the pictures hold on every machine and at every commit; the
  window opened at the first panel, Network answering and Network and
  Power not; two oracle tests (the compiled schema and the compiled icons,
  held to GLib's compilers); the translations test (6).

## 8. Translations

The domain `atomos-system-settings`. The template is made from the
interface definitions, the model's messages, the kit's, the program's, the
desktop entry, the metainfo and the schema. The catalogues are upstream's
113, merged by context and identifier: 43 languages translate every
message `po/untranslated.tsv` does not list, and `po/LINGUAS` names them.
The list names 40 messages: the kit's own (about dialog, licences, help,
operations), the schema's window keys, and the port's new sentences --
the read-only notes, the pages that wait, a service that does not answer
or refuses the account, a refused change, an unknown panel, "Configure
your system", the last panel's description naming Network -- and Displays' description and keywords
without Night Light, which 23 and 10 older catalogues still translate.

## 9. Dropped, and why

- Every panel outside this slice (roadmap M22.18's remaining pages).
- What another owner changes: NetworkManager's connection editor, the
  time zone map and automatic time zone, manual date and time, adding and
  removing input sources -- the system configuration's (decision 0217).
- Night Light (the rulebook, R1.6).
- The search provider and the global shortcuts provider: no GNOME Shell.
- The development profile, `--verbose`, the `launch-panel` action.

## 10. Rules still pending

- The Network page cannot follow the networks as the seat's person until
  the Network Manager's scope allows `Subscribe` of `network` and `link`
  (decision 0217, open).
- A page's code loading when it opens, and the 400 ms cold start (M22.18),
  are not measured yet.
- Keyboard layouts are named in English: xkeyboard-config's translations
  are not bound yet (M22.129).
- The Date & Time page shows no NTS state yet (M22.128), and the Network
  page cannot say that a cable is unplugged until the Network Manager's
  link model carries the carrier (M21.35).
- The helpers copied from the other apps -- the menu button's name, the
  settings action a window removes, the translations' test -- go into the
  kit and its test kit (M22.125).

## 11. Improvement list

**F** marks a bug fixed without asking, **D** a change a person sees,
taken by decision 0217 or left to a product decision; **open** where the
code does not do it yet. The issue tracker was read on 2026-12-21: the
807 open issues and the 1 341 closed ones updated since 2024-01-01, by the
labels of the parts above ("5. Main Window", "6. Power", "6. Network and
Wi-Fi", "6. Network: Wired (Ethernet)", "6. System: Date & Time", "6.
Keyboard", "6. System: About", "6. System") -- 512 titles, about 87
descriptions read whole -- and the source at 6363126; an issue's
comments were not reachable without an account. Line numbers are
6363126's.

### 11.1 The shell

- **F1** (#3855) A search result for one of System's subpages did nothing
  while System was open (`cc-window.c:297-303`). Here showing a panel
  always navigates to it. *Done* (`Window::show_panel`; the window test
  `system_leads_to_its_subpages_and_about_says_the_build`).
- **F2** (#2763) The search filtered by every word (`cc-panel-list.c:313-331`)
  and ranked by the whole query (405-445, its FIXME at 402). Here one
  matching of every word decides, and the order is the sidebar's. *Done*
  (`panel::matches`; the window's sidebar filter).
- **F3** (#3647, #2376) Synchronous calls blocked the window: the power
  panel's proxy and `GetAll` (`cc-power-panel.c:972-991`), System's query
  of systemd (`cc-system-panel.c:161`). Here every service is read on the
  main loop, after the window shows. *Done* (`feeds`, `varlink`).
- **F4** An unknown panel on the command line only logged a warning and
  opened the window, exit status 0 (`cc-window.c:305-308`); `--list`
  refused to run outside GNOME (`cc-application.c:189-197`). Here an
  unknown panel is refused, named, with status 1, and `--list` runs
  anywhere. *Done* (`application`; the window tests
  `the_command_line_refuses_a_panel_it_does_not_know`,
  `the_command_line_lists_the_panels`).
- **F5** A page whose service is not running said nothing or hid its
  part. Here it says that the service does not answer, or that it does
  not let the account read it, and follows the service again, two
  seconds after the first failure and up to a minute after failures in a
  row. *Done* (`waiting::unreachable`, `waiting::denied`, `feeds`,
  `varlink::follow`; the window tests
  `a_service_that_does_not_answer_is_said_and_then_followed`,
  `a_service_that_refuses_the_account_is_said_so`).
- **F6** A closed window hears nothing of a later change of the clock
  format: its settings action leaves its group when it goes, as GTK's
  application window forwards its group's signals without holding the
  window. *Done* (`window::imp::Window::dispose`; the window test
  `a_closed_window_hears_no_more_of_the_clock_format`). The window stops
  each page as it closes, so that no reply, timer or signal reaches a
  page of a closed window.
- **D1** (decision 0217) A page waiting for its owner names it: "This
  setting is not available yet." *Done* (`waiting::view`).
- **D2** The search keeps the sidebar's sections and order while it
  filters; upstream sorts the matches by where the query matched in a
  panel's name (`cc-panel-list.c:405`). Kept for this slice; **open** for
  the owner.
- **D3** (#611) The window opens at the panel last opened, as upstream
  does; where none was, at the first panel that shows the machine:
  Network, or where its service refuses the account or does not answer,
  the next served panel -- Power, Keyboard, System -- none of them
  remembered, so that the next start tries Network again (decision 0217,
  the coordinator's ruling of 2026-12-21). Upstream opens the first
  visible panel -- Wi-Fi on a laptop, which waits here. *Done*
  (`Window::opened_at_first`; the window tests
  `a_refused_network_leads_the_first_window_on_to_a_panel_that_shows_the_machine`,
  `an_answered_network_keeps_the_first_window_at_network`).
- **D4** (#2781) Panels without their hardware still show in a search
  upstream. Here every panel of the slice is listed, a waiting one saying
  so. **Open** with the pages to come.

### 11.2 Power

- **F7** (#2354) A device of unknown state printed the raw state
  (`cc-battery-row.c:133,160`). Here the state is the power service's
  typed field, and a battery without a level shows none. *Done*
  (`power::read`, `power::view`).
- **F8** A hold of a profile the daemon did not expect reached
  `g_assert_not_reached` (`cc-power-panel.c:866-867`); unknown profiles
  were dropped with a FIXME (769-771, 1027-1029). Here a hold of another
  profile is passed over, and the modes are those the service offers.
  *Done* (`power::view`, fuzzed).
- **F9** A refused change of mode was logged (`cc-power-panel.c:925`) and
  the person told nothing. Here it is said in a toast, and the mode in
  force is chosen again; a service that does not answer within ten
  seconds counts as a refusal. *Done* (`Window::refused`,
  `Window::profile_chosen`; the window tests
  `a_refused_power_mode_is_said_in_a_toast`,
  `a_silent_service_is_said_and_its_unanswered_mode_refused`).
- **F10** The battery rows were removed and made again at every change
  (`cc-power-panel.c:241`). Here a row whose shape is kept is updated in
  place, its focus kept. *Done* (`Page::show`, `View::same_shape`).
- **D5** (#3851) The note that performance is held back stands under the
  modes, as upstream's does, not on the Performance row. Kept.
- **D6** (#3284, #2724) Charge thresholds and several batteries wait for
  the power service to report them. **Open**.

### 11.3 Wired networks

- **F11** (#2847, #2804) A disconnected device showed its speed. Here no
  speed is shown; a row says its state and the addresses the Network
  Manager reports. *Done* (`network::view`).
- **F12** Upstream showed the first IPv4 address alone
  (`net-device-ethernet.c:126-127`) and every IPv6 one without its prefix
  (`panel-common.c:431-446`). Here every address the Network Manager
  reports is shown as it reports it, with its prefix. *Done*.
- **F17** A link's `up` is the plan's administrative state, not a carrier:
  read as a carrier, a plugged-in link held down said "Cable unplugged",
  and an unplugged one held up "Connecting" without end. Here a link held
  down says "Disabled", one being written towards the plan "Connecting",
  and one up whose network is not configured "Status unknown", upstream's
  words each; "Cable unplugged" comes back with the carrier (M21.35).
  *Done* (`network::Networks::view`).
- **D7** (#3040, #3404, #3128, #2461) Names, the "Unmanaged" state and
  the on/off switch: the networks are the configuration's, named by it,
  and read only here (decision 0217). *Done*.

### 11.4 Date & Time

- **F13** (#3352, #3672, #3599) The zone row showed UTC, its abbreviation
  taken from the program's own local time (`cc-datetime-page.c:378,455`);
  an unknown zone fell back to Europe/London (388-393). Here the zone is
  the C library's, `/etc/localtime` as GLib reads it (Q-043), shown as it
  names it -- not timedated's, which leaves the bus when idle and takes
  its properties with it. *Done* (`datetime::view`, `sources::local_zone`).
- **F18** localed, too, leaves the bus when it has been idle thirty
  seconds, and the proxy then empties its cache and says so: the layouts
  would go blank. Here the page keeps them while localed is away, and
  reads them whole as it comes back. *Done* (`feeds`; the window test
  `the_keyboard_page_names_the_machine_s_layouts`).
- **D8** (#3656) Upstream names the zone by its city and country; here by
  its identifier, as the configuration writes it. Kept for this slice;
  **open** for the owner.
- **D9** (#752, #2591, #3759, #3885) Automatic time, the zone and the
  time are the system configuration's and read only here (decision 0217).
  *Done*.
- **F14** The 12-hour format's `%p` is empty in a language without AM and
  PM. **Open**: upstream's format is kept, as its catalogues translate it.

### 11.5 Keyboard and About

- **F15** An XKB layout the list does not know was shown raw, `de+nodeadkeys`
  (`cc-input-source-xkb.c:38-42`). Here it is shown `de (nodeadkeys)`.
  *Done* (`keyboard::view`).
- **D10** (#412, #3078, #2830) Adding, removing and ordering input
  sources: the configuration's (decision 0217). *Done*.
- **F16** (#3485) The build was read from `IMAGE_VERSION` alone and the
  copied details said "(null)" without it (`cc-about-page.c:379-386,
  882-883`). Here About shows the machine's `PRETTY_NAME` and
  `IMAGE_VERSION` from `/etc/os-release`, as upstream reads them -- the
  image's version, which the updates write and claim, not the Settings'
  own build -- and leaves the build's row out where none is stated.
  *Done* (`system::about`, `sources::machine_release`).
