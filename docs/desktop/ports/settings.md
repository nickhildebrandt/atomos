# Porting GNOME Settings 52.alpha: the first slice

The porting specification of `atomos-system-settings` and
`atomos-system-settings-model` ([the playbook](../porting.md), step 0.2),
for the first slice of roadmap M22.18: the shell and the pages a person
needs daily on the test laptop's hardware. [Decision 0217](../../decisions/0217-atomos-system-settings-and-its-page-to-service-map.md)
says which service owns each page's setting; this page says what of
upstream each part ports, what it drops and what it improves.

It was written from GNOME Settings' `main` branch at 52.alpha, commit
`6363126` (2026-12-18), its source read for the parts below, and its issue
tracker read for them (section 11). The crates' own documentation says
what each module is now, and `ATTRIBUTION.md` beside each manifest what it
ports. Where the code departs from this page, the code's documentation is
right and this page is the record of what was planned.

The second slice -- Sound, Users, the clock's synchronisation and the
layouts' names in the person's language (roadmap M22.75, M22.78, M22.128,
M22.129) -- follows [decision 0241](../../decisions/0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md),
from the same commit's `panels/sound/` and `panels/system/users/`, and its
sections below are marked so.

[Decision 0340](../../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md)
(the owner, 2026-12-24) is the list of pages: the Settings hold what a
person changes at run time and show, never change, what the project
decides. Its table is the panel list, held to it by the model's test; the
pages it lists to build each name their block, and what it leaves out of
upstream is in section 9.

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
| `panels/*/gnome-*-panel.desktop.in`, `shell/cc-panel-loader.c` | each panel's identifier, name, description, keywords, icon and category | `panel` | the panels decision 0340 lists as built; Displays without Night Light's words; System and its subpages described by upstream's messages that say what they show, each subpage's the line of its row (decision 0340); the keywords upstream's, which every shipped language translates |
| `shell/cc-panel-list.c`, `shell/cc-shell-model.c` | the search: every word of the query against name, description and keywords, folded and unaccented | `panel::matches` | folded by the desktop's one folding, `atomos_matching::folded` (decision 0205; 2026-12-22): every mark that stacks on its base dropped (Hebrew's points, Arabic's vowel marks, Thai's tone marks too), where upstream drops the combining diacritical marks' four blocks alone, and every default-ignorable code point but the zero-width joiner and non-joiner dropped (2026-12-23, roadmap M22.290), where upstream drops the soft hyphen U+00AD alone; each word parted at white space before it is folded; its order is the sidebar's (11.1, D2) |
| `panels/power/cc-power-panel.c`, `cc-battery-row.c`, `cc-power-profile-row.c` | battery level and state; the power modes and their notices | `power` | the atomos power service's state in place of UPower's and power-profiles-daemon's |
| `panels/network/net-device-ethernet.c`, `panel-common.c` | a wired network's row, state and addresses | `network` | the atomos Network Manager's models; read-only |
| `panels/system/datetime/cc-datetime-page.c` | date and time, time zone, time format | `datetime` | the zone read-only; no manual time |
| `panels/keyboard/cc-input-list-box.c` | the input sources by XKB's names | `keyboard` | read-only; XKB's `evdev.lst` read with a bound of 20 000 lines |
| `panels/system/cc-system-panel.c`, `about/cc-about-page.c` | System's rows; About's software information | `system` | |
| `panels/system/datetime/cc-datetime-page.c` (`network_time_switch`) | Automatic Date & Time | `datetime::Synchronisation` | second slice; read only, the time service's `de.ts13.atomos.Time` `Watch`, heard as it changes (amended 2026-12-25, D-20261224-1329-4) |
| `panels/keyboard/` through libgnome-desktop's `gnome-xkb-info.c` | the layouts' names in the person's language | `keyboard::DOMAIN`, `keyboard::view` | second slice; xkeyboard-config's catalogues |
| `panels/sound/cc-sound-panel.c`, `cc-device-combo-row.c`, `cc-volume-slider.c` | the Sound page: output and input, each its device and volume | `sound` | second slice |
| `panels/sound/cc-profile-combo-row.c`, `cc-balance-slider.c`, `cc-fade-slider.c`, `cc-subwoofer-slider.c`, `cc-level-bar.c`, `cc-output-test-window.c`, `cc-output-test-wheel.c`, `cc-speaker-test-button.c`, `cc-volume-levels-page.c`, `cc-stream-row.c` | the rest of the Sound page (roadmap M22.137): ports as devices, profiles, balance, fade and subwoofer, the level meters, the speaker test, the applications' volumes | `sound`, `atomos_pulseaudio::{cards, channels, streams}`, the program's `feeds::sound` and `speaker_test` | M22.137, 2026-12-25; the alert sounds and volume above 100 percent not built (section 9) |
| `panels/system/users/cc-user-page.c` | the person's name and picture | `users` | second slice; read only, the person's own account |
| `panels/bluetooth/cc-bluetooth-panel.c` with gnome-bluetooth's `bluetooth-settings-widget.c` | the radio's switch, the devices and their state | -- | not ported: atomos has no Bluetooth (decision 0406, which supersedes 0226) |
| `panels/background/cc-background-panel.c`, `.blp`, `cc-background-chooser.c`, `bg-recent-source.c`, `gnome-background-panel.desktop.in` | light or dark, the background picture's keys, the person's pictures and their removal, the panel's texts | `appearance`, `panel::messages::APPEARANCE` | the model alone (2026-12-26, decision 0340 as amended): its view and the panel's entry come with the desktop's own interface library; no accent colours (D-20261223-0251-3); 11.8 |
| -- | a page that waits, a service that does not answer | `waiting` | new in the port |
| -- | what a page shows: groups, rows and their kinds | `view`, `text` | new in the port (decision 0217, point 3) |

Protocol crate `atomos-pulseaudio` (decision 0241, M22.136), Apache-2.0,
as it ports no code:

| Upstream | Content | Rust target | Notes |
|---|---|---|---|
| `libgvc` (`gvc-mixer-control.c`) and libpulse's `pulsecore/tagstruct.c`, `protocol-native.c` | the `PulseAudio` native protocol: packets, the tagstruct, sinks, sources, defaults, volumes | the crate | second slice; atomos's own client (decision 0241), version 35, no shared memory; the desktop shell's volume its second user |

Program crate `atomos-system-settings`:

| Upstream | Content | Rust target | Notes |
|---|---|---|---|
| `shell/cc-application.c`, `main.c` | the application, its command line | `application`, `main` | the kit's program; `--list`, `--search`, a panel's name |
| `shell/cc-window.c`, `cc-window.blp` | the window, sidebar, search, navigation, narrow layout | `window`, `data/ui/window.ui` | the kit's sidebar |
| the panels' `CcPanel` subclasses | one widget each | `page`, `row_item`, `data/ui/page.ui` | one page widget for every view |
| libnm, the D-Bus proxies of the panels | the services | `varlink`, `feeds`, `sources` | Varlink over GIO on the main loop; GDBus for localed and accountsservice; the C library's zone and `os-release` through GLib |
| `libgvc`'s connection to the server | the `PulseAudio` socket: one queue, one writer, a volume not yet written replaced by the next, every request answered within the deadline | `pulse` | second slice; GIO's socket client on the main loop |
| `shell/org.gnome.Settings.gschema.xml` | `last-panel`, `window-state` | `settings`, `data/de.ts13.atomos.SystemSettings.gschema.xml` | the kit's window keys in place of `window-state` |
| `shell/shortcuts-dialog.blp` | the shortcuts | `keys` | the kit's dialog, upstream's messages |

## 2. Formats

The program reads no file of its own beyond its settings; what it reads
from outside is read by the model and fuzzed (`fuzz/targets/read_settings_answers.rs`):

- **The power service's state**: the parameters of `de.ts13.atomos.Power`'s
  `GetState` and `Subscribe` replies, `{"state": {...}}`, as the service's
  interface defines them (decision 0202).
- **The Network Manager's answers**: the parameters of
  `de.ts13.atomos.NetworkManager`'s `Subscribe` replies -- generation,
  lineage, snapshot, objects -- each object of the kinds `network` and
  `link` taken in; an answer of another lineage, or a generation that went
  back, makes the page subscribe again.
- **XKB's list**: `/usr/share/X11/xkb/rules/evdev.lst`, its `! layout` and
  `! variant` sections, a name a line; refused naming the line where a
  line is malformed or a variant names no layout, and past 20 000 lines;
  the file is read in parts on the main loop and refused past one
  mebibyte.
- **The `PulseAudio` server's packets** (second slice): a 20-byte
  descriptor of the payload's length and channel, then the payload, a
  tagstruct -- the command, its tag, its values. A payload over one
  mebibyte, or of a channel other than the control channel, is refused
  before it is read; a value of another type than the place expects, a
  string without its end or not UTF-8, a length past the payload, or
  bytes left over refuse the packet, named by their offset. Replies are
  read as the server's version, its defaults and its sinks and sources as
  protocol version 35 writes them.
- **The person's picture** (second slice): accountsservice's `IconFile`,
  read in parts on the main loop, refused past one mebibyte, and decoded
  by GDK's texture loader; the initials stand where it cannot be read.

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
  (a level bar and its value). The second slice adds a list of choices
  (libadwaita's combo row, upstream's device row), a volume (a mute toggle
  button and a scale from 0 to 100, upstream's volume slider) and a
  picture (libadwaita's avatar, 120 pixels, above the page's groups, as
  upstream's user page shows it).
  M22.137 adds a slider (a scale from -1 to 1 with a mark at the middle,
  or from 0 to 1, upstream's balance, fade and subwoofer sliders), a
  group's header suffix (a level bar of a device's peaks, upstream's level
  bar, and a button), and the speaker test: a dialog, "Test Speakers",
  of a circular button per speaker of the output, upstream's icons, on a
  grid of five columns and three rows in the places upstream's wheel
  puts them round the listener.
- **Toasts**: a change the owning service refused.
- **CSS**: `row levelbar { min-width: 120px; }`, from upstream's
  `shell/style.css`.

## 4. Settings

`de.ts13.atomos.SystemSettings`: `last-panel` (upstream's key and words).
The window's place and size are the compositor's, which keeps every
window's (R23.13, decision 0361). The clock format is the desktop's `org.gnome.desktop.interface`
`clock-format`, which the Date & Time page sets through a settings action.

## 5. Actions and keys

`app.quit` Ctrl+Q, `window.close` Ctrl+W, `win.search` Ctrl+F, `app.help`
F1, `app.shortcuts` Ctrl+?, Alt+Left back, Escape to leave the search;
`win.show-panel(s)` opens a panel by its word, and so does the
application's `app.show-panel(s)`, which another program asks (upstream's
`launch-panel`, decision 0262 point 5); `win.power-profile(s)` and
`win.clock-format(s)` are the pages' choices. The Sound page's group
`sound` holds `sound.output(s)` and `sound.input(s)` (a device chosen as
the default), `sound.output-volume((su))` and `sound.input-volume((su))`
(a device's volume in percent) and `sound.output-mute((sb))` and
`sound.input-mute((sb))`. M22.137 adds `sound.output-profile(s)` and
`sound.input-profile(s)` (a card's profile), `sound.balance((sd))`,
`sound.fade((sd))` and `sound.subwoofer((sd))` (an output's slider, its
name and value), `sound.test(s)` (the speaker test of an output),
`sound.speaker((sy))` (the test's sound at a channel position), and
`sound.playback-volume((su))`, `sound.playback-mute((sb))`,
`sound.recording-volume((su))` and `sound.recording-mute((sb))` (an
application's stream, by its index); a device entry of `sound.output` and
`sound.input` may name a port too.

## 6. Command line

`atomos-system-settings [PANEL]`, with `--version`, `-l`/`--list` (each
panel's word, a line each) and `-s`/`--search TEXT` (the window opened
with the search filled). A panel the program does not know is refused,
named, with exit status 1; without its settings schema, or the desktop's
`org.gnome.desktop.interface`, the program names the one missing and
exits 1. Upstream's `--verbose` is the journal's levels here.

The command line's tree is declared in the model,
`atomos_system_settings_model::command_line` (D-20261223-0659-4): the
program's words as GNU's `getopt_long` reads them, with `--help` written
from the tree in English as every atomos command line's (CLI-074), and
the launch they ask -- `--list`, answered by the launching process before
anything else; or the panel and the search, to be handed to the one instance
as actions of the app's -- the panel's word, as `win.show-panel` takes
it, and what the search holds, in that order -- whose names are the own
application library's to give (05-uiapplication1); or, naming neither, an
activation. The app reads its words by this tree once the desktop's own
application library takes the hand-over to the one instance; until then
GLib reads the command line as before. What the tree says differently: a
panel is one of the panels' words, and a word that names none is refused
in GNU's words, the panels' words listed, with status 2, where the port
says its own translated sentence with status 1; a panel is named by a
prefix of its word that names it alone (gnulib's `argmatch`), as every
choice of an atomos command line; upstream's further arguments after the
panel, which no panel of the port reads and the port ignores, are refused
as extra operands; any refused command line ends with status 2, where
GLib's option parser ends with 1; and GLib's own `--gapplication-service`
is not taken.

## 7. Tests

- The protocol crate `atomos-pulseaudio`: 14 unit and property tests,
  any payload read without a panic among them.
- The model: 73 unit and property tests across `panel`, `power`,
  `network`, `datetime`, `keyboard`, `system`, `waiting`, `view`, `text`,
  `sound` and `users`, and the search's table test
  (`tests/search.rs`, ten rows); one fuzz target with seven seeds, its
  fifth choice the `PulseAudio` server's packets.
- The protocol held to PipeWire 1.4.2's own `PulseAudio` server, a private
  daemon of the test's (`tests/pulse.rs`, 6 tests): the devices and
  defaults read, each request the page sends taken, a device the server
  does not have refused, a device that comes and goes said in an event,
  a halted server taking a request and answering it once it goes on, and
  a server that goes away ending the connection and answering once back.
- The program: 22 unit tests (the sound server's writer, Varlink's
  replies, refusals, calls where a reply belongs, a reply of the limit and one a byte longer, an ended
  connection, a call written to a closed one and a stream's final reply
  that ends it; the journal's
  lines of a setting or resource that failed; the machine's sources; each
  standing of the clock as the row says it, a watch of the time service
  that ends after it answered said nothing of once until a change comes, and
  a final answer, a refusal and an answer that cannot be read); the window tests
  (`tests/window.rs`, harness = false, on a headless display and a
  private bus): 66 tests -- each page fed by a fake service on a Varlink
  socket, the time service's own server, a fake localed or
  accountsservice on the bus, or
  PipeWire's server on a socket of the test's -- localed leaving the bus,
  idle, and coming back -- the power mode set,
  refused and left unanswered, a service that does not answer and one
  that refuses the account, the network stream subscribed to again after
  a new lineage and after `ResyncRequired`, the date on a fixed clock and
  its next minute, a closed window untouched by a later change of the
  clock format, an XKB list absent, malformed or overlong, the layouts
  named from a German catalogue of xkb-data's domain, the clock
  synchronised, not, in holdover and unsettable as the time service says
  it, heard with no minute passing, the service stopped and started again,
  a watch cut off and watched again and nothing asked after it, and the service refusing, the Sound
  page's devices
  coming and going,
  chosen, set and muted, a change refused, a server without devices,
  absent, going and coming back, refusing, silent, falling silent once
  open, hanging under a change or breaking the protocol, the mute
  button's three answers, a refused volume put back, the person's
  picture and name, the person said changed and read again with a
  picture written anew, the pictures read and refused -- a pipe in the
  picture's place among them -- a picture that cannot be read,
  accountsservice refusing or absent, no bus at all,
  the sidebar, its search and the narrow layout, the desktop's
  conformance, the keyboard reaching every control, the dark style,
  German, the shortcuts dialog and the command line --
  a second launch handed to the first, and a first without either schema,
  on a display and bus of its own -- with 17 reference pictures and accessibility
  trees, About's of an os-release and the zone's of the tests' own, so
  that the pictures hold on every machine and at every commit; the
  window opened at the first panel, Network answering and Network and
  Power not; two oracle tests (the compiled schema and the compiled icons,
  held to GLib's compilers); the translations test (6).
- M22.137 (2026-12-25) adds: in the protocol crate, the cards, the
  streams, the frames of a stream's audio and the channel arithmetic,
  balance and fade held to a table of libpulse's results, a balance set
  read back as set and no lean raising a channel above the norm or its
  level before (property tests), and an opening's channel read where the
  rest of the reply cannot be; in the model, the Sound page's
  tests rewritten for ports, profiles, sliders, meters, the volume levels,
  the speakers a test offers and the test's pink noise; in the program,
  unit tests of the page's streams -- a meter following the device shown
  and closing the one it showed, a refused meter not asked again and a
  killed one asked anew, a refusal or an end of a stream no longer shown
  leaving the meter shown, the test's sound written as the server asks,
  drained and closed, an opening that cannot be read dropping its stream
  alone, and a stream not answered within the page's bound given up and
  closed once answered late -- of the writer leaving a stream's opening
  and drain out of the connection's deadline, writing a stream's audio as
  it comes and ending the connection past its queue, and of a reply
  found past a stream's audio; against PipeWire's own server, an
  application's stream read and set, a server without cards, and the
  page's own streams opened where it asks, known by the index the server
  gave their client (`tests/pulse.rs`); and six
  window tests: the header's meter and test button, the sliders, the
  speaker test's dialog, the page's meters and test opened on the server
  and, unanswered there, said not to start once the page's bound has
  passed, an application's stream listed -- though it gives itself the
  Settings' own `application.id` -- its muting taken and gone, and the
  page's own streams through a relay before the server that answers them
  as a server whose session manager linked them would -- a meter's peak
  shown, a meter refused and said not to start, the test's sound asked
  for, drained and closed though ended as it drained, and an opening the
  page cannot read, whose stream alone it closes while it follows the
  server on -- since the test's daemon has no session manager and never
  answers them itself. The page's streams against a session manager that
  links them are held on a machine in stage 3: the Sound step of
  atomos-cli's desktop machine (`acceptance::settings`, run by
  `desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`)
  follows the output's meter, plays the first speaker of the test by its
  keys, and reads in the Settings' journal that its sound drained and the
  meter carried a peak above silence as it played.

## 8. Translations

The domain `atomos-system-settings`. The template is made from the
interface definitions, the model's messages, the kit's, the program's, the
desktop entry, the metainfo and the schema. The catalogues are upstream's
113, merged by context and identifier; `po/LINGUAS` names
the desktop's languages, `atomos_gettext::languages` (D-20261227-2016; R9.5), each translating every message (43
languages did at the port). The second slice's upstream
messages -- Sound's, "Automatic _Date &amp; Time", "Unknown", "_Name" --
took upstream's translations. The messages no Settings catalogue has --
the kit's own (about dialog, licences, help, operations), the schema's
window keys, the port's new sentences, and Displays' description and
keywords without Night Light, which 23 and 10 older catalogues still
translate -- are translated as R9.5 says.
M22.137's upstream messages -- "_Configuration", the sliders', the speaker
test's, "Volume Levels" and "No Sound Playing" -- took upstream's
translations, fuzzy ones left fuzzy; the speakers' eleven names are
libpulse's words, whose catalogues are not upstream's, and they and the two
sentences that say a meter or the speaker test could not start wait in
`po/untranslated.tsv` until atomos translates them (R9.5).

## 9. Dropped, and why

- Every panel decision 0340 leaves out (its point 3): Apps and Default
  Apps, Online Accounts, Sharing and Remote Desktop, Wellbeing, Region &
  Language, Color, Multitasking, Software Updates, Printers' queues,
  Accessibility beyond GTK's own switches, Wacom and Mobile Network; and
  until their blocks build them, the pages 0340 lists to build.
- What another owner changes: NetworkManager's connection editor, the
  time zone map and automatic time zone, manual date and time -- the
  system configuration's (decision 0217). Adding and removing input
  sources is the person's since decision 0340 (2026-12-24), and waits for
  the Keyboard page's block.
- Night Light (the rulebook, R1.6).
- The search provider and the global shortcuts provider: no GNOME Shell.
- The development profile and `--verbose`.
- Sound (second slice): ports and profiles (`cc-profile-combo-row.c`),
  balance, fade and subwoofer (`cc-balance-slider.c`, `cc-fade-slider.c`,
  `cc-subwoofer-slider.c`), volume above 100 percent, the level meters
  (`cc-level-bar.c`), the speaker test (`cc-output-test-window.c`), the
  alert sounds (`cc-alert-chooser-page.c`) and the applications' volumes
  (`cc-volume-levels-page.c`) -- each a row of its own (decision 0241).
  M22.137 (2026-12-25) built all of them but two:
  - Volume above 100 percent (upstream's "Over-Amplification",
    `org.gnome.desktop.sound` `allow-volume-above-100-percent`), which
    the owner's ruling D-20261224-0550 (point 3) removes from the desktop.
  - The alert sounds' chooser: no program of the session plays an alert
    sound -- the compositor has no system bell (`xdg-system-bell-v1`) --
    so a chooser would choose a sound nobody hears; until one does, the
    settings portal says `event-sounds` false to the apps that ask it
    (`atomos_portal::settings::SILENT`) -- an app outside a sandbox reads
    `org.gnome.desktop.sound` through GSettings itself and sees the
    schema's default. The bell, the chooser and the portal's word given
    back are roadmap M22.437.
  - Upstream's speaker test says each speaker's name in a recorded voice
    from the freedesktop sound theme's Ogg Vorbis files, played through
    GSound and libcanberra; here a second of pink noise is made in the
    model and played over the page's own connection, so the Settings'
    process loads no sound library and no Vorbis decoder (decision 0241).
    Its button is "Test", without upstream's ellipsis: no command's label
    ends in one (the desktop's rulebook, R23.6).
  - The applications' volumes are a group of the Sound page, "Volume
    Levels", as GNOME Settings showed them until 46, not a page of their
    own (`cc-volume-levels-page.c`).
- Users (second slice): adding, removing and editing accounts, passwords,
  automatic login, fingerprints and enterprise login -- the
  configuration's and Identity's (decision 0241); the avatar chooser
  (`cc-avatar-chooser.c`), which decision 0340 holds back, pending the
  owner's ruling (roadmap M22.138): users are shown, never changed.

## 10. Rules still pending

- The Network page cannot follow the networks as the seat's person until
  the Network Manager's scope allows `Subscribe` of `network` and `link`
  (decision 0217, open).
- A page's code loading when it opens, and the 400 ms cold start (M22.18),
  are not measured yet.
- An image with a desktop session does not carry accountsservice yet (decision 0241,
  open): until it does, the Users page says that its service does not
  answer.
- The Date & Time page shows whether the clock is synchronised, not yet
  each time source's part, which the time service of roadmap M5.133 writes
  once it lands.
- The menu button's toggle is named by the kit's
  `accessible::name_toggle`, as in every app; the helpers still copied
  from the other apps -- the settings action a window removes, the
  translations' test -- go into the kit and its test kit (M22.125).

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
  not let the account read it; a service whose stream ended after it
  ran is called again at once -- systemd holds its socket and starts it
  for the call -- one that ended before it ran is called once more, and
  one that cannot be reached, refuses, or ends so twice in a row is said
  once and followed no more (amended 2026-12-24, decision 0217: no wait
  before a service is followed again).
  *Done* (`waiting::unreachable`, `waiting::denied`, `feeds`,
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
  *Done* (`network::Networks::view`). **Amended 2026-12-25** (M21.35):
  the carrier is in the link model, and a link held up without one that
  carries a cable (a card, a bond or bridge with a card beneath it, a VLAN
  or macvlan link on one) says "Cable unplugged", before "Connected" as
  upstream says it (`panel-common.c:323-331`); a link held down stays "Disabled", and `up`
  is the kernel's administrative state (`IFF_UP`), not the plan's.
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
  sources: the configuration's (decision 0217). *Done*. **Changed
  2026-12-24** (decision 0340): the person's, from the layouts the project
  supports; **open** with the Keyboard page's block.
- **F16** (#3485) The build was read from `IMAGE_VERSION` alone and the
  copied details said "(null)" without it (`cc-about-page.c:379-386,
  882-883`). Here About shows the machine's `PRETTY_NAME` and
  `IMAGE_VERSION` from `/etc/os-release`, as upstream reads them -- the
  image's version, which the updates write and claim, not the Settings'
  own build -- and leaves the build's row out where none is stated.
  *Done* (`system::about`, `sources::machine_release`).

### 11.6 Sound (second slice)

- **F19** Upstream follows the server through `libgvc`, which keeps a
  mirror of every stream, card and port and loads libpulse with its
  codecs into the Settings' process. Here the page asks for the server's
  defaults, sinks and sources, and asks again at every event the server
  sends -- once more after the queries in flight, so that a device that
  comes or goes while they are answered is not missed. *Done*
  (`pulse`, `feeds`; the window test
  `a_device_that_comes_and_goes_is_listed_while_it_is_there`).
- **F20** A scale moved quickly sent one request a step. Here a volume not
  yet written is replaced by the next of the same device, and the scale
  keeps the person's position for half a second against the server's
  answers to the steps before it, then shows the level the server holds
  -- a refused volume's among them. *Done* (`pulse::Writer`,
  `page::volume`; the window test
  `a_volume_the_server_refuses_is_put_back_once_the_scale_is_let_be`).
- **F21** A server that is not running, does not answer or refuses the
  client is said as every page says it, and followed again; so is one that
  stops answering once open, each request given the ten seconds of
  decision 0217; a change the server refuses is said in a toast. *Done*
  (`pulse::Connection`'s watchdog; the window tests of
  `tests/window/sound.rs`, a halted server's among them).
- **F23** Upstream's volume button chose its icon as muted at nothing,
  low under 30 percent, medium "over 30 and under 70" and high otherwise
  (`cc-volume-slider.c:66-84`, the conditions at 70 and 81), so a level
  of exactly 30 percent showed high, and a silent device looked muted.
  Here the icon is the desktop's one icon of a volume, the quick settings'
  too (`atomos-device-presentation`, clarity round 3, root D1): the third
  of the range the level is in, rounded up, as gnome-shell's
  `StreamSlider.getIcon` -- low to 33 percent, medium to 66, high above
  --, muted its own icon at any level and a silent device the lowest
  level's. A muted device's scale stands at nothing and its button says
  "Unmute", and moving the scale of a muted device unmutes it, as
  upstream. Pressing the button unmutes a muted device -- raised to a
  quarter where it is silent, so that unmuting is heard -- and mutes any
  other, a silent one too, and says "Mute" then, as the quick settings'
  button does: upstream raised a silent device to a quarter and called
  that "Unmute", while the shell muted it, one icon with two acts. The
  coordinator ruled for one act (the soundnames review, finding 4),
  decided by one function together with its word
  (`atomos_device_presentation::sound::Press`, its `raised` the
  settings daemon's too). *Done* (`sound::icon`, `Press`, `sound::muted`,
  `sound::volume`; the window test
  `the_mute_button_mutes_a_device_not_muted_and_unmutes_a_muted_one`).
- **D11** A sink's monitor is not offered as an input, as upstream's
  device row leaves it out. *Done* (`sound::view`).
- **F25** (M22.137) Upstream's device row lists each device once and a
  separate port row is gone; a device with two ports a person switches
  between -- a laptop's speakers and headphones on one sink -- showed one
  entry. Here each usable port of a device with more than one is an entry
  of its own, as upstream's `libgvc` makes its "UI devices", and choosing
  one sets the port, then the default. Each entry is named as the quick
  settings name it, by one rule (`atomos_pulseaudio::choices`, and the
  settings daemon's `atomos_settingsd::sound::choices` on PipeWire's own
  model, clarity round 3, root D1): the port alone on the machine's own card
  where no other entry shows it ("Headphones"), else the port and the
  card with gnome-shell's en dash ("Microphone – C-Media USB Headphone
  Set"), where upstream wrote "Headphones - Built-in Audio" with a hyphen
  always. *Done* (`sound::choices`, `sound::chosen`).
- **F26** (M22.137) Upstream's level bars opened a record stream per bar
  through libpulse at every rebuild of the row. Here one record stream per
  direction is open for the device shown, closed as another is shown or
  the page goes; an output's meter reads its monitor without keeping the
  output awake, an input's keeps the microphone open while the page shows
  it, as upstream's. *Done* (`feeds::sound::Streams`; its unit tests).
- **F27** (M22.137) Upstream's balance, fade and subwoofer sliders snap to
  the middle only by their mark; here a value within one percent of it is
  the middle, and a slider moved quickly sends its last step alone, as a
  volume does. *Done* (`page::slider`).
- **F28** (M22.137) The applications' volumes leave out the page's own
  streams by the index the server gave the page's client as it named
  itself (`Devices::client`, each stream's `Stream::client`), where
  upstream left out its own and pavucontrol's by the `application.id`
  each gives itself (`org.gnome.VolumeControl`,
  `org.PulseAudio.pavucontrol`) -- a name any program can take to hide
  its stream; pavucontrol's streams are listed as any application's.
  Event sounds and streams with no name are left out, and the rest
  sorted by name, where upstream showed them in the server's order.
  *Done* (`sound::levels`).

### 11.7 Users and Date & Time (second slice)

- **D12** The person's name and picture are shown read only, with a line
  saying where the name is set (decision 0241). *Done* (`users::view`).
- **F24** Upstream decoded the picture's file whole, whatever it was
  (`user-utils.c:361`, `gdk_pixbuf_new_from_file_at_size` on the main
  thread). Here the file is opened once, `O_NONBLOCK`, and only what was
  opened, asked by `fstat`, is read where it is a regular file -- a pipe
  would hold the read forever -- one mebibyte at most, on the main loop.
  Upstream decodes it with GdkPixbuf's C loaders in its own process; here
  no decoder of the Settings' reads it (decisions 0235 and 0247,
  amending 0241 on 2026-12-24): the bytes read are handed to the confined
  decode helper as a sealed copy, which answers a frame fitted into the
  avatar's square in sRGB, checked by its client, on GIO's pool of
  threads; every format and bound is the helper's, and a helper that
  refuses, stalls or crashes leaves the initials and the Settings
  running. As upstream, GNOME's own picture of the initials (the first
  `tEXt::source` before the pixels "gnome-generated", where and as
  GdkPixbuf takes it) leaves the avatar to draw them, told by the one
  reader of a PNG's framing without a helper. A picture is shown once
  decoded, one decode at a time, the last said shown last, so that a slow
  decode of one since replaced never comes back and a burst of changes
  starts one helper.
  As upstream's `ActUser`, the person is read again whole where
  accountsservice says only that they changed (its `Changed` signal), and
  the picture with them, though its place is the same: a picture written
  anew is shown. *Done* (`portrait::portrait`, `feeds::bounded`,
  `users::generated`, `page::picture`; the window tests
  `a_picture_is_read_only_where_it_is_a_small_regular_file_and_decoded_by_the_helper`,
  `every_format_decodes_to_the_pixels_gdkpixbuf_decoded`,
  `a_malformed_picture_is_refused_by_the_helper_and_its_crash_ends_it_alone`,
  `a_window_whose_decode_helper_crashes_shows_the_initials_and_goes_on`,
  `pictures_said_in_turn_are_decoded_in_turn_and_the_last_is_shown`,
  `a_picture_that_cannot_be_read_leaves_the_initials`,
  `a_person_said_changed_is_read_again_their_picture_too`).
- **D13** Upstream's "Automatic Date & Time" switch is a row that says
  whether the clock is synchronised, "Unknown" where the time service does
  not answer or refuses this account, its line then saying which in the
  sentence every page says it in -- the time service's server refuses
  no call, and a connection over its account's share, ended unanswered,
  is said as no answer; the time service owns the clock
  (decision 0217) and says its state over its interface, `Watch`
  answering at each change, so the page asks nothing on a timer
  (amended 2026-12-25, D-20261224-1329-4). *Done*
  (`datetime::Synchronisation`, `feeds::time_fed`; the window tests
  `the_clock_s_synchronisation_is_heard_from_the_time_service_as_it_changes`,
  `a_watch_the_time_service_cuts_off_is_watched_again_with_nothing_shown_meanwhile`,
  `a_time_service_that_refuses_the_account_or_says_nothing_readable_is_shown_so`).
- **F22** Layout names in the person's language, from xkeyboard-config's
  own catalogues, as libgnome-desktop names them; a name the catalogue
  does not hold stays English, a layout XKB does not know stays its
  identifier. *Done* (`keyboard::view`; the window test
  `the_keyboard_page_names_the_layouts_in_the_person_s_language`).

### 11.8 Appearance (model, 2026-12-26)

The page's model, without a view: the owner's order of 2026-12-26 12:11
builds no new GTK page, and the view comes with the desktop's own
interface library (brief uiportsettings3), the panel joining
`panel::ALL` with it.

- **D14** Light or dark is GNOME's style choice, "Default" or "Dark",
  written to `org.gnome.desktop.interface color-scheme` as `default` or
  `prefer-dark`, nothing written where the style is chosen already, as
  `set_color_scheme` does; `prefer-light` shows neither toggle chosen, as
  `reload_color_scheme` shows it (D-20261224-1421-2). *Done*
  (`appearance::Style`, `Appearance::choose`).
- **D15** A picture chosen is written to `picture-uri` and
  `picture-uri-dark` alike, as `set_background` writes an item with no
  dark form; every choice is a list of key changes, to be written as one
  to the desktop's preferences file, and reads back as chosen. A picture
  is only a `file:` URI with something after its scheme, so no choice
  can name an empty one; a key holding nothing, or an empty value, names
  the desktop's own background, as `reload_current_bg` reads an empty
  one, and the picture keys' atomos default is `""`: the images carry no
  pictures (the coordinator, 2026-12-27). *Done* (`appearance::Choice`,
  `Change`, `Picture`; the property test
  `every_choice_writes_its_own_keys_and_reads_back_as_chosen`). The keys'
  one declaration in `atomos-programs` and the file's write wait for the
  claimed brief 01-prefsdefinitions (M22.617); the portal, the compositor
  and the settings daemon read dconf until the claimed brief
  05-prefsdesktop (M22.618) moves them to the file, and until then a
  choice reaches no app.
- **F25** The chooser's first tile is the desktop's own background, the
  palette's flat colour, which resets both keys, as upstream resets them
  when the person goes back to the distribution's default
  (`reset_settings_if_defaults`): an atomos image carries no pictures of
  its own. *Done* (`Chooser::tiles`).
- **F26** Only the two picture keys are written; upstream also writes the
  placement, the colours, the shading and the lock screen's
  `org.gnome.desktop.screensaver` keys, which nothing of atomos reads.
  *Done* (`appearance::Key`).
- **F27** A removal made final that takes a picture either picture key
  names resets both keys, so that no key names a file that is gone --
  also where the folder lost the file while the toast was shown;
  upstream leaves the keys as they were. Removals are hidden until the
  toast goes and its button takes them all back, as upstream's. *Done*
  (`Chooser::remove`, `lost`, `undo`, `confirm`; the test
  `removing_a_picture_a_key_names_takes_the_desktop_back_to_its_own_background`).
- **F28** Pictures of one second of modification are listed by their
  URIs, where upstream's order among them is the order found. *Done*
  (`Chooser::gained`; the property test
  `the_order_found_in_does_not_change_the_chooser`).
- **F29** Only a picture of a format the decode helper decodes is listed,
  told by its first bytes as the helper tells them (its protocol's
  `Format`, declared once), where upstream lists every `image/*` file: a
  picture no tile can show is one the shell cannot draw either. *Done*
  (`appearance::Found::of`; the test
  `only_a_picture_the_helper_decodes_is_found`).
- *Waits for the view:* the copy of a picture the person adds into
  `$XDG_DATA_HOME/backgrounds` (upstream's name, the local time and the
  file's name), its decoding through the confined picture loader for the
  thumbnails, the drop of files and of pictures, and the three messages of
  upstream's chooser no catalogue of 52.alpha holds yet ("Could not add
  picture", "“%s” is not a picture", "Pictures from the web cannot be
  added").
