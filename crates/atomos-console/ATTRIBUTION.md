# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| console | git+https://gitlab.gnome.org/GNOME/console | 51.0 | 51.0 | GPL-3.0-or-later |

This crate, the Console of the atomos Desktop, is a port of **GNOME
Console** (kgx) (repository <https://gitlab.gnome.org/GNOME/console>) to
Rust. GNOME is named here as the origin only; the product is "Console" of
the atomos Desktop.

It ports the application, the window and its pages, the tab, the
terminal's links, context menu, clipboard and zoom, the close and paste
dialogs and the preferences (`src/kgx-*.c`, `src/preferences/`) to Rust in
`src/`, file by file as `## Files` lists them; what decides without GTK or
VTE -- titles, working directories, links, the status of a session's
processes, the zoom's steps, the paste's question, the drop's quoting, the
search's pattern and the command line's filter -- is in the sibling crate
`atomos-console-model`, and the shell's start and the watch on its
processes in `atomos-console-host`, each with its own `ATTRIBUTION.md`.
Beside the code it takes:

- **Interface definitions**: `src/kgx-window.ui`, `src/kgx-pages.ui`,
  `src/kgx-tab.ui`, `src/kgx-terminal.ui` and
  `src/preferences/kgx-preferences-window.ui`, converted to
  `data/ui/window.ui`, `tab.ui` and `preferences.ui`.
- **Data**: the settings schema (`data/org.gnome.Console.gschema.xml.in`,
  its keys renamed into `de.ts13.atomos.Console`), the desktop entry and
  the metainfo, the stylesheet's header colours and bell (`src/style.css`),
  the palette (`src/kgx-livery-manager.c`'s "Console" livery), the icons.
- **Translations**: upstream's `po/*.po`, taken over by context and
  identifier into `po/`.

## Licence

GNOME Console is licensed GPL-3.0-or-later (`COPYING`, `meson.build`).
This crate is GPL-3.0-or-later, as every port of the atomos Desktop is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Developer (the about dialog, `src/kgx-about.c`): Zander Brown.
- Copyright, as the dialog states it: 2019-2026 Zander Brown; the headers
  of `src/*.c` name Zander Brown for every year from 2019.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) credits upstream's developer as upstream's
own dialog lists him, without his address, and names upstream's copyright
and licence and the port's.

### Files under other licences

- `data/de.ts13.atomos.Console.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Icons

The icons -- the app's two (`data/org.gnome.Console.svg` and
`-symbolic.svg`) and the status icons (`src/icons/scalable/status/`) --
carry no licence of their own in upstream's tree and are therefore taken
under upstream's GPL-3.0-or-later.

## What atomos changed

- The window runs sandboxed and starts no shell: the person's shell is
  started outside, by the host's service, which hands the app the
  pseudo-terminal (`atomos-console-host`; R22.16); the app holds the
  service's name to the service's own unit before it hands it a key
  (R22.35).
- What a program writes into the terminal's escape sequences -- a title, a
  directory, a link -- is read by the model before the tab shows or opens
  it; upstream showed it as it came.
- The status -- another user's rights, another machine, a container -- is
  asked of the host's service half a second after the terminal's contents
  change, rather than polling every process on the system twice a second
  through libgtop.
- The theme switcher, the liveries and the translucent background are
  gone: no app of the atomos Desktop has a colour scheme of its own
  (R23.10); the one palette follows the desktop's style.
- GTK's font dialog chooses the custom font, in place of upstream's own
  font picker; the fullscreen header is libadwaita's toolbar view's.
- Deferred: the size overlay, the "Command completed" notification, the
  error details dialog (a toast says what failed), and the options
  `--set-shell`, `--set-scrollback`, `--wait`, `--about` and positional
  directories. `docs/desktop/ports/console.md` says why for each.

## Not taken

- `console:src/kgx-theme-switcher.c` -- the theme switcher: no app of the
  atomos Desktop sets its own colour scheme (the owner, 2026-12-20; R23.10)
- `console:src/kgx-theme-switcher.ui` -- the theme switcher's interface:
  as the switcher
- `console:src/kgx-palette.c` -- the palettes of custom liveries: the
  Console has one palette (R23.10), and the liveries' import has no caller
- `console:src/kgx-colour-utils.c` -- the colour parsing of custom
  liveries: as the liveries
- `console:src/rgba.h` -- the colours of custom liveries: as the liveries
- `console:src/kgx-spad.c` -- the error details dialog: a toast says what
  failed
- `console:src/kgx-spad.ui` -- the error details dialog's interface: as
  the dialog
- `console:src/kgx-spad-source.c` -- the error details' source: as the
  dialog
- `console:src/preferences/kgx-font-picker.c` -- upstream's font picker:
  GTK's font dialog, restricted to monospaced families, does it in full
- `console:src/preferences/kgx-font-picker.ui` -- the font picker's
  interface: as the picker
- `console:src/kgx-despatcher.c` -- the `org.freedesktop.FileManager1`
  client: GTK's file and URI launchers open a folder and a link, as the
  Text Editor's do
- `console:src/kgx-fullscreen-box.c` -- the fullscreen header: libadwaita's
  toolbar view reveals its top bars
- `console:src/kgx-fullscreen-box.ui` -- the fullscreen box's interface: as
  the box
- `console:src/kgx-templated.c` -- GObject plumbing with no Rust
  counterpart (R5.1)
- `console:src/kgx-marshals.list` -- GObject plumbing with no Rust
  counterpart (R5.1)
- `console:src/kgx-git-tag.h.in` -- build plumbing: the kit says the
  version
- `console:src/kgx.gresource.xml.in` -- upstream's resource bundle: the
  interface definitions are the crate's own files, the status icons its
  own GResource (decision 0109)
- `console:src/kgx-locale.h` -- build plumbing with no Rust counterpart
  (R5.1)
- `console:src/logo.txt` -- the `--about` logo: the option is not taken

## Files

- `console:src/kgx-application.c` -> `src/application.rs` -- `KgxApplication`, its options, windows and actions: the common actions the kit's with a terminal's keys (R7.1), the command taken off the command line before GLib reads it
- own -> `src/host.rs` -- the app's side of the host's service: the shell started outside the sandbox, its owner held to the service's unit (R22.35)
- own -> `src/journal.rs`
- `console:src/kgx-application.c` -> `src/keys.rs` -- the application's accelerators: one table the kit sets them and builds the dialog from (R7.3)
- `console:src/shortcuts-dialog.ui` -> `src/keys.rs` -- the shortcuts dialog's rows: every key in it, the zoom, the preferences and quitting among them, which upstream's left out
- own -> `src/lib.rs` -- the library the program and the UI tests build the same widgets from
- own -> `src/main.rs` -- the program, which runs the application
- `console:src/shortcuts-dialog.ui` -> `src/messages.rs` -- the messages as upstream wrote them, and the port's own: each the desktop's one message type (CONTRIBUTING §5d rule 28)
- `console:src/kgx-livery-manager.c` -> `src/palette.rs` -- the "Console" livery's sixteen colours, its foreground and background: the one palette, as no app of the atomos Desktop has a colour scheme of its own (R23.10)
- `console:src/preferences/kgx-preferences-window.c` -> `src/preferences/imp.rs` -- the preferences' rows and the settings they change: each written the moment it changes (R8.3)
- `console:src/preferences/kgx-preferences-window.c` -> `src/preferences/mod.rs` -- `KgxPreferencesWindow`, the font, scrollback and bell: GTK's font dialog in place of upstream's font picker
- own -> `src/resources.rs` -- upstream's status icons compiled as one GResource (decision 0109)
- `console:data/org.gnome.Console.gschema.xml.in` -> `src/settings.rs` -- the schema's keys, renamed into `de.ts13.atomos.Console`, and the font they choose: the window's size and maximised state the compositor's (decision 0361)
- `console:src/kgx-tab.c` -> `src/tab/imp.rs` -- the tab's widgets and the shell it was started with: one type where upstream had an abstract and a simple tab
- `console:src/kgx-simple-tab.c` -> `src/tab/imp.rs` -- the simple tab's shell: started by the host's service, not spawned by the app
- `console:src/kgx-terminal.c` -> `src/tab/imp.rs` -- the terminal: VTE's widget itself, configured in code, rather than a subclass
- `console:src/kgx-tab.c` -> `src/tab/mod.rs` -- `KgxTab`, a terminal and what the tab shows of it: what a program writes read by the model first; the status asked of the host's service on a change, not polled
- `console:src/kgx-simple-tab.c` -> `src/tab/mod.rs` -- `KgxSimpleTab`, the tab's shell: started by the host's service, outside the sandbox
- `console:src/kgx-terminal.c` -> `src/tab/mod.rs` -- `KgxTerminal`'s links, menu, clipboard and drop: a link read and a paste checked by the model, each dropped path quoted
- `console:src/kgx-window.c` -> `src/window/imp.rs` -- the window's widgets and what it follows of its tab: the tabs the window's own tab view
- `console:src/kgx-pages.c` -> `src/window/imp.rs` -- the pages' tab view: the window's own, not a widget of its own
- `console:src/kgx-close-dialog.c` -> `src/window/imp.rs` -- the close dialog's question: the commands listed by the host's service
- `console:src/kgx-window.c` -> `src/window/mod.rs` -- `KgxWindow`: the header coloured by one status at a time, in upstream's icon order, where upstream's classes overlapped
- `console:src/kgx-pages.c` -> `src/window/mod.rs` -- `KgxPages`, the tabs: the window's own tab view; a tab closes as its shell ends
- `console:src/kgx-close-dialog.c` -> `src/window/mod.rs` -- `KgxCloseDialog`: the commands running beside the shell listed by the host's service, which reads the shell's unit
