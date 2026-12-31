# Porting GNOME Console 51.0

The porting specification of `atomos-console` and
`atomos-console-model` ([the playbook](../porting.md), step 0.2): the map
of upstream's files to Rust modules, the behaviour upstream encodes in code
(link patterns, titles and paths, status detection, paste and drop rules,
zoom, search, the command line, palettes), its windows, settings, keys,
tests and translations, what the port drops, and the list of upstream's
bugs and weaknesses the port fixes (**F**) or leaves to a product decision
(**D**). It was written before the first line of the port; the crates'
own documentation says what each module is now, and `ATTRIBUTION.md`
beside each manifest what it ports. Where the port departs from this plan,
the crate's documentation is right and this page is the record of what was
planned; section 0 lists the departures of the first build.

Written 2026-12-21 from GNOME Console's 51.0 release tarball
(meson project version `51.0`, `meson.build:4`; metainfo release 51.0 dated
2026-09-14, `data/org.gnome.Console.metainfo.xml.in.in:29`). There is no git
metadata in the tarball, so no commit is named. Upstream's issue tracker was
**not** read for this draft (playbook 0.1 asks for it; to do before the
port starts). Every fact cites `file:line` relative to the tree root unless
it says otherwise. Quoted upstream strings keep their Unicode punctuation
(`—`, `…`, `×`, `‘’`, `“”`) because they are msgids; everything else is
ASCII.

Roadmap row M22.24 (`docs/planning/roadmap.md:1275`) fixes the frame: the
Console is ported on `vte4`, its UI sandboxed, the user's host shell
started by a host-spawn service as the user's own service with the PTY
passed in (R22.16, `docs/desktop/rules.md:990-993`); titles, paths and
hyperlinks parsed in Rust and fuzzed; no libgtop and no proxy injection.
The terminal itself stays unconfined (R18.4, `rules.md:704-715`).

## 0. The first build, and where it departs

- **Three crates.** `atomos-console-model` (every reader and rule without
  GTK, and the host service's D-Bus interface named once),
  `atomos-console-host` (the host-spawn service, a synchronous D-Bus
  service on `atomos-dbus`, decision 0150) and `atomos-console` (the app on
  the kit and `vte4`).
- **The host-spawn service** answers `de.ts13.atomos.ConsoleHost1` on the
  session bus: `Open(a{sv}) -> (h, s)` opens a pseudo-terminal, has the
  person's service manager start the login shell as the transient unit
  `app-atomos-console-shell-<id>.service` on it, and passes the
  controlling side; `Inspect(s) -> (u, as)` reads the unit's cgroup for
  the status bits and the commands beside the shell. It admits only a
  caller of the same user whose process -- named by the pidfd the bus
  hands of the caller, its control group read by `atomos-peer` (decision
  0216) -- runs in the Console's app unit,
  `app-de.ts13.atomos.Console.service`, which the session bus starts the
  Console by (decision 0239), as the person's service manager describes
  that unit by its name -- run in the caller's own group (`ControlGroup`),
  not transient, its unit file and every drop-in under `/usr`, the process
  alive after the check (R22.35). It runs nothing itself; it watches each
  shell's main process (`PropertiesChanged` of `MainPID`, `ExecMainCode`,
  `ExecMainStatus`) and says its end, `Exited(s unit, i code, i status)`,
  though a job left behind holds the unit and the terminal; it runs while
  a shell it started does, and ends after a minute without a call or a
  shell. Its unit runs on a system-call allow list
  (`@system-service`, without `@privileged` and `@resources`), with
  `RestrictNamespaces`, `RestrictSUIDSGID`, `UMask=0077`, a keyring of its
  own, and the loader's variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`,
  `LD_AUDIT`) unset from the manager's environment:
  `systemd-analyze security` scores it 5.7, which an oracle holds; no
  namespace option, which would put a user unit in a user namespace of its
  own, where root's processes read as the overflow user. The image
  installs the Console's app unit, under `/usr/lib/systemd/user`, with the
  Console itself (the desktop module, decision 0239), and the Console is
  in the image with a desktop session since M22.124's first step; the host service comes
  with it by the Console's need of it (roadmap M22.411), its unit a
  host-spawn service's of the person's service manager written by the
  desktop module beside the app's, and its confinement is M22.3's.
- **The Console checks the service.** Before each `Open` the app asks the
  bus who owns `de.ts13.atomos.ConsoleHost`, has the service manager name
  that owner's unit by its pidfd and holds it to
  `atomos-console-host.service` as the image installed it; the call, every
  `Inspect` and the listening for `Exited` go to that unique name alone (the
  review's finding 1; the broker's policy, M22.37, is the second half).
- **Status on events, not a poll.** The tab inspects its unit half a
  second after the terminal's contents change; upstream polled every
  process on the system twice a second through libgtop. Every direct and
  indirect process of the shell's unit counts, not only the shell's direct
  children, and the indicator is one, in upstream's icon order: another
  machine, a container, root's rights (item 8 fixed).
- **The command line.** Its tree is declared in the model, in
  `atomos-arguments`' model, GNU's `getopt_long` (D-20261223-0659-4): the
  program reads by it once the own application library takes the
  hand-over to the first instance (uiapplication1); until then GLib reads
  it, after upstream's pre-filter, as before. In the tree upstream's
  options keep their names and letters, the command is the operands in
  POSIX's order (`atomos-console vim -R FILE`, or after `--`), and `-e`
  and `-v` are refused (section 6.1). `-e` is dropped (D1, decided
  2026-12-27): the run-time pre-filter no longer takes it either, and
  GLib refuses it. A command's program is run as it is named, found
  by the shell's `exec` on the person's own `PATH` in the session the
  shell runs in, rather than looked up by the app in its sandbox.
- **Opened by a launcher.** The Console is D-Bus activatable, as
  upstream's entry is (decision 0239): a launcher's `Open` opens a tab in
  each folder handed, the first in a new window and the rest beside it
  (upstream's `kgx_application_open`), and a URI without a path opens
  none; its `ActivateAction` runs the entry's `new-window` and `new-tab`.
- **Open in Console.** The entry declares an action on files (decision
  0329): `Implements=de.ts13.atomos.FileAction1`, "Open in Console" on
  one folder at a time (`Count=1`, as GNOME Files offered it), which
  Files offers on a folder chosen and on the folder it shows. Files runs it as the app's action `open-folders` with
  the folders' URIs, which opens them as `Open` does. Upstream's Console
  had no such entry; GNOME Files offered "Open in Console" itself. Started
  by the bus, its unit runs it as a `GApplication` service,
  `--gapplication-service` (decision 0239 as amended on 2026-12-25): for
  an `Open` or the action it shows the folder's window alone.
- **Exit banner.** The tab ends as the service says its shell ended, not
  only at the terminal's end, which a job left behind can hold off; where
  the status is not 0 the banner is upstream's "Command exited with code
  %i", the number as the shell says it (`$?`: the exit status, or 128 and
  the signal), where upstream printed the raw wait status (`exit 3` read
  768; item 6). The terminal's end, which comes first where nothing holds
  it, ends the tab with "Command exited", and the status refines it.
- **A directory named in no UTF-8** cannot be said on the bus, nor to
  systemd, whose `WorkingDirectory` is a string: the shell starts in the
  home, and the journal says why.
- **A marked link (OSC 8)** opens only a scheme a pattern finds
  (`link::SCHEMES`); upstream opened any, which let a program hand the
  portal an address of any handler an app registered.
- **The current directory** is read through VTE's deprecated
  `vte_terminal_get_current_directory_uri`: vte4 0.10 does not bind its
  replacement, `vte_terminal_ref_termprop_uri`.
- **Deferred:** the size overlay, the "Command completed" notification,
  `--wait`, the error-details dialog (a toast says what failed), the
  sandbox itself (M22.3) and the image's packaging of the service.

## 1. Architecture map

### 1.1 Upstream structure (51.0)

- One program, `kgx` (`org.gnome.Console`; `kgx-devel` and
  `org.gnome.Console.Devel` with `-Ddevel=true`, `meson.build:35-46`), in
  C: `src/` holds 16 002 lines of C and headers (with `src/pids/` and
  `src/preferences/`) and 1 645 lines of interface definitions and
  `.in` templates; `tests/` holds 6 537 lines.
- Process inspection is a static library `src/pids/` over libgtop
  (`src/pids/meson.build:1-25`).
- Non-widget GObjects (`KgxSettings`) are built from GtkBuilder XML by an
  own templating mechanism, `kgx-templated.c` (302 lines), with
  `kgx-settings.ui.in` as the template.
- Generated code: GLib marshallers (`kgx-marshals.list`), enum types
  (`gnome.mkenums_simple`), a GDBus proxy for
  `org.freedesktop.FileManager1` (`src/meson.build:122-127`), a git tag
  header, one GResource (`src/kgx.gresource.xml.in`).
- Global state that becomes values passed in: the application's page table
  keyed by tab id (`kgx-application.c:742`, `:783-815`), the static tab id
  counter (`kgx-tab.c:976-981`), the single `KgxSettings` and `KgxWatcher`
  owned by the application (`kgx-application.c:711-740`).

### 1.2 Targets (rules section 2)

Upstream requires GTK 4.22, GLib 2.88, libadwaita 1.9, VTE (gtk4) 0.77,
PCRE2 10.32, libgtop and gsettings-desktop-schemas (`meson.build:93-171`).
Debian 13 on this host (read with `dpkg-query` 2026-12-21): GTK 4.18.6,
GLib 2.84.4, libadwaita 1.7.6, VTE gtk4 0.80.1, PCRE2 10.46,
gsettings-desktop-schemas 48.0. The workspace pins `vte4 = 0.10.0` with
feature `v0_80` (`Cargo.toml:192-195` of the worktree).

What upstream uses that Debian 13 lacks or deprecates:

- `AdwShortcutsDialog` and `AdwApplication`'s automatic `app.shortcuts`
  from `shortcuts-dialog.ui` (libadwaita 1.8; `src/shortcuts-dialog.ui:4`,
  `src/kgx-window.ui:40`). The kit's shortcuts dialog replaces it (R7.4).
- `@media (prefers-color-scheme: dark)` in CSS (`src/style.css:8-14`): CSS
  media queries arrived in GTK 4.20 (to verify against 4.18). On 4.18 the
  dark header tints go into a `style-dark.css` (libadwaita loads it from
  the resource base path) or a style class.
- Relative colours `oklch(from ...)`, `color-mix()` and libadwaita's accent
  palette variables (`--accent-red`, `--accent-purple`, `--accent-blue`,
  `--accent-orange`, `--standalone-color-oklab`) need GTK 4.16 and
  libadwaita 1.6: present.
- VTE: `termprop-changed::vte.cwd`/`vte.cwf` and
  `vte_terminal_ref_termprop_uri` (0.78), `context-menu-model`,
  `setup-context-menu` and `VteEventContext` (0.76), `scroll-unit-is-pixels`,
  `enable-fallback-scrolling`: present in 0.80. `enable-a11y`
  (`src/kgx-terminal.ui:54`): to verify in VTE 0.80 and the `vte4` 0.10
  binding. The tab title reads VTE's `window-title` property
  (`src/kgx-tab.ui:10-14`), deprecated since 0.78 in favour of the
  `xterm.title` termprop; the port reads the termprop.
- Everything else in the libadwaita set (`AdwTabView`, `AdwTabBar`,
  `AdwTabOverview`, `AdwTabButton`, `AdwBreakpoint`, `AdwToolbarView`,
  `AdwAlertDialog`, `AdwPreferencesDialog`, `AdwSpinRow`, `AdwSwitchRow`,
  `AdwSpinner`, `adw_application_window_get_adaptive_preview`) is in 1.7.

### 1.3 File -> Rust module map

Line counts are `wc -l` of the 51.0 tree.

Model crate `atomos-console-model` (no GTK, every input bounded, every
reader a `read`/`parse` with a fuzz target):

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| src/kgx-terminal.c:41-67 (1055) | the five link patterns | `links` (`patterns`) | the PCRE2 strings still go to VTE (VTE matches on screen); the model owns them as constants with tests through a PCRE2 engine; items 1-2 |
| src/kgx-terminal.c:401-468, kgx-utils.h:333-340 | resolving a matched text or OSC 8 URI to the URI to open, the non-local-file check | `links` (`resolve`) | fuzzed; items 2-4 |
| src/kgx-file-closures.h (138) | subtitle with `~`, display path, tooltip | `location` | fuzzed with arbitrary bytes for paths |
| src/kgx-terminal.c:190-241 | choosing the cwd/cwf URI | `location` | item 19 |
| src/kgx-shared-closures.h:54-65, kgx-pages.c:505-514 | title fallbacks | `title` | |
| src/kgx-remote.h (53), kgx-playbox.h (59), kgx-train.c (508), kgx-process.c:128-134 | remote, toolbox/distrobox and privileged classification, per-tab aggregate | `status` | item 8 |
| src/kgx-process.c:182-206 | a process's title for lists and notifications | `process_title` | item 7 |
| src/kgx-terminal.c:1028-1055, kgx-paste-dialog.c:70-77, kgx-utils.h:257-323 | when a paste warns, truncation to 8000 bytes | `paste` | item 43 is the D |
| src/kgx-drop-target.c:145-231 | `text/uri-list` reading and shell quoting | `drop` | fuzzed; item 12 |
| src/kgx-settings.c:111-125, 604-628, kgx-settings.h:54-68 | zoom steps and bounds | `zoom` | integer tenths (item 28) |
| src/kgx-tab.c:190-249 | smart case and escaping of the search text, the narrowing rule | `search` | |
| src/kgx-utils.c:27-147 | `-e`, `--`, `--command` extraction | `command_line` (`filter`; the tree, `Opening`) | the filter until uiapplication1; the tree reads the command as operands (section 6.1); item 16 |
| src/kgx-livery*.c (425+357), kgx-palette.c (430), kgx-colour-utils.c (66), rgba.h (49) | built-in palettes, custom liveries, colour parsing | `livery` (`palette`, `builtin`, `custom`) | items 22-27 |
| src/kgx-settings.c:276-282 | scrollback resolution | `settings` | item 29 |

App crate `atomos-console` (GTK 4, libadwaita, `vte4`; MVVM per rules
section 4):

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| main.c (51), kgx-application.c (899), kgx-application.h (43) | application, options, accels, app actions, tab registry, new windows | `main`, `application` | section 6 |
| shortcuts-dialog.ui (126), accels in kgx-application.c:166-204, kgx-terminal.ui:103-132, kgx-tab.ui:48-63 | keys | `keys` (one table, R7.3) | section 5 |
| gettext calls throughout | messages | `messages` | upstream msgids with contexts |
| data/org.gnome.Console.gschema.xml.in (69), kgx-settings.c (869), kgx-settings.h (107), kgx-settings.ui.in (23), kgx-system-info.c (118) | settings, system monospace font | `settings`, `data/de.ts13.atomos.Console.gschema.xml` | section 4 |
| kgx-window.c (739), kgx-window.ui (313), kgx-window.h (45), kgx-fullscreen-box.c/.ui (402+36) | the window, header bar, tab bar, overview, fullscreen reveal | `window` (`mod`, `imp`, `actions`), `data/ui/window.ui` | the fullscreen box replaced by `AdwToolbarView`'s reveal properties, as the Text Editor did |
| kgx-pages.c (954), kgx-pages.ui (137), kgx-page-expression.ui (51), kgx-icon-closures.h (60) | `AdwTabView` host, tab page bindings, size overlay, close confirmation per tab | `pages` | |
| kgx-tab.c (1232), kgx-tab.ui (141), kgx-simple-tab.c/.ui (310+35) | one tab: terminal, search bar, exit banner, toasts, status, ringing | `tab` (`mod`, `imp`) | the abstract/simple split collapses into one type |
| kgx-terminal.c (1055), kgx-terminal.ui (159) | the `VteTerminal` subclass: links, context menu, copy/paste, zoom input | `terminal` (`mod`, `imp`) | patterns and resolution in the model |
| kgx-drop-target.c (530) | async drop reading | `drop_target` | rules in model `drop` |
| kgx-paste-dialog.c (199) | the administrator-paste alert | `paste_dialog` | |
| kgx-close-dialog.c (257) | Close Tab?/Close Window? | `close_dialog` | |
| kgx-depot.c (396), kgx-train.c (508), kgx-watcher.c (309), kgx-process.c (268), pids/ (71+37+48+42+25) | spawning, child watch, process polling | `session` (client of the host-spawn service) | spawning and process inspection move to the host-spawn service (section 10) |
| kgx-despatcher.c (435), org.freedesktop.FileManager1.xml (33) | open URI, show in Files | `gtk::UriLauncher` and the kit's `file_manager::show_folder` in `tab` | no D-Bus of the app's own, as the Text Editor |
| preferences/kgx-preferences-window.c/.ui (280+113), preferences/kgx-font-picker.c/.ui (318+191) | preferences, font picker | `preferences` (`mod`, `imp`, `font_picker`) | |
| kgx-spad.c (384), kgx-spad.ui (119), kgx-spad-source.c (94) | error toasts with a details dialog | `error_details` | |
| kgx-empty.c (218), kgx-empty.ui (41) | logo and spinner placeholder | `empty` | |
| kgx-about.c (292) | About, `--version`, `--about` logo | `about` via the kit | `--about` logo dropped (section 9) |
| style.css (181) | CSS | `data/style.css`, `data/style-dark.css` | section 3.11 |
| kgx-theme-switcher.c/.ui (167+104) | follow/light/dark selector | dropped | section 9 |
| kgx-proxy-info.c (297) | proxy variables | dropped | section 9 |
| kgx-templated.c (302), kgx-marshals.list (11), kgx-utils.h macros, kgx-git-tag.h.in (28), kgx.gresource.xml.in (28), kgx-locale.h (45), logo.txt (14) | build and GObject plumbing | dropped | no GResource (R5.1) |
| kgx-colour-utils.c:28-66 | hex parsing | model `livery` | item 25 |
| kgx-utils.c:150-244 | `kgx_parse_percentage` | dropped | dead: no caller in `src/` (item 37) |

Data files:

| Upstream file (lines) | Rust/atomos target |
|---|---|
| data/org.gnome.Console.desktop.in.in (28) | `data/de.ts13.atomos.Console.desktop` (actions `new-window`, `new-tab`) |
| data/org.gnome.Console.metainfo.xml.in.in (695) | metainfo with atomos's id |
| data/org.gnome.Console.service.in (3) | D-Bus activation file naming the Console's own unit (`SystemdService=`, decision 0239) |
| data/*.svg, src/icons/scalable/status/*.svg | icons: `status-privileged`, `status-remote`, `status-playbox`, `status-regular`, `bell-outline`, `external-link`, `emblem-ok`, `theme-check` (the last dropped with the switcher) |

## 2. Behaviour encoded in code (model)

### 2.1 Link matching

Upstream defines the building blocks at `src/kgx-terminal.c:43-57` and
the five patterns, made from them by C string concatenation, at `:59-67`;
its comment at `:41` says the blocks are adapted from Pantheon Terminal's
`TerminalWidget.vala`. A "word character" below is a letter, a
digit or `-` (the class `[-[:alnum:]]`).

| Block | Character class or meaning |
|---|---|
| user | one or more word characters |
| password | one or more word characters or any of `, ? ; . : / ! % $ ^ * & ~ " # '`; it follows the user directly, so the `:` between them is one of its characters, not a separator of its own |
| host | one or more labels of word characters, joined by `.` |
| port | `:` and one to five digits; always optional |
| path character | a word character or any of `_ $ . + ! * , ; : @ & = ? / ~ # %` |
| path end | one character that is none of `]`, `'`, `.`, `}`, `>`, `)`, space, TAB, CR, LF, `,`, `"` |
| `SCHEME` | the list of schemes, each with its colon: `news:`, `telnet:`, `nntp:`, `file:/`, `http:`, `https:`, `ftp:`, `ftps:`, `sftp:`, `webcal:` (with a line feed, below), `irc:`, `sftp:` again, `ldap:`, `ldaps:`, `nfs:`, `smb:`, `rsync:`, `ssh:`, `rlogin:`, `telnet:` again, `git:` (with a line feed), `git+ssh:`, `bzr:`, `bzr+ssh:`, `svn:`, `svn+ssh:`, `hg:`, `mailto:`, `magnet:`; `http:`/`https:`, `ftp:`/`ftps:` and `ldap:`/`ldaps:` each one alternative with an optional `s` |

A path, where a pattern allows one, is any number of parts, each a `/`,
one or more path characters, any number of groups in parentheses (each
holding zero or more path characters, so `()` counts) and zero or more
path characters, and after the parts always one path end.

| # | Matches | Assembled from |
|---|---|---|
| 0 | a URL with a scheme of the list, optionally with a user and a password: `https://user:secret@host.example:8080/a/b` | `SCHEME`, `//`; optionally, as a whole, a user part: the user (required within it), optionally the password directly after it, and `@` ending the part, so that an `@` comes only with a user; the host; optionally the port; optionally a path |
| 1 | a host name starting `www` or `ftp`, without a scheme: `www.gnome.org/about` | `www` or `ftp`, any word characters, `.`, the host (so at least one dot); optionally the port; optionally a path |
| 2 | a `callto:`, `h323:` or `sip:` address: `sip:alice@voip.example` | one of the three schemes; a word character, then word characters and dots; optionally a `/` and one or more lower-case ASCII letters or digits, which the port may precede; `@`; the host |
| 3 | an e-mail address, with or without `mailto:`: `user@example.org` | optionally `mailto:`; a word character, then word characters and dots; `@`; the host with at least two labels |
| 4 | a `news:`, `man:` or `info:` reference: `man:ls(1)` | one of the three schemes; one or more word characters or any of `^ _ { } ~ ! " # $ % & ' ( ) * + , . / ; : = ?`, the backtick and the vertical bar |

The five patterns written out, as VTE receives them after C string
concatenation (computed 2026-12-21; `<LF>`, `<TAB>`, `<CR>`
stand for the literal control characters the C escapes produce):

```
0  (?:news:|telnet:|nntp:|file:\/|https?:|ftps?:|sftp:|webcal:<LF>|irc:|sftp:|ldaps?:|nfs:|smb:|rsync:|ssh:|rlogin:|telnet:|git:<LF>|git\+ssh:|bzr:|bzr\+ssh:|svn:|svn\+ssh:|hg:|mailto:|magnet:)//(?:[-[:alnum:]]+(?:[-[:alnum:]\Q,?;.:/!%$^*&~"#'\E]+)?\@)?[-[:alnum:]]+(\.[-[:alnum:]]+)*(?:\:[[:digit:]]{1,5})?(?:(/[-[:alnum:]\Q_$.+!*,;:@&=?/~#%\E]+(?:[(][-[:alnum:]\Q_$.+!*,;:@&=?/~#%\E]*[)])*[-[:alnum:]\Q_$.+!*,;:@&=?/~#%\E]*)*[^\Q]'.}>) <TAB><CR><LF>,"\E])?
1  (?:www|ftp)[-[:alnum:]]*\.[-[:alnum:]]+(\.[-[:alnum:]]+)*(?:\:[[:digit:]]{1,5})?(?:(/[-[:alnum:]\Q_$.+!*,;:@&=?/~#%\E]+(?:[(][-[:alnum:]\Q_$.+!*,;:@&=?/~#%\E]*[)])*[-[:alnum:]\Q_$.+!*,;:@&=?/~#%\E]*)*[^\Q]'.}>) <TAB><CR><LF>,"\E])?
2  (?:callto:|h323:|sip:)[-[:alnum:]][-[:alnum:].]*(?:(?:\:[[:digit:]]{1,5})?/[a-z0-9]+)?\@[-[:alnum:]]+(\.[-[:alnum:]]+)*
3  (?:mailto:)?[-[:alnum:]][-[:alnum:].]*\@[-[:alnum:]]+\.[-[:alnum:]]+(\.[-[:alnum:]]+)*
4  (?:news:|man:|info:)[-[:alnum:]\Q^_{|}~!"#$%&'()*+,./;:=?`\E]+
```

- Compiled with `vte_regex_new_for_match (links[i], -1, PCRE2_MULTILINE,
  &error)`; a pattern that fails to compile is logged and skipped
  (`:966-975`). VTE adds its own UTF flags (to verify in VTE 0.80).
  Each match id is stored and gets the `pointer` cursor (`:977-983`).
- No `PCRE2_EXTENDED`: the `\n` inside `SCHEME` is a literal newline in an
  alternative, so the alternatives are `webcal:<LF>` and `git:<LF>`;
  `webcal://` and `git://` never match, and `sftp:`/`telnet:` appear twice
  (item 1).
- The `file:\/` alternative plus `//` means `file:///path` only; a host in
  a `file://host/` text never matches pattern 0.

### 2.2 OSC 8 hyperlinks and the link under the pointer

- VTE's `allow-hyperlink` is on (`src/kgx-terminal.ui:49`,
  `src/kgx-simple-tab.ui:23`); VTE parses OSC 8.
- `have_url_under_pointer` (`src/kgx-terminal.c:270-300`): an OSC 8
  hyperlink at the point (`vte_terminal_check_hyperlink_at`) wins; else the
  regex match at the point (`vte_terminal_check_match_at`) if its id is one
  of the five. The result is stored as `current_url`.
- Tooltip: only for pointer (not keyboard) tooltips with a link under the
  pointer, text `_("Ctrl-click to open:\n%s")` with the URL (`:680-703`).
- Opening (`open_link`, `:401-468`):
  1. Base: the `vte.cwd` termprop (OSC 7 directory URI). With a base, the
     text is resolved with `g_uri_parse_relative (base, current_url,
     G_URI_FLAGS_NONE)`; without one, `g_uri_parse (current_url,
     G_URI_FLAGS_NONE)` (`:404-418`). There is no scheme fix-up: `www.x.org`
     and `a@b.org` become `file:///<cwd>/www.x.org` or fail (item 2).
  2. Parse error: toast "Couldn't Open Link" (`C_("toast-message", ...)`,
     `:39`) with the details message “The link “<a href="%s">%s</a>” is
     malformed.” printed with `uri_str` still NULL (`:420-435`; item 3).
  3. A `file` URI whose host is non-empty, not `localhost` and not
     `g_get_host_name ()` (`kgx_uri_is_non_local_file`,
     `src/kgx-utils.h:333-340`) is refused: “The link ... points to a
     location on a different device.\n\nThis device is “%s” and the location
     is on “%s”.” (`:439-458`).
  4. Otherwise `kgx_despatcher_open` (`:460-467`):
     `g_app_info_launch_default_for_uri_async` with the display's launch
     context; on `G_IO_ERROR_NOT_MOUNTED` it mounts the enclosing volume
     with a `GtkMountOperation` and retries once
     (`src/kgx-despatcher.c` `did_launch`, `did_mount`).
  5. Errors (`did_open`, `:341-389`): `G_IO_ERROR_NOT_SUPPORTED` gives
     “The link “...” uses the protocol “%s”, for which no apps are
     installed.”; anything else “An unexpected error occurred whilst opening
     the link “...”. Please include the following information if you report
     the error.” with `URI: %s` and system info. All these bodies are Pango
     markup built with unescaped URIs (item 4).

### 2.3 Mouse, context menu and clipboard actions

- Click gesture on any button (`src/kgx-terminal.ui:133-139`,
  `pressed`, `src/kgx-terminal.c:780-809`): more than one press -> denied;
  a link under the pointer, primary or middle button, Ctrl held -> open the
  link and claim the sequence; otherwise denied (VTE handles the click:
  selection, middle-click PRIMARY paste).
- Ctrl+scroll (capture phase, vertical and discrete, `:140-147`;
  `scroll`, `:812-827`): `dy > 0` zooms out, `dy < 0` zooms in, through the
  `zoom` signal that the window turns into `app.zoom-in`/`app.zoom-out`
  (`src/kgx-window.c:263-283`).
- VTE's own `increase-font-size`/`decrease-font-size` class handlers are
  overridden to emit the same `zoom` signal (`:714-725`, `:845-846`).
- Context menu (`src/kgx-terminal.ui:4-47`), five sections; items with
  `hidden-when=action-disabled` vanish when disabled:
  1. `_Open Link` (`term.open-link`), `Copy _Link Address`
     (`term.copy-link`), both enabled only when the menu opens over a link
     (`setup_context_menu`, `src/kgx-terminal.c:760-777`);
  2. `_Copy` (`term.copy`, enabled while VTE has a selection, `:706-711`),
     `_Paste` (`term.paste`, never hidden; enabled when the display
     clipboard's formats contain `G_TYPE_STRING`, `:937-950`), `_Select All`
     (`term.select-all`);
  3. `Leave _Fullscreen` (`win.unfullscreen`);
  4. `Show in _Files` (`term.show-in-files`, enabled while `vte.cwf` or
     `vte.cwd` is set, `:747-757`).
- `term.copy` copies `vte_terminal_get_text_selected (VTE_FORMAT_TEXT)` to
  the CLIPBOARD (`:487-494`). `term.copy-link` copies `current_url`
  (`:478-484`). `term.paste` reads CLIPBOARD text asynchronously and passes
  it to the paste check (`:497-538`); read errors give the toast “Couldn't
  Paste Text”. `term.select-all` is `vte_terminal_select_all`.
- PRIMARY selection is VTE's alone: selecting sets it, middle-click pastes
  it, and that paste bypasses kgx's paste check (item 32).
- `term.show-in-files` (`:613-657`): with a `vte.cwf` (OSC 6 current file)
  URI, FileManager1 `ShowItems`; else with `vte.cwd`, `ShowFolders`
  (`src/kgx-despatcher.c` `make_call`). Failure toasts: “Couldn't Show
  File”, “Couldn't Open Folder”. No non-local check (item 21).

### 2.4 Titles and paths

- **Tab title**: `KgxTab:tab-title` is bound to the terminal's
  `window-title` (OSC 0/2; `src/kgx-tab.ui:10-14`). `--title` sets
  `tab-title` once at creation (`src/kgx-application.c:850-858`); the first
  title the program sets replaces it.
- **Tab page title** (the label on the tab): `kgx_text_or_fallback
  (tab-title, fallback_title (tab))` (`src/kgx-page-expression.ui:5-14`);
  the fallback is `_("Tab %i")` with the tab's id from a process-wide
  counter starting at 1 (`src/kgx-pages.c:505-514`,
  `src/kgx-tab.c:976-981`). `kgx_text_or_fallback` treats NULL and
  whitespace-only text as empty (`src/kgx-shared-closures.h:54-65`,
  `src/kgx-utils.h:308-323`).
- **Initial title and path**: when a tab is added, it inherits the window's
  current title and path as `initial-title`/`initial-path`
  (`src/kgx-pages.c:772`), cleared 200 ms later
  (`src/kgx-tab.c:389-397`), so the header does not flash while the new
  shell starts.
- **Window title**: `KgxPages:title` = `text_or_fallback (active tab's
  tab-title, its initial-title)` (`src/kgx-pages.ui:10-19`); the window
  title = `text_or_fallback (pages.title, _("Console"))`
  (`src/kgx-window.ui:49-54`), shown as the `AdwWindowTitle`'s title
  (`:140-141`).
- **Path**: `KgxTerminal:path` is a `GFile` for the `vte.cwf` URI (OSC 6
  current file) if set, else the `vte.cwd` URI (OSC 7)
  (`src/kgx-terminal.c:204-241`), re-notified on both termprops
  (`src/kgx-terminal.ui:100-101`). `KgxTab:tab-path` binds it
  (`src/kgx-tab.ui:15-19`); `KgxPages:path` = active tab-path or its
  initial-path (`src/kgx-pages.ui:20-29`).
- **OSC 7 host**: never read for display or for new tabs. `g_file_new_for_uri`
  on `file://otherhost/p` yields the local path `/p`, so a remote shell
  that emits OSC 7 shows its remote path as if local, and new tabs start in
  the local directory of that name if it exists (item 20). The host is only
  checked for opening links (2.2 step 3). "Remote" status never comes from
  OSC 7 (section 2.6).
- **Subtitle** (`kgx_file_as_subtitle`, `src/kgx-file-closures.h:26-85`):
  NULL without a file or a local path, or when the raw path equals the
  window title; the URI when the path is not valid in the filename
  encoding; the UTF-8 path when it does not start with `g_get_home_dir ()`
  (a string prefix test) or `g_file_get_relative_path` fails; `~` when it
  is the home directory; else `~/` plus `g_filename_display_name` of the
  relative path; NULL again when the result equals the window title.
  Bound at `src/kgx-window.ui:134-139`.
- **Tab tooltip**: `kgx_file_as_display_or_uri (terminal.path)`: the UTF-8
  path, or the URI if there is no path or it is not valid in the filename
  encoding (`src/kgx-file-closures.h:110-135`, `src/kgx-simple-tab.ui:6-10`).
- **Tab keyword** (overview search): `kgx_file_as_display (tab-path)`,
  `g_filename_display_name` of the path (`:88-107`,
  `src/kgx-page-expression.ui:37-43`).
- **New tab and new window working directory**: `win.new-tab` and
  `win.new-window` use `KgxPages:path` (`src/kgx-window.c:438-475`,
  `:703-716`), which is the OSC 6 file when set (item 19). `app.new-tab`
  does the same for the active window; `app.new-window` uses none
  (`src/kgx-application.c:580-608`). Without a directory the spawn uses
  `g_get_home_dir ()` (`src/kgx-depot.c:327-328`).

### 2.5 Exit of the child

- The child is watched with `g_child_watch_add_full (G_PRIORITY_HIGH_IDLE,
  pid, ...)` (`src/kgx-train.c:244-267`), emitting `pid-died` with the raw
  wait status (`:226-241`).
- `pid_died` (`src/kgx-tab.c:875-900`): if `g_spawn_check_wait_status`
  fails (non-zero exit or signal), message `_("<b>Read Only</b> — Command
  exited with code %i")` with the **raw wait status** (exit 1 shows 256;
  item 6), type ERROR; else `_("<b>Read Only</b> — Command exited")`, type
  INFO. Both pass `success = TRUE`.
- Spawn failure (`src/kgx-simple-tab.c:149-186`): `_("<b>Failed to
  start</b> — %s")` with `error->message`, type ERROR, `success = FALSE`.
- `died` default handler (`src/kgx-tab.c:523-546`): the message is set as
  markup on a wrapping label in a bottom `GtkRevealer` (slide-up), class
  `error` on the revealer for ERROR; the tab's cancellable is cancelled.
- Closing (`src/kgx-pages.c:314-334`): a tab closes itself when
  `close-on-quit && success`. `close-on-quit` is `argv == NULL`
  (`src/kgx-application.c:857`): plain shell tabs close on any exit (also
  a crash); tabs started with a command stay, read-only, with the banner.
  The last tab closing closes the window unless the tab overview is open
  (`src/kgx-pages.c:382-384`, `src/kgx-window.c:311-321`).

### 2.6 Status: privileged, remote, playbox

The status of a tab is upstream's `KgxStatus`, a set of flags
(`src/kgx-train.h:37-42`):

| Flag | Bit value | Meaning |
|---|---|---|
| none | 0 | nothing to show: the shell alone, or programs of none of the kinds below |
| remote | 1 | a process connects to another machine (the remote rule below) |
| privileged | 2 | a process runs with root's rights, effective user 0 |
| playbox | 4 | a process entered a container, `toolbox` or `distrobox` (the playbox rule below) |

The values are bits that can be joined into one status, though upstream
does not always join them (Aggregation below); the port's model keeps the
same values (`Status::REMOTE`, `PRIVILEGED`, `CONTAINER`) for what the
host-spawn service sends.

The doc comment (`:28-36`) says PRIVILEGED is "running as someone other
than the current user" and omits PLAYBOX; the code means euid 0.

- **Polling** (`src/kgx-watcher.c`): one watcher per application. Each
  shell pid is registered after spawn (`kgx-depot.c:235`,
  `kgx-watcher.c:290-309`). A timeout of `G_PRIORITY_DEFAULT_IDLE` runs
  every **500 ms** while some Console window is active and every **2000
  ms** while none is (`:187-209`); "in background" is "no window active"
  (`src/kgx-application.c:94-97`, `:398-442`, bound at `:733-735`).
- Each tick (`watch`, `:160-184`) lists **every process on the system**
  (`kgx_process_get_list`, `src/kgx-process.c:245-268`, through
  `glibtop_get_proclist (GLIBTOP_KERN_PROC_ALL)`), and for each process
  whose **parent** is a registered shell (direct children only), pushes it
  to that shell's train (`:90-129`); children no longer listed are popped
  (`:138-184`).
- Per process: parent pid and **euid** from `glibtop_get_proc_uid`, argv
  from `glibtop_get_proc_argv` (`src/pids/kgx-gtop.c:29-55`); libgtop
  errors are not checked.
- **Privileged**: `euid == 0` (`src/kgx-process.c:128-134`). `sudo`, `su`,
  `pkexec`, `doas` qualify as setuid-root clients; `run0` (not setuid) does
  not; a shell of another non-root user does not.
- **Remote** (`src/kgx-remote.h:28-50`): decided on the basename of
  `argv[0]`. `ssh`, `telnet`, `mosh-client`, `mosh` and `et` are remote
  whatever their arguments; `waypipe` is remote only where a later
  argument is exactly `ssh` or `telnet` (`waypipe -c lz4 ssh host`, not
  `waypipe server`). Any other program is not, nor `ssh` as an argument of
  another program (`bash ssh`), nor `sshd`.
- **Playbox** (`src/kgx-playbox.h:28-56`): `toolbox` with `argv[1] ==
  "enter"`; or any program whose `basename (argv[1]) == "distrobox"` and
  `argv[2] == "enter"` (distrobox is a script run as `sh distrobox enter`).
- **Aggregation** (`src/kgx-train.c:399-508`): one hash table each for
  remote, playbox, root and children. `push_child` sets the status to the
  flags of **the pushed process alone** (`:421-447`), so with two direct
  children the last one pushed in a tick wins (item 8); `pop_child`
  rebuilds the status from the non-empty tables (`:482-508`).
- **Tab**: `tab-status` binds the train's status (`src/kgx-tab.ui:5-9`);
  CSS classes `remote` and `root` on the tab widget (`src/kgx-tab.c:272-297`;
  unused by `style.css`).
- **Tab icon** (`src/kgx-icon-closures.h:30-44`): remote ->
  `status-remote-symbolic`, else playbox -> `status-playbox-symbolic`,
  else privileged -> `status-privileged-symbolic`, else none (the view's
  default icon `status-regular-symbolic`, `src/kgx-pages.ui:112-114`).
- **Window**: from the active tab's status (`src/kgx-pages.ui:30-34`), the
  window gets the classes `playbox`, `remote`, `root`
  (`src/kgx-window.c:324-350`; names `src/kgx-window.h:27-30`). In
  `style.css` the later rule wins: playbox (blue) over remote (purple) over
  root (red) (`src/style.css:32-45`).
- **Ringing**: the bell class is `bell` (`src/kgx-window.h:30`,
  `src/kgx-window.c:353-364`), section 2.7.
- **"Command completed" notification** (`src/kgx-tab.c:903-943`): when a
  direct child disappears while the tab is not active (`is-active` = the
  selected tab of the active window, `src/kgx-pages.c:172-211`), a
  `GNotification` titled `_("Command completed")`, body the process title
  (`title, subtitle` when the title was truncated), default action
  `app.focus-page` with the tab id, id `command-completed-<id>`; if the tab
  is not mapped it also gets `needs-attention`. The notification is
  withdrawn when the tab becomes active (`:437-446`) or is disposed
  (`:149-153`).
- **Process title** (`src/kgx-process.c:182-206`): argv joined with a space
  after **every** element (trailing space, item 7) up to 100 bytes
  (`MAX_TITLE_LENGTH`, `:41`); when longer, title `_("Process %d")` and
  subtitle the truncated command ending in `…`
  (`kgx_str_constrained_append`, `src/kgx-utils.h:257-278`).

### 2.7 Bell

- Audible: VTE's `audible-bell` bound to the setting
  (`src/kgx-terminal.ui:70-74`).
- On VTE's `bell` signal (`src/kgx-tab.c:965-970`, `:1066-1080`): a tab
  that is neither active nor already flagged gets `needs-attention`
  (the tab bar's attention indicator, `src/kgx-page-expression.ui:20-24`);
  then the `bell` signal's default handler (`:566-585`), when
  `visual-bell` is on, sets `ringing` for **500 ms**.
- While ringing: the tab's indicator icon is `bell-outline-symbolic`
  (`src/kgx-icon-closures.h:47-57`, `src/kgx-page-expression.ui:44-50`);
  for the active tab the window gets class `bell`, which runs
  `animation: bell 0.5s ease-out` on the header (`src/style.css:61-63`),
  whose keyframes `bell` set, at the animation's midpoint (50 %), the
  header's background to the colour made in OKLCH from `--accent-orange`
  with the lightness, chroma and hue the custom property
  `--headerbar-bell-oklch` gives: `1 c h` light (lightness 1, the orange's
  own chroma and hue) and `0.42 calc(c * 0.6) h` dark (lightness 0.42,
  six tenths of its chroma, its hue) (`:4`, `:12`).

### 2.8 Paste safety

`kgx_terminal_accept_paste` (`src/kgx-terminal.c:1028-1055`) is the path
for `term.paste` and for drops (not for VTE's middle-click PRIMARY paste):

| The text, its leading white space removed for the test only | What happens |
|---|---|
| is empty (the text was empty or white space alone) | nothing is pasted, and nothing is asked |
| contains `sudo` and a line feed | the alert below opens |
| anything else | the original text is pasted as it is, leading white space included |

- It warns when the text, leading whitespace removed, contains the
  case-sensitive substring `sudo` **anywhere** (also `pseudo`) **and** a
  line feed anywhere. Not: `SUDO`, `doas`, `su -c`, `pkexec`, `run0`; not a
  single-line `sudo ...`; not other dangerous multi-line pastes. Bracketed
  paste mode is not considered. (Item 43, D.)
- The alert (`src/kgx-paste-dialog.c:123-143`): heading `_("You are pasting
  a command that runs as an administrator")`, body `_("Make sure you know
  what the command does:\n%s")` with the text cut at 8000 bytes plus `…`
  (`:70-77`; `kgx_str_constrained_dup`, `src/kgx-utils.h:290-305`),
  responses `cancel` `_("_Cancel")` (the close response) and `paste`
  `_("_Paste")` (destructive), CSS class `numeric`. `paste` pastes the
  **original** text (`src/kgx-terminal.c:992-1025`); cancel and
  cancellation do nothing.
- `vte_terminal_paste_text` applies VTE's bracketed-paste wrapping and its
  own filtering (VTE behaviour, to verify for 0.80).

### 2.9 Drag and drop

`src/kgx-drop-target.c`, mounted on each tab (`src/kgx-tab.c:1012`) and,
for drops on a tab in the tab bar or overview, through
`adw_tab_bar_setup_extra_drop_target` / `adw_tab_overview_setup_extra_drop_target`
with `GDK_TYPE_FILE_LIST` and `G_TYPE_STRING`, copy action
(`src/kgx-window.c:676-685`, `:367-376`).

- Accepted MIME types in order (`:31-35`, `:464-481`):
  `application/vnd.portal.filetransfer`, `application/vnd.portal.files`,
  `text/uri-list`, `text/plain;charset=utf-8`; action COPY; read at
  `G_PRIORITY_HIGH_IDLE`.
- Portal types: read as `GDK_TYPE_FILE_LIST`; on `G_IO_ERROR_NOT_FOUND`
  (a directory through the portal) or `G_DBUS_ERROR_ACCESS_DENIED`, fall
  back to `text/uri-list` (`:312-350`).
- `text/uri-list`: read line by line with CR LF line ends (`:264-266`);
  lines starting with `#` are skipped (`:219-224`); each line becomes
  `g_file_new_for_uri (line)`.
- Quoting (`add_file`, `:160-178`): a file **with a local path** is added
  as `g_shell_quote (path)`, which wraps the path in single quotes and
  writes each `'` as `'\''`; a file **without** a local path is added as
  the raw line (or `g_file_get_uri`) **unquoted** (item 12).
- Joining (`emit_list`, `:145-157`): items joined with one space, plus a
  trailing space ("Facilitate consecutive list drops"). Example:
  `/home/n/My File` and `/tmp/a'b` give `'/home/n/My File' '/tmp/a'\''b' `.
- Plain text drops go as-is (`:353-384`).
- The result goes through the paste check (`src/kgx-tab.c:475-485`).
- While a drag is over the tab, `dropping` shows an overlay
  `.drop-highlight` (`src/kgx-pages.ui:76-94`, `src/style.css:161-172`).
- Errors: toast “Drop Failed” with “An unexpected error occurred whilst
  receiving a URI list drop / a file list drop / a text drop ...”
  (`:196-205`, `:333-341`, `:367-375`).

### 2.10 Zoom and font

- Scale bounds and default (`src/kgx-settings.h:54`, `:61`, `:68`):
  `KGX_FONT_SCALE_MIN 0.5`, `KGX_FONT_SCALE_MAX 4.0`,
  `KGX_FONT_SCALE_DEFAULT 1.0`. There is no level table: zoom in adds
  `0.1`, zoom out subtracts `0.1`, reset sets 1.0, each clamped
  (`src/kgx-settings.c:111-125`, `:604-628`). The value is the GSettings key
  `font-scale` (range 0.5-4.0), so zoom is **application-wide**, shared by
  all windows and tabs and remembered.
- Action state: `app.zoom-in` enabled while `scale < 4.0`, `app.zoom-out`
  while `scale > 0.5` (`src/kgx-settings.c:232-237`), `app.zoom-normal`
  while `|scale - 1.0| > 0.05` (`src/kgx-application.c:673-685`).
- The menu shows the scale as `"%i%%"` of `round (scale * 100)`
  (`src/kgx-shared-closures.h:112-117`).
- Font (`src/kgx-settings.ui.in:4-10`, `resolve_font`,
  `src/kgx-settings.c:285-296`): the custom font when `use-system-font` is
  false and a custom font is set; else the system monospace font from
  `org.gnome.desktop.interface monospace-font-name`
  (`src/kgx-system-info.c`, keys at `:26-27`). A stored custom font lacking
  both family and size is ignored with a warning (`decode_font`,
  `:498-525`). VTE gets `font-desc` and `font-scale`
  (`src/kgx-terminal.ui:55-64`).

### 2.11 Scrollback

`scrollback-lines` = `CLAMP (ignore_limit ? -1 : limit, -1, G_MAXINT)`
(`src/kgx-settings.c:276-282`); VTE treats -1 as unlimited. The GSettings
key `scrollback-lines` is bound to the property `scrollback-limit` on
purpose (`:569-572`). Any negative limit becomes unlimited (item 29).

### 2.12 Search pattern

`search_changed` (`src/kgx-tab.c:190-249`):

- Flags: `PCRE2_MULTILINE`, plus `PCRE2_CASELESS` when the text equals its
  `g_utf8_strdown` (smart case: all-lowercase searches ignore case).
- Pattern: `g_regex_escape_string (search, -1)`, a literal search; no
  regex mode, no whole-word option.
- Narrowing rule: `narrowing_down = last_search contains search`
  (`g_strrstr`, i.e. the new text is a substring of the previous one, as
  after Backspace). If not, find previous **before** setting the regex,
  else **after**; then find next. This keeps the current hit while
  deleting characters (comment `:218-232`).
- Wrap-around is on (`src/kgx-terminal.c:964`).
- An empty text sets an empty pattern rather than clearing (item 14).

### 2.13 Command-line filtering

`kgx_filter_arguments` (`src/kgx-utils.c:66-147`) runs in
`local_command_line` before GOption parsing (`src/kgx-application.c:231-248`):

- `-e`: everything after it is the command; if exactly one word follows,
  it goes through `process_single_arg`.
- `--`: everything after it is the command, never through `/bin/sh`.
- `--command=VALUE` (prefix match on `--command`): `process_single_arg
  (VALUE)`; the last one wins; `--command` with nothing after `=` gives
  `_("Missing argument for --command")` (also when the value is the next
  argument, item 16); `--commandX` passes through unchanged.
- `--command` together with `-e`/`--` words: `_("Cannot use both --command
  and positional parameters")`, exit 1.
- `process_single_arg` (`:33-63`): a word containing `/` runs directly if
  executable; else a word found in `PATH` runs directly (resolved path);
  else `["/bin/sh", "-c", word]`.
- The extracted argv returns to `handle_local_options` as the bytestring
  array option `extracted-argv` (`src/kgx-application.c:385-392`).

Upstream's own table of cases (`tests/test-utils.c`, 19 rows) is the
behaviour contract, e.g.:

| argv | filtered | command |
|---|---|---|
| `kgx -- ls -al /` | `kgx` | `ls -al /` |
| `kgx -e ls -al /` | `kgx` | `ls -al /` |
| `kgx --command=ls -al /` | `kgx` | `/bin/sh -c "ls -al /"` |
| `kgx -e "ls -al /"` | `kgx` | `/bin/sh -c "ls -al /"` |
| `kgx -T "Directory listing" -e vim /` | `kgx -T "Directory listing"` | `vim /` |
| `kgx -e true` | `kgx` | `/usr/bin/true` (resolved) |
| `kgx -- true` | `kgx` | `true` |
| `kgx --command=foo --command=bar` | `kgx` | `/bin/sh -c bar` |
| `kgx sl` | `kgx sl` | none |
| `kgx --commandbutnot` | `kgx --commandbutnot` | none |

The port's `filter` takes the rows above as its tests' rows until the own
application library takes the hand-over (uiapplication1). Its tree has
no filter: it reads the command as its operands (section 6.1), and its
model's tests read the rows above so: `kgx sl`
runs `sl`, `--commandbutnot` is refused as an option the tree does not
take, and a row with `-e` is refused. Upstream's `-e` rows no longer hold
for the port: `-e` is dropped (D1), the pre-filter leaves it among GLib's
words, and GLib refuses it ("Unknown option -e", status 1).

### 2.14 Spawning and environment

`kgx_depot_spawn` (`src/kgx-depot.c:302-377`):

- argv: the command, or the shell (`kgx_settings_get_shell`,
  `src/kgx-settings.c:635-667`): the `shell` key if non-empty; else
  `vte_get_user_shell ()` (the passwd entry's shell of `getuid ()`); else
  `/bin/sh` with a warning. argv[0] is the full path, no `-` prefix and no
  `-l`: the shell is **not** a login shell.
- Working directory: the given one, else `g_get_home_dir ()`.
- Environment: the given one (never given in 51.0) or `g_get_environ ()`
  of the primary instance (item 18), then set: `TERM_PROGRAM=kgx`,
  `TERM_PROGRAM_VERSION=51.0` (`PACKAGE_VERSION`), `TERM=xterm-256color`
  (`:343-351`), then the proxy variables (`:353`, section 9). VTE's
  `vte_pty_spawn_async` adds its own: `VTE_VERSION`,
  `COLORTERM=truecolor`, `PWD`, and removes `COLUMNS`/`LINES` (VTE
  behaviour, to verify in VTE 0.80 `src/pty.cc`).
- Flags `G_SPAWN_SEARCH_PATH | G_SPAWN_SEARCH_PATH_FROM_ENVP`, no timeout
  (`-1`), PTY `VTE_PTY_DEFAULT` (`src/kgx-simple-tab.c:218`).
- Child setup: unless `software-flow-control` is true (default false),
  `IXON | IXOFF` are cleared on the PTY so Ctrl+S/Ctrl+Q reach programs
  (`src/kgx-depot.c:170-197`, `:359-360`).
- The train's tag is the UTF-8 basename of argv[0], or `tab`
  (`:267-271`).
- No Flatpak host spawning in 51.0: the only Flatpak is the CI's devel
  manifest (`build-aux/flatpak/org.gnome.Console.Devel.json`); nothing in
  `src/` mentions `flatpak` or `HostCommand`.
- While a tab is starting it is "working": the application is marked busy,
  the tab page shows `loading`, and the placeholder shows a spinner after
  100 ms (`src/kgx-tab.c:1194-1232`, `src/kgx-page-expression.ui:25-29`,
  `src/kgx-empty.c:104-115`).

### 2.15 Liveries and palettes

A livery is a named pair of palettes, night and optional day
(`src/kgx-livery.c`). Settings key `livery` holds a UUID; `custom-liveries`
holds user liveries; an unknown UUID logs a warning and uses the default
(`src/kgx-settings.c:442-467`). There is **no UI** to pick a livery.

Resolution (`src/kgx-terminal.ui:75-99`, `src/kgx-livery.c:393-425`):
`is_day` = `resolve_theme (settings, style_manager.dark) == DAY` (AUTO ->
DAY or NIGHT by the environment's dark flag, HACKER -> NIGHT,
`src/kgx-settings.c:838-856`); day uses the day palette when present,
else night. When the window is not translucent the palette is made opaque
(background alpha 1.0).

Palette: foreground, background (alpha = 1 - transparency), 16 colours
(`src/kgx-palette.c:57-74`).

Built-in liveries (`src/kgx-livery-manager.c`; UUIDs `meson.build:66-68`):

**Console default** (`KGX_LIVERY_UUID_KGX = 9f1374fd-f199-429f-bae6-9cf1260f6e3e`,
no name, `:122-160`):

| index | colour | index | colour |
|---|---|---|---|
| 0 black | `#241f31` | 8 bright black | `#5e5c64` |
| 1 red | `#c01c28` | 9 bright red | `#ed333b` |
| 2 green | `#2ec27e` | 10 bright green | `#57e389` |
| 3 yellow | `#f5c211` | 11 bright yellow | `#f8e45c` |
| 4 blue | `#1e78e4` | 12 bright blue | `#51a1ff` |
| 5 magenta | `#9841bb` | 13 bright magenta | `#c061cb` |
| 6 cyan | `#0ab9dc` | 14 bright cyan | `#4fd2fd` |
| 7 white | `#c0bfbc` | 15 bright white | `#f6f5f4` |

- Night: foreground `{1.0, 1.0, 1.0}` = `#ffffff`, background
  `{0.11, 0.11, 0.12}` (about `#1c1c1f`), transparency `0.04` (alpha 0.96)
  (`:145-150`).
- Day: foreground `#000000`, background `#ffffff`, transparency `0.01`
  (alpha 0.99), **the same 16 night colours** ("TODO: Have some day
  colours", `:152-157`; item 27).

**Linux** (`131b4aac-399b-4ee4-a8e1-f22e5c3c7bdd`, `C_("livery-name",
"Linux")`, `:163-196`), night only, foreground `#ffffff`, background
`#000000`, transparency 0: `000000 aa0000 00aa00 aa5500 0000aa aa00aa
00aaaa aaaaaa 555555 ff5555 55ff55 ffff55 5555ff ff55ff 55ffff ffffff`.

**XTerm** (`54156855-4a0d-454a-9d5a-7d3e2c9f26f5`, `C_("livery-name",
"XTerm")`, `:199-234`), night only (its `day` stays NULL), foreground
`#ffffff`, background `#000000`, transparency 0: `000000 cd0000 00cd00
cdcd00 0000ee cd00cd 00cdcd e5e5e5 7f7f7f ff0000 00ff00 ffff00 5c5cff
ff00ff 00ffff ffffff`.

Custom liveries, GSettings `a{sv}` (`src/kgx-livery-manager.c:268-327`,
`src/kgx-livery.c` serialise/deserialise, `src/kgx-palette.c:98-188`):

```
{ '<uuid>': <{ 'uuid': <'<uuid>'>, 'name': <'<name>'>,
               'night': <PALETTE>, 'day': <PALETTE> }> }
PALETTE = { 'colours': <[(r, g, b), ...]>, 'foreground': <(r, g, b)>,
            'background': <(r, g, b)>, 'transparency': <d> }
```

Components are doubles 0..1 (clamped). A dictionary key that differs from
the inner `uuid` is skipped with a warning. Missing foreground/background
default to white and `{0.12, 0.12, 0.12}` with warnings.

An unused key-file format exists (`kgx_livery_import_from`/`export_to`,
`src/kgx-livery.c:240-390`, no caller in `src/`): group `[Livery]` with
`UUID`, `Name`; groups `[Night]`/`[Day]` with `Foreground`, `Background`
(6 hex digits, no `#`, `src/kgx-colour-utils.c:43-66`), `Transparency`,
`Colours` (string list). Export writes the foreground as background
(item 23).

Translucency: window `translucent` = `transparency` setting AND
`floating` (not fullscreen, maximised or tiled; `src/kgx-window.ui:55-62`,
`src/kgx-window.c:633-651`); the window gets class `translucent` (CSS
`background: transparent`, `src/style.css:28-30`).

## 3. Windows and dialogs

### 3.1 The window (`kgx-window.c/.ui`)

- `AdwApplicationWindow`, CSS class `terminal-window`
  (`src/kgx-window.ui:304-306`), minimum 360 x 294 (`:64-65`), class
  `devel` in devel builds (`src/kgx-window.c:672-674`); each window in its
  own `GtkWindowGroup` (`:689-690`).
- Content: `AdwTabOverview` (`enable-new-tab`, `create-tab` -> `win.new-tab`,
  inverted like the tab bar, title buttons hidden when fullscreen,
  `:67-77`) around `KgxFullscreenBox` (an `AdwToolbarView` that hides the
  bars after 300 ms in fullscreen unless the pointer is at the top or the
  focus is in the header, `src/kgx-fullscreen-box.c:31`, `:188-208`;
  autohide off while the main menu is open, `src/kgx-window.ui:82-83`).
- A `GtkStack` shows `KgxPages` or, with no tabs, `KgxEmpty` (the
  `org.gnome.Console-symbolic` logo, 128 px, after 80 ms, crossfade
  1000 ms; `src/kgx-empty.ui`, `src/kgx-empty.c:149-160`)
  (`src/kgx-window.ui:85-122`).
- Header bar (`:125-250`): start: toggle `win.find` (`edit-find-symbolic`,
  "Find in Terminal"); title widget `AdwWindowTitle` (title, path
  subtitle); end: "Leave Fullscreen" (`view-restore-symbolic`, visible only
  in fullscreen), the main menu (`open-menu-symbolic`, "Main Menu"), an
  `AdwTabButton` (`win.show-tabs`, hidden by default), "New Tab"
  (`tab-new-symbolic`, `win.new-tab`).
- `AdwTabBar` below the header (`:252-266`); `inverted` when the
  decoration layout has more `close` buttons on the left than on the right
  (`src/kgx-shared-closures.h:140-167`).
- Breakpoint `max-width: 400px` (`:294-303`): tab button visible, new tab
  button and tab bar hidden; `win.show-tabs-desktop` disabled; leaving the
  breakpoint closes the overview if there are tabs
  (`src/kgx-window.c:390-411`).
- Main menu (`:4-47`): theme switcher (custom row); zoom row (custom:
  `app.zoom-out` "Shrink Text", the percentage button `app.zoom-normal`
  "Reset Size", `app.zoom-in` "Enlarge Text"); `_New Window`; `_Show All
  Tabs` (`win.show-tabs-desktop`, hidden when disabled), `_Fullscreen`
  (hidden in fullscreen); `_Preferences`, `_Keyboard Shortcuts`
  (`app.shortcuts`), `_About Console` (`win.about`).
- Overview secondary menu (`:270-291`): `_New Window`, `_Fullscreen`,
  `Leave _Fullscreen`.
- Close request (`src/kgx-window.c:199-240`): with `always-stop-train`,
  close at once; else collect the direct children of every tab's shell;
  none (or confirmed before) -> store the size if this window is active and
  not in adaptive preview, and close; else the Close Window dialog.
- Size memory (`src/kgx-application.c:860-892`,
  `src/kgx-settings.c:695-746`): with `restore-window-size`, a new window
  takes the active window's default size, or with none open the stored
  `last-window-size`, `last-window-maximised`, `last-window-fullscreen`.
  Turning the key off resets the three keys (`:485-495`).
- Tear-off/detach: a new window with the same default size and settings
  (`src/kgx-window.c:286-308`).
- Theme invalidates tab thumbnails on theme, dark and high-contrast
  changes (`src/kgx-pages.c:707-742`).

### 3.2 Tabs (`kgx-pages.c/.ui`, `kgx-page-expression.ui`, `kgx-tab.c/.ui`)

- `AdwTabView` with `menu-model` `tab-menu` (`src/kgx-pages.ui:98-111`):
  `_Detach Tab` (`tab.detach`), `_Close` (`tab.close`); the menu's page is
  remembered for the actions (`src/kgx-pages.c:494-502`, `:900-941`).
- Tab page bindings (`src/kgx-page-expression.ui`): title (2.4), tooltip,
  `needs-attention`, `loading` (working), `icon` (status), `keyword`
  (path), `indicator-icon` (ringing).
- AdwTabView shortcuts kept except Ctrl+Home, Ctrl+End, Shift+Ctrl+Home,
  Shift+Ctrl+End, which go to the terminal (`src/kgx-pages.c:748-752`).
  Kept: Ctrl+Tab, Shift+Ctrl+Tab, Ctrl+Page Up/Down, Shift+Ctrl+Page
  Up/Down (move), Alt+1..9, Alt+0 (libadwaita's set).
- Close a tab (`close-page`, `src/kgx-pages.c:450-491`): with
  `always-stop-train` or no direct children, close; else the Close Tab
  dialog, cancelled (and the close accepted) if the tab dies meanwhile
  (`:420-447`).
- Size overlay (`:266-311`): when the active tab's rows or columns change
  and the window is not maximised, a bottom-right `floating-bar numeric`
  label `"%i × %i"` (columns x rows) for 1200 ms, accessible label
  `_("%i by %i")`, announcement `_("%i columns %i rows")` at medium
  priority (`src/kgx-pages.ui:53-75`).
- Search mode is per tab, bound window <-> pages <-> active tab
  (`src/kgx-pages.c:744-746`, `src/kgx-window.ui:102-103`).
- Error toasts: each tab has an `AdwToastOverlay`; errors from the
  terminal and drops show a toast with a `_Details` button
  (`C_("toast-button", "_Details")`) opening the error details dialog
  (`src/kgx-tab.c:588-614`).

### 3.3 The terminal widget (`kgx-terminal.c/.ui`)

VTE properties set (`src/kgx-terminal.ui:48-102`, `src/kgx-terminal.c:953-989`):
`allow-hyperlink` true, `enable-fallback-scrolling` false, `has-tooltip`
true, `scroll-unit-is-pixels` true, `context-menu-model`, `enable-a11y`
true, `mouse-autohide` true, search wrap-around true; bound: `font-desc`,
`font-scale`, `scrollback-lines`, `audible-bell`, palette. Everything else
is VTE's default (cursor shape and blink, bold handling, word characters).
CSS: `padding-left/right: 6px` (`src/style.css:65-68`); the scrolled window
never scrolls horizontally (`src/kgx-simple-tab.ui:12-19`).

### 3.4 Search bar (`kgx-tab.ui:29-89`)

`GtkSearchBar` (class `view`) in the tab's toolbar view, an `AdwClamp` of
500 px with a `GtkSearchEntry` (placeholder "Find text"), Previous Match
(`go-up-symbolic`) and Next Match (`go-down-symbolic`). Return -> next,
Shift+Return -> previous (capture-phase shortcuts, `:48-63`); the entry's
own Ctrl+G / Shift+Ctrl+G do the same (GTK default bindings). Closing the
bar returns focus to the terminal (`src/kgx-tab.c:177-187`). No
key-capture widget: typing in the terminal does not open it.

### 3.5 Close dialog (`kgx-close-dialog.c`)

`AdwAlertDialog`, close response `cancel` (`:183-212`):

- Window: heading `_("Close Window?")`, body (ngettext) "A command is still
  running, closing this window will kill it and may lead to unexpected
  outcomes" / "Some commands are still running, closing this window will
  kill them and may lead to unexpected outcomes" (`:71-79`).
- Tab: `_("Close Tab?")`, same wording with "tab" (`:80-89`).
- Extra child: a `boxed-list process-list` `GtkListBox`, accessible label
  `_("Process list")`, one `AdwActionRow` per direct child with the
  process title and subtitle (2.6), title in monospace
  (`src/style.css:95-101`) (`:93-118`, `:186-195`).
- Responses `_("_Cancel")`, `_("C_lose")` (destructive).

### 3.6 Paste dialog

Section 2.8.

### 3.7 Preferences (`preferences/kgx-preferences-window.ui`, `.c`)

`AdwPreferencesDialog`, one page "General" (`:7`):

- Group "Font" (`:10`): switch "Use _System Default" (`use-system-font`);
  action row "Custom _Font" (`prefs.select-font`, enabled only while
  `use-system-font` is off, `.c:205-240`) showing the font name in that
  font, or `_("No Font Set")` (`.c:121-130`).
- Group "Behavior" (`:61`): switch "_Unlimited Scrollback"
  (`ignore-scrollback-limit`); spin row "_Scrollback Lines"
  (`scrollback-limit`, 0..800000, step and page 1000, insensitive while
  unlimited, `:69-84`).
- Group "Terminal Bell", description "Control how alerts are indicated"
  (`:90-91`): "Play _Sound" (`audible-bell`), "_Visual Effects"
  (`visual-bell`).
- Not in the dialog: `transparency`, `livery`, `restore-window-size`,
  `software-flow-control`, `always-stop-train`, `shell` (GSettings or the
  command line only; item 59).

Font picker (`preferences/kgx-font-picker.c/.ui`), an `AdwNavigationPage`
"Terminal Font" pushed as a subpage: `_Cancel` / `_Select`
(suggested), a search entry "Font Name" filtering family names, a list of
**monospace families only** (`GtkBoolFilter` on `is-monospace`, `.ui:88-92`),
a preview entry with `pango_language_get_sample_string`, a size spin
1..1000 (default 10 when no font, `.c:175-181`). The result is family and
size only (`build_description`); `_Select` sets `custom-font` and pops the
page (`kgx-preferences-window.c:133-140`).

### 3.8 Theme switcher (dropped)

Three round check buttons in the main menu: "Follow System Style" (visible
only when the style manager reports system colour-scheme support), "Light
Style", "Dark Style" (`src/kgx-theme-switcher.ui`), bound to `theme`
(`src/kgx-window.c:663-665`). `theme` drives the whole app's colour scheme:
auto -> `PREFER_LIGHT`, day -> `FORCE_LIGHT`, night and hacker ->
`FORCE_DARK` (`src/kgx-application.c:126-147`, `:160-164`); default
`night`, so upstream forces dark by default.

### 3.9 Error details ("spad")

`AdwDialog` "Error Details" with "Error Message" (markup body, copy button
"Copy Error Message", icon flips to `emblem-ok-symbolic`), an optional
details text with system information (`KGX_SPAD_SHOW_SYS_INFO`) and
"Report _Issue" (`KGX_SPAD_SHOW_REPORT`) opening the issue URL
(`src/kgx-spad.c`, `src/kgx-spad.ui:4-104`, flags `src/kgx-spad.h:26-29`).
Its body uses markup (`src/kgx-spad.c:367`).

### 3.10 About

`adw_show_about_dialog` with name `_("Console")`, developer `_("The GNOME
Project")`, issue and website URLs, version, `_("© %s Zander Brown")`,
debug info (KGX, Adw, Vte with features, Gtk with display/surface/renderer
types, GLib, OS, a few environment variables), filename `kgx-info.txt`,
GPL-3.0 (`src/kgx-about.c:152-180`, `:213-292`). The kit's About replaces
it with atomos's credits (rules).

### 3.11 CSS (`src/style.css`)

The header tints rest on four custom properties, set at the top of the
file and again, for the dark style, in its
`@media (prefers-color-scheme: dark)` block (`:8-14`). Each OKLCH triple is
lightness, chroma and hue relative to an accent colour, `c` and `h` being
that accent's own chroma and hue:

| Custom property | Light | Dark | Used for |
|---|---|---|---|
| `--headerbar-bg-oklch` | `0.95 calc(c * 0.3) h` | `0.32 calc(c * 0.32) h` | the tinted header's background |
| `--headerbar-backdrop-oklch` | `0.9 calc(c * 0.25) h` | `0.27 calc(c * 0.27) h` | the tinted header's background in a backdrop (unfocused) window |
| `--headerbar-bell-oklch` | `1 c h` | `0.42 calc(c * 0.6) h` | the bell's flash from `--accent-orange` (2.7) |
| `--system-accent` | the accent background colour, `--accent-bg-color` | the same (not set again) | the accent as the system gives it |

| Rule on the window's classes | Accent |
|---|---|
| `.terminal-window.root` | `--accent-red` |
| `.terminal-window.remote` | `--accent-purple` |
| `.terminal-window.playbox` | `--accent-blue` |

Each rule sets two custom properties, made in OKLCH from its accent:
`--headerbar-bg-color` with `--headerbar-bg-oklch`, the header's
background, and `--headerbar-backdrop-color` with
`--headerbar-backdrop-oklch`, its background in a backdrop window; where
several classes hold, the later rule wins (2.6).

(`:1-45`; the three rules differ only in the accent.) In the tinted
header the accent is `color-mix(in srgb, currentColor 75%, transparent)`
and popovers get the system accent back (`:47-59`). libadwaita's palette
values (1.6, not in this tree): `--accent-red` `#e62d42`, `--accent-purple`
`#9141ac`, `--accent-blue` `#3584e4`, `--accent-orange` `#ed5b00` (to
confirm against the libadwaita 1.7 stylesheet).

Others: `kgx-tab .top-bar` (search bar) uses view colours (`:22-26`);
`.floating-bar` padding 3px 8px, margin 4px, radius 8px, 0.7 opacity in
backdrop (`:70-82`); `kgx-empty` dim foreground (`:84-87`); `.exit-info`
`padding: 6px; border-top: 2px solid var(--accent-bg-color); background:
oklch(from var(--accent-bg-color) l calc(c * 2) h / 20%)` (`:89-93`);
`.drop-highlight` radius 8px, `color-mix(in srgb, var(--accent-bg-color)
35%, transparent)`, margin 24px (`:167-172`); theme switcher rules
(`:103-151`, dropped); `.font-picker` margins (`:153-159`); error dialog
(`:174-181`).

## 4. Settings

Schema `org.gnome.Console` at `/org/gnome/Console/`, gettext domain `kgx`
(`data/org.gnome.Console.gschema.xml.in`). Only `always-stop-train` has a
summary; no key has a description (item 31).

| Key | Type | Default | Range | Summary | Lines | Use |
|---|---|---|---|---|---|---|
| `theme` | enum `auto`=0 `night`=1 `day`=2 `hacker`=3 (deprecated = night) | `'night'` | | | 3-14 | colour scheme, day/night palette |
| `font-scale` | d | 1.0 | 0.5-4.0 | | 15-18 | zoom |
| `custom-font` | s | `""` | | | 19-21 | Pango font string |
| `use-system-font` | b | true | | | 22-24 | |
| `shell` | as | `[]` | | | 25-27 | overrides the passwd shell |
| `ignore-scrollback-limit` | b | false | | | 28-30 | unlimited scrollback |
| `scrollback-lines` | x | 10000 | none | | 31-33 | bound to property `scrollback-limit` |
| `last-window-size` | (ii) | (-1, -1) | | | 34-36 | |
| `last-window-maximised` | b | false | | | 37-39 | |
| `last-window-fullscreen` | b | false | | | 40-42 | |
| `restore-window-size` | b | true | | | 43-45 | |
| `audible-bell` | b | true | | | 46-48 | |
| `visual-bell` | b | true | | | 49-51 | |
| `software-flow-control` | b | false | | | 52-54 | XON/XOFF on the PTY |
| `transparency` | b | false | | | 55-57 | translucent background when floating |
| `livery` | s | `"9f1374fd-f199-429f-bae6-9cf1260f6e3e"` | | | 58-60 | palette UUID |
| `custom-liveries` | a{sv} | `{}` | | | 61-63 | 2.15 |
| `always-stop-train` | b | false | | "Bypass the ‘Close Tab?’ or ‘Close Window?’ dialogues" | 64-67 | no close confirmation |

Read from other schemas: `org.gnome.desktop.interface monospace-font-name`
(`src/kgx-system-info.c:26-27`); `org.gnome.system.proxy` and its
children (dropped with the proxy code).

## 5. Actions and keys

| Action | Keys (upstream) | Source | Does |
|---|---|---|---|
| `win.new-window` | Shift+Ctrl+N, New | `kgx-application.c:166-168`, `kgx-window.c:438-455` | new window in the current path |
| `win.new-tab` | Shift+Ctrl+T, Shift+New | `:169-171`, `kgx-window.c:458-475` | new tab in the current path |
| `win.close-tab` | Shift+Ctrl+W | `:172-174`, `kgx-window.c:414-423` | close the menu's or selected tab |
| `tab.close`, `tab.detach` | none (tab menu) | `kgx-window.c:590-591` | close, move to a new window |
| `term.copy` | Shift+Ctrl+C, Copy | `:175-177`, `kgx-terminal.ui:107-124` | copy selection |
| `term.paste` | Shift+Ctrl+V, Paste | `:178-180`, `kgx-terminal.ui:113-129` | paste with the check |
| `term.open-link`, `term.copy-link`, `term.select-all`, `term.show-in-files` | none | `kgx-terminal.c:910-933` | context menu |
| `win.find` | Shift+Ctrl+F, Find | `:181-183`, property action on `search-mode-enabled`, `kgx-window.c:552-554` | toggle search |
| `app.zoom-in` | Ctrl+plus, ZoomIn; Ctrl+scroll up | `:184-186` | +0.1 |
| `app.zoom-out` | Ctrl+minus, ZoomOut; Ctrl+scroll down | `:187-189` | -0.1 |
| `app.zoom-normal` | Ctrl+0 | `:190-192` | 1.0 |
| `win.show-tabs` | Shift+Ctrl+O | `:193-195` | open the overview (narrow) |
| `win.show-tabs-desktop` | Shift+Ctrl+O | `:196-198` | open the overview (wide) |
| `win.fullscreen` | Shift+Ctrl+F11 | `:199-201` | |
| `win.unfullscreen` | Shift+Ctrl+F11 | `:202-204` | |
| `win.about` | none | `kgx-window.c:605-608` | About |
| `win.show-preferences-window` | none | `:617-620` | Preferences |
| `app.shortcuts` | libadwaita's (Ctrl+?) | libadwaita 1.8 | shortcuts dialog |
| `app.new-window`, `app.new-tab` | none (desktop actions) | `kgx-application.c:663-665` | |
| `app.focus-page` (u) | none (notification) | `:612-627` | focus a tab by id |
| `app.theme` | none | `:729-730` | property action on `theme` |
| `tab.show-spad` (a{sv}) | none (toast button) | `kgx-tab.c:832-835` | error details |
| `prefs.select-font`, `picker.select` | none | preferences | |
| tab switching | Ctrl+Page Up/Down, Ctrl+Tab, Shift+Ctrl+Tab, Alt+1..9, Alt+0 | AdwTabView | |
| move tab | Shift+Ctrl+Page Up/Down | AdwTabView | |
| search next/previous | Return, Shift+Return, Ctrl+G, Shift+Ctrl+G | `kgx-tab.ui:48-63` | in the entry |

The shortcuts dialog (`src/shortcuts-dialog.ui`) lists: Application: New
Window; Terminal: Find, Copy, Paste; Tabs: New Tab, Close Tab, Show All
Tabs, Next Tab (`<Primary>Page_Down <Primary>Tab`), Previous Tab
(`<Primary>Page_Up <Shift><Primary>Tab`), Move Tab Left/Right (direction-
dependent Shift+Ctrl+Page Up/Down), Switch to Tab 1–9 (`<Alt>1...9`),
Switch to Tab 10 (`<Alt>0`); Window: Fullscreen. Zoom, search navigation
and Preferences are missing (item 39). Plain F11 is not bound (item 38).

Desktop file actions: `new-window` (`kgx`), `new-tab` (`kgx --tab`)
(`data/org.gnome.Console.desktop.in.in:14-28`); `DBusActivatable=true`.

## 6. Command line

Application flags: `HANDLES_COMMAND_LINE | HANDLES_OPEN |
SEND_ENVIRONMENT | CAN_OVERRIDE_APP_ID`, `register-session` true
(`src/main.c:31-50`). Summary `_("KGX %s — Terminal Emulator")`, parameter
string `_("[-e|-- COMMAND [ARGUMENT...]]")`, description the homepage URL
(`src/kgx-application.c:693-702`).

Options (`src/kgx-application.c:475-577`):

| Option | Arg | Description (msgid) | Handled | Behaviour |
|---|---|---|---|---|
| `--version` | none | (none) | local, `:361-365` | prints `_("# KGX %s using VTE %u.%u.%u %s\n")` |
| `--about` | none | (none) | local, `:367-371` | centred ASCII logo, "KGX", version, "Terminal Emulator", copyright, "GPL 3.0 or later" |
| `--tab` | none | (none) | primary, `:293-295` | use the active window |
| `-e`, `--command` | filename | "Execute the argument to this option inside the terminal" / "COMMAND" | pre-filter (2.13) | |
| `--working-directory` | filename | "Set the working directory" / "DIRNAME" | primary, `:318-325` | relative to the caller's cwd; default the caller's cwd |
| `--wait` | none | "Wait until the child exits (TODO)" | nowhere | no-op |
| `-T`, `--title` | string | "Set the initial window title" / "TITLE" | primary, `:270`, `:328` | sets the tab title once |
| `--set-shell` | string array | "ADVANCED: Set the shell to launch" / "SHELL" | primary, `:275-279` | writes `shell`, exits 0 |
| `--set-scrollback` | int64 | "ADVANCED: Set the scrollback length" / "LINES" | primary, `:281-285` | writes `scrollback-lines`, exits 0 |
| positional (hidden) | filenames | | primary, `:297-313` | one tab per directory; the first in a new window unless `--tab`, the rest in that window |
| `--colour-table` (hidden) | none | | local, `:373-383` | prints the 16-colour SGR table |

- `--working-directory` with positional paths: `_("Cannot use both
  --working-directory and positional parameters")`, exit 1 (`:287-291`).
- `open` (D-Bus `Open` with files) opens one tab per file the same way
  (`:208-228`). `activate` presents the active window or opens one
  (`:105-123`).
- The caller's environment is not used (item 18).

### 6.1 The port's command line

The Console's command line is declared as its tree in the model
(`atomos_console_model::command_line::COMMAND_LINE`), in
`atomos-arguments`' model, GNU's `getopt_long` exactly (the owner,
2026-12-23, D-20261223-0659-4). It is what the program will read by
before GLib sees a word once the own application library takes the
hand-over to the first instance (brief 05-uiapplication1); until then
GLib reads the command line as before -- GOption's options, after
upstream's pre-filter (`command_line::filter`, section 2.13), handed to
the first instance by `HANDLES_COMMAND_LINE`. What follows is what the
tree says. `--help` is written from the tree, in English as every
atomos command line's (CLI-074), and a refusal is said in glibc's and
coreutils' words with the usage status 2.

Its usage line is `atomos-console [OPTION]... [COMMAND] [ARGUMENT]...`:

| Option or operand | Argument | Meaning |
|---|---|---|
| `--tab` | none | a tab in the window last used rather than a new window |
| `--working-directory` | `DIRECTORY`, a path | the directory the terminal starts in |
| `-T`, `--title` | `TITLE`, text | the terminal's initial title |
| `--command` | `LINE`, text | the command line run through `/bin/sh -c` |
| `COMMAND` | optional | the program run rather than the shell |
| `ARGUMENT` | any number | its words |
| `--help`, `--version` | none | the reader's own |

- **Order.** The root reads in POSIX's order (`Order::RequireOrder`), as
  GNU's programs that run a command read theirs (`env`, `nice`,
  `timeout`, `nohup`: getopt's leading `+`): the first operand ends the
  Console's options, so `atomos-console vim -R /etc/hosts` runs
  `vim -R /etc/hosts`; `--` ends them as well. The help's description
  says so.
- **The command.** The operands are a program and its words, run as they
  stand, as `env` runs them; never through the shell. A command line for
  the shell is `--command=LINE`, run as `/bin/sh -c LINE` (upstream's
  `SHELL`), the last one counting; its value is in its word or the next,
  as getopt reads a required argument (item 16 fixed). `--command` with a
  command's words is refused, upstream's "Cannot use both --command and
  positional parameters", as GNU's "extra operand" of the first word.
- **What a start asks** is a plain value of the model, an `Opening`
  (`command_line::launch`): in a tab of the window last used or a new
  window, the directory (a relative `--working-directory` resolved
  against the start's own current directory, as GIO's command line gives
  it today), the title, and the command, empty for the person's shell.
  It is to be handed to the Console's one instance as the parameter of
  an action of the app's, whose name the own application library gives
  (uiapplication1), so that a second start still opens
  in the first; `HANDLES_COMMAND_LINE` then goes, and `HANDLES_OPEN`
  stays for the folders a launcher hands over. A start without a word
  asks for a new window, as the command line does today (the bus's
  `Activate` alone shows the window open).
- **Changed, and why:**
  - the version is GNU's `--version` only: upstream's `-v` is refused, as
    in every program of atomos;
  - `-e` is refused as a letter the tree does not take ("invalid option
    -- 'e'"): "every word after it is the command" is a reading getopt
    has not, and the GNU way is `--` or the first operand; with it goes
    its rule that a single word holding the shell's syntax runs through
    `/bin/sh -c` (`-e "ls -al /"`), which is `--command` now. A departure
    from upstream, decided: D1 (section 12), and the run-time pre-filter
    and GOption's letter dropped it in the same change;
  - refusals end with 2, the usage status (CLI-050), rather than GLib's
    and upstream's 1, and are said in GNU's words with the pointer to
    `--help`; `--command` without its value is getopt's own refusal;
  - `--command=` with an empty value runs an empty line, which the shell
    takes; upstream refused it as missing;
  - a title, a command line and a command's word are read as UTF-8 and
    refused where they are none (the host's service takes them as
    strings; the old filter replaced such bytes); a directory is any
    bytes;
  - GLib's own options (`--gapplication-service`, `--help-all`) are not
    in the tree.

## 7. Tests

Upstream has 24 GLib test programs, run by meson with TAP, an in-memory
GSettings backend, `GIO_USE_VFS=local`, `G_DEBUG=gc-friendly,fatal-warnings`,
`GTK_A11Y=test` and a dummy child process (`tests/meson.build:1-87`).
Cases counted as registered test paths; table rows where a test iterates
over a table.

| File (lines) | Cases | Covers |
|---|---|---|
| test-colour-utils.c (80) | 3 | colour error quark, to/from string |
| test-depot.c (178) | 3 | depot new/destroy, properties, spawn |
| test-despatcher.c (45) | 1 | new/destroy |
| test-empty.c (257) | 4 | placeholder map/unmap, working spinner |
| test-file-closures.c (242) | 17 | subtitle (9: null, no path, equals title, non-UTF-8, non-UTF-8 in home, outside home, home prefix, is home, in home), display (4), display-or-URI (4) |
| test-icon-closures.c (85) | 2 | status icon (table 5 rows), ringing icon |
| test-livery.c (154) | 5 | type, new, round trip, set |
| test-locale.c (40) | 1 | locale init |
| test-pages.c (67) | 2 | new/destroy, initial state |
| test-palette.c (288) | 10 | type, new, transparency, opaque, colours, serialise, validate, deserialise, set |
| test-playbox.c (64) | table, 7 rows | toolbox/distrobox detection |
| test-proxy-info.c (418) | 9 | proxy modes (none, auto, http, http-auth, https, ftp, socks, mode change) |
| test-remote.c (67) | table, 10 rows | ssh, telnet, mosh-client, mosh, et, kgx, waypipe x4 |
| test-settings.c (811) | 22 paths + tables | font scale get/set/increase/decrease/reset, custom/system font, size, custom size, custom shell, theme resolution (8 rows), bells, livery, scrollback basic and resolution (12 rows), flow control, transparency, always-stop-train |
| test-shared-closures.c (292) | 12 paths + tables | text-or-fallback (6 rows), format-percentage (7), decoration layout (9), others |
| test-spad.c (233) | 7 | error dialog bundle and construction |
| test-spad-source.c (168) | 4 | throwing errors |
| test-system-info.c (109) | 2 | monospace font |
| test-tab.c (260) | 4 | new/destroy, working, bell, initial title |
| test-templated.c (417) | 6 | the templating mechanism |
| test-theme-switcher.c (72) | 2 | new/destroy, get/set |
| test-train.c (291) | 5 | new/destroy, init, properties, children, died |
| test-utils.c (689) | 13 paths + tables | property setters (5), argument filter (19 rows + both + missing), constrained append/dup (2 rows), non-empty (6), percentage (13), non-local file URI (6 rows) |
| test-window.c (589) | 13 | settings, search mode, floating, translucency, realize, breakpoints, add tab, ringing, status, working dir |

Not tested upstream: the link patterns and link resolution, the paste
check, drop quoting, search, the watcher's polling and aggregation over
time, the close and paste dialogs, the command line beyond the filter,
preferences, the font picker. `test-utils.c`'s percentage test does not
check the parsed value on success (`tests/test-utils.c:566-578`).

The port's tests take upstream's tables as rows (the command line's, remote,
playbox, subtitle, theme and scrollback resolution, non-local URIs) and
add: every link pattern against positive and negative rows (including the
`webcal`/`git` cases fixed by item 1), resolution and its fuzz target,
paste and drop property tests, the status aggregation as a model test,
and QEMU shell sessions (M22.24).

## 8. Translations

- Domain `kgx` (`GETTEXT_PACKAGE = bin_name`, `meson.build:59`; the
  schema's `gettext-domain="@BIN_NAME@"`), `kgx-devel` for devel builds.
  The port uses atomos's own domain with upstream's msgids and contexts.
- Contexts in use: `toast-message`, `toast-button`, `spad-message`,
  `livery-name`, `shortcut window`.
- 62 languages in `po/LINGUAS`: ab ar az be bg ca ca@valencia cs da de el
  en_GB eo es eu fa fi fr fur gl he hi hr hu ia id ie it ja ka kab kk ko
  kw lo lt lv mi nb ne nl nn oc pa pl pt pt_BR ro ru sk sl sr sr@latin sv
  th tr ug uk uz vi zh_CN zh_TW.
- No `.pot` ships. A template derived on 2026-12-21 with `xgettext` from
  `po/POTFILES.in` (C with `_`, `N_`, `C_`, `g_dngettext`; `.ui` as Glade;
  desktop; GSettings) plus the 4 metainfo messages taken from `de.po`
  (no metainfo ITS rules on this host) has **138 messages**, 2 of them
  plural.
- Completeness against that template (`msgmerge` then `msgfmt
  --statistics`): complete (138/138): az be bg ca ca@valencia cs da de el
  es eu fa fr gl he hu id ka kk ko kw lt nb ne nn oc pl pt pt_BR ro ru sl
  sr sv tr uk zh_CN (37 languages). One missing (137): en_GB it lo nl sk
  th ug zh_TW. Partial: eo 131 (+3 fuzzy), sr@latin 131 (+3 fuzzy), fi
  129, ja 122, ar fur hi lv pa vi 102 (+4 fuzzy), uz 101 (+4 fuzzy), ia
  100 (+3 fuzzy), kab 94 (+6 fuzzy), hr 60 (+19 fuzzy), ie 59 (+19 fuzzy),
  mi 42, ab 7.
- Messages that go with what is dropped: the theme switcher ("Follow
  System Style", "Light Style", "Dark Style"); `--wait` ("Wait until the
  child exits (TODO)"); `--set-shell`/`--set-scrollback` ("ADVANCED: Set
  the shell to launch", "SHELL", "ADVANCED: Set the scrollback length",
  "LINES") if item D-cli drops them; `--about` ("GPL 3.0 or later";
  "Terminal Emulator" stays for metainfo); the colour key-file parser
  ("Color string is wrong length"); FileManager1 error texts are replaced
  by the launcher's; the proxy code has no messages.

## 9. Dropped, and why

- **Proxy injection** (`src/kgx-proxy-info.c`, 297 lines; applied at
  `src/kgx-depot.c:353`): maps `org.gnome.system.proxy` in `manual` mode to
  `http_proxy`, `https_proxy`, `ftp_proxy`, `all_proxy` (socks) and
  `no_proxy` (from `ignore-hosts`), each also in upper case, as
  `http://[user:password@]host:port` (authentication only for HTTP);
  `auto` mode is ignored. Dropped (M22.24): atomos has no GNOME proxy
  schema in the terminal's path, and the shell's environment is the
  user's own; a proxy password in every child's environment is a leak.
- **libgtop** (`src/pids/`): process list, parent and euid, argv. Dropped
  (M22.24): the host-spawn service reads `/proc` of the session it started
  (section 10).
- **The theme switcher and the forced dark default**: no app of the atomos
  Desktop sets its own colour scheme (the owner, 2026-12-20; as the Text
  Editor, `docs/desktop/ports/text-editor.md:424-429`), and a colour scheme
  is never in the main menu (R23.2, `docs/desktop/rules.md:1252-1255`). The
  day/night palette follows the desktop.
- **`AdwShortcutsDialog`**: libadwaita 1.8; the kit's dialog (R7.4).
- **FileManager1 D-Bus client** (`kgx-despatcher.c`): the kit's
  `file_manager::show_folder` for Show in Files, which opens the shell's
  directory in the app that opens folders, and `gtk::UriLauncher` for a
  link.
- **`kgx-templated.c`, marshallers, GResource, git tag**: GObject plumbing
  with no Rust counterpart (R5.1).
- **`--about` logo**, **`--wait`** (a TODO no-op), **`--colour-table`**
  (hidden debugging aid): see D-cli in section 12.
- **`kgx_parse_percentage`** and the livery key-file import/export: no
  caller (item 37).

## 10. Rules and design points pending

- **Sandbox and host-spawn** (R22.16, M22.24): spawning (`kgx-depot.c`),
  the child watch (`kgx-train.c`) and process inspection
  (`kgx-watcher.c`, `kgx-process.c`) cannot run inside a sandboxed UI in
  its own PID namespace: the service must spawn the shell on the PTY the
  UI passes, report its exit status, and report the status flags
  (privileged, remote, playbox) and the running commands for the close
  dialog and notifications. Proposed: per session, the PTY's foreground
  process group (`tcgetpgrp` on the PTY in the service) plus the shell's
  children from `/proc/<pid>/task/<pid>/children`, on change rather than a
  system-wide 500 ms poll (item 10). Interface to be designed with M22.2's
  caller identity.
- **Keys against the rulebook** (R23.2, R23.3, R23.4): the rulebook gives
  New Window Ctrl+N, New Tab Ctrl+T, reopen Shift+Ctrl+T, close Ctrl+W,
  find Ctrl+F (`docs/desktop/rules.md:1236`, `:1260-1263`, `:1281-1284`).
  In a terminal these keys belong to the shell (readline next-history,
  transpose, kill-word, forward-char); upstream uses the Shift+Ctrl forms.
  A product decision (section 12).
- **Tab menu wording** (R23.3): "Move to New Window" instead of "_Detach
  Tab", Close last: a rule, applied without asking.
- **Reopen closed tab** (R23.3's Shift+Ctrl+T): a closed terminal session
  cannot be reopened; product decision.
- **Upstream issues** not yet read (playbook 0.1).

## 11. Improvement list

**F** = bug, fixed without asking. **D** = visible change, needs a product
decision (upstream's behaviour stays until decided). Item numbers are
stable identifiers referenced from sections 1-10, grouped by topic, not a
running count; gaps are intentional.

### 11.1 Links

1. **F** `SCHEME` holds two literal newlines (`webcal:\n`, `git:\n`),
   so `webcal://` and `git://` never match; `sftp:` and `telnet:` are
   listed twice (`src/kgx-terminal.c:51-55`). Fix the alternation.
2. **F** Scheme-less matches are resolved against the OSC 7 directory:
   `www.gnome.org` opens `file:///<cwd>/www.gnome.org`, `user@host.org`
   likewise, and without a cwd they fail as malformed
   (`src/kgx-terminal.c:404-418`, patterns 1 and 3 at `:63`, `:65`).
   Prefix `http://` for `www.`, `ftp://` for `ftp.`, `mailto:` for bare
   addresses before resolving, as GNOME Terminal does; resolve relative
   OSC 8 URIs only.
3. **F** The malformed-link message prints `uri_str` before it is
   assigned, giving "(null)" (`src/kgx-terminal.c:408`, `:421-425`).
4. **F** URIs, process text and error messages are put into Pango markup
   unescaped (`src/kgx-terminal.c:361-380`, `:422`, `:441`;
   `src/kgx-spad.c:196-201`); a `"` or `&` in a URI breaks or injects
   markup. Escape every interpolated value.
5. **D** Pattern 3 matches `git@github.com` in `git@github.com:org/repo`
   as an e-mail address. Restrict or drop bare-address matching.

### 11.2 Exit, titles, paths

6. **F** "Command exited with code %i" shows the raw wait status (256 for
   exit 1; a signal shows as a number) (`src/kgx-tab.c:885-890`). Show the
   exit code, or "terminated by signal NAME".
7. **F** Process titles end in a space, and the close dialog's rows show
   them with markup on (`AdwActionRow`'s default), so `&` or `<` in a
   command line misrenders (`src/kgx-process.c:192-205`,
   `src/kgx-close-dialog.c:102-105`).
19. **F** New tabs start in the OSC 6 *file* when one is set, because the
    path prefers `vte.cwf` over `vte.cwd` (`src/kgx-terminal.c:218-241`,
    `src/kgx-window.c:703-716`). Use the directory URI for working
    directories; keep the file for Show in Files.
20. **F** A remote OSC 7 URI (`file://otherhost/p`) is used as a local
    working directory for new tabs (`src/kgx-window.c:448`,
    `src/kgx-application.c:846-848`). Use only local URIs
    (`kgx_uri_is_non_local_file`).
20a. **D** Show a remote OSC 7 location with its host in the subtitle
    (`host:~/p`) instead of the remote path as if it were local
    (`src/kgx-file-closures.h:45-84`).
21. **F** Show in Files sends non-local `file://host/` URIs to the file
    manager (`src/kgx-terminal.c:613-657`). Disable the action for them.
42. **D** A shell tab closes on any exit, also a crash or non-zero exit,
    because `pid_died` passes `success = TRUE` in both branches
    (`src/kgx-tab.c:892-898`, `src/kgx-pages.c:329`). Keep the tab open
    with the banner when the shell exits abnormally.
53. **F** `--working-directory` + paths error lacks a newline
    (`src/kgx-application.c:288-289`).

### 11.3 Status, watcher, notifications

8. **F** `push_child` sets the tab status from the pushed process alone,
   so with two direct children the header follows whichever is pushed
   last in a tick (`src/kgx-train.c:421-447`). Status = union over all
   children.
9. **F** A process that ends between listing and reading has no argv;
   `push_child` dereferences `argv[0]` (`src/kgx-train.c:429-431`,
   `src/kgx-process.c:166-179`); libgtop errors are ignored
   (`src/pids/kgx-gtop.c:29-55`).
10. **F** Every 500 ms the watcher lists every process on the system and
    reads each one's uid (`src/kgx-watcher.c:160-184`,
    `src/kgx-process.c:245-268`), and sees only direct children of the
    shell. Inspect the session's own process tree in the host-spawn
    service (section 10).
11. **D** "Privileged" is euid 0 only; `run0` and a shell of another user
    are not marked, and the doc comment says otherwise
    (`src/kgx-train.h:32-33`, `src/kgx-process.c:128-134`). Decide whether
    "other user" and `run0` count.
45. **D** Remote detection is a name list (`ssh`, `telnet`, `mosh`,
    `mosh-client`, `et`, `waypipe ssh|telnet`; `src/kgx-remote.h:32-46`);
    `autossh`, `sshpass`, `kitten ssh` and similar are missed. Extend, or
    keep upstream's list.
41. **D** "Command completed" is sent for every direct child that ends
    while the tab is inactive, background jobs included
    (`src/kgx-tab.c:903-943`). Limit to foreground commands that ran
    longer than a threshold.
46. **D** A remote session wins over root, playbox over both, in the
    header colour (CSS order, `src/style.css:32-45`), while the tab icon
    ranks remote > playbox > privileged (`src/kgx-icon-closures.h:35-41`).
    One order for both.

### 11.4 Paste and drop

12. **F** Dropped URIs without a local path are inserted unquoted
    (`src/kgx-drop-target.c:173-177`), so shell metacharacters in them are
    typed raw. Quote every item.
13. **F** The extra-drop error branch is inverted and reads a non-string
    `GValue` as a string (`src/kgx-drop-target.c:500-506`).
32. **F** Middle-click PRIMARY paste goes through VTE and skips the paste
    check that `term.paste` and drops get (`src/kgx-terminal.c:780-809`).
    One paste path, one check.
43. **D** The paste warning fires on the substring `sudo` anywhere
    (also `pseudo`) plus any newline, and misses `doas`, `su`, `pkexec`,
    `run0`, single-line privileged commands and escape sequences in the
    pasted text (`src/kgx-terminal.c:1041-1054`). Proposed: warn on a
    multi-line paste when the program has not enabled bracketed paste, on
    control characters (ESC, including a bracketed-paste end marker), and
    on known privilege tools.
56. **F** A `text/uri-list` with bare LF line ends is read as one line
    (newline type CR LF only, `src/kgx-drop-target.c:265-266`). Accept LF.

### 11.5 Search

14. **F** The escaped pattern and the `VteRegex` leak on every keystroke;
    an empty text sets an empty pattern instead of clearing the search
    (`src/kgx-tab.c:210-216`, `:242-243`).
61. **D** No type-to-search and no case or regex option; search opens only
    by Shift+Ctrl+F or the button (`src/kgx-tab.ui:29-89`).

### 11.6 Command line and spawning

16. **F** `--command VALUE` (space-separated) fails with "Missing argument
    for --command", although GOption normally accepts it; after that error
    the loop also continues (`src/kgx-utils.c:100-116`). Fixed in the
    tree, which the program reads by from uiapplication1 on: getopt takes
    a required argument in its word or the next (section 6.1).
18. **F** `G_APPLICATION_SEND_ENVIRONMENT` is set but the caller's
    environment is never passed to the new tab: a second `kgx` started with
    `FOO=1` gives a shell without it (`src/main.c:34-37`,
    `src/kgx-application.c:850-858`, `src/kgx-depot.c:337-341`). Pass the
    command line's environment.
15. **F** `app.focus-page` with the id of a closed tab dereferences NULL
    (`src/kgx-application.c:612-627`).

### 11.7 Settings, zoom, palettes

22. **F** Serialising a livery without a name fails (`<%s>` with NULL);
    the default livery has no name (`src/kgx-livery.c:185`,
    `src/kgx-livery-manager.c:159`).
23. **F** Palette export writes the foreground as the background
    (`src/kgx-palette.c:356`).
24. **F** `get_colours` passes the caller's error to
    `g_key_file_get_string_list` and tests `*error` instead of the local
    error (`src/kgx-palette.c:262-283`).
25. **F** Colour parsing accepts non-hex digits (each read as -1) and sets
    alpha 0 (`src/kgx-colour-utils.c:28-66`).
26. **F** `set_custom_liveries` leaks the entry on a UUID conflict and
    does not check a failed deserialisation (`src/kgx-livery-manager.c:293-326`).
27. **D** The default livery's day palette reuses the night colours on
    white; yellow `#f5c211` and bright white `#f6f5f4` are unreadable
    (`src/kgx-livery-manager.c:152-157`). Design day colours.
28. **F** Zoom adds and subtracts 0.1 in floating point, so values drift
    (1.2000000000000002) and the reset test needs a 0.05 tolerance
    (`src/kgx-settings.c:604-619`, `src/kgx-application.c:673-685`). Keep
    integer tenths in the model.
29. **F** Any negative `scrollback-lines` becomes unlimited, and the key
    has no range (`src/kgx-settings.c:276-282`,
    `data/org.gnome.Console.gschema.xml.in:31-33`); the UI caps at 800000
    (`preferences/kgx-preferences-window.ui:78-79`). Give the key a range.
31. **F** Only one schema key has a summary
    (`data/org.gnome.Console.gschema.xml.in:64-67`). Summaries and
    descriptions for all.
51. **F** The window size is stored only when the closing window is the
    active one (`src/kgx-window.c:213-225`).
59. **D** `transparency`, the livery, `restore-window-size`,
    `software-flow-control` and `always-stop-train` exist but have no
    preference row (`preferences/kgx-preferences-window.ui`). Which belong
    in Preferences, which go.

### 11.8 Interface and keys

35. **D** The size overlay shows on the first allocation and in
    fullscreen and tiled windows; only maximised is excluded
    (`src/kgx-pages.c:280-293`).
37. **F** Dead code: `kgx_parse_percentage` (`src/kgx-utils.c:150-244`),
    the livery key-file import/export (`src/kgx-livery.c:240-390`),
    `KgxSimpleTab`'s unused `title` and `path` fields
    (`src/kgx-simple-tab.c:35-36`), duplicate clearing of `custom_font`
    (`src/kgx-settings.c:102-104`).
38. **D** Fullscreen is Shift+Ctrl+F11 only; plain F11 does nothing, and
    one accelerator is assigned to two actions twice (`show-tabs` and
    `show-tabs-desktop`; `fullscreen` and `unfullscreen`)
    (`src/kgx-application.c:193-204`). Bind F11 to one toggle.
39. **F** The shortcuts dialog omits zoom, search navigation, Preferences
    and the context-menu actions (`src/shortcuts-dialog.ui`). The kit's
    dialog is generated from the one key table (R7.3).
40. **D** AdwTabView keeps Ctrl+Tab and Shift+Ctrl+Tab, which terminal
    programs then never receive (`src/kgx-pages.c:748-752`).
50. **F** The window's close dialog has no cancellable: it stays when all
    commands end meanwhile (`src/kgx-window.c:230-237`).
62. **F** The theme switcher's struct starts at theme 0 (auto) while its
    property default is night (`src/kgx-theme-switcher.c`); moot once
    dropped.

## 12. Product questions (D items, for the owner)

1. **Keys** (section 10): keep the terminal's Shift+Ctrl forms (New Tab
   Shift+Ctrl+T, Close Shift+Ctrl+W, New Window Shift+Ctrl+N, Find
   Shift+Ctrl+F, Copy/Paste Shift+Ctrl+C/V) as an exception to R23.2-R23.4,
   and what Shift+Ctrl+T means given there is no "reopen closed tab" for a
   terminal. F11 (item 38). Ctrl+Tab (item 40).
2. **Paste warning** (item 43): the proposed heuristic.
3. **Abnormal shell exit** (item 42): keep the tab open.
4. **Privileged and remote** (items 11, 45, 46): what counts, and one
   precedence.
5. **Notifications** (item 41): only long foreground commands.
6. **Remote OSC 7 subtitle** (item 20a).
7. **Bare e-mail and `user@host` links** (item 5).
8. **Day palette** (item 27) and whether liveries are offered at all
   (item 59).
9. **Preferences** (item 59): transparency, restore size, flow control,
   close confirmation.
10. **D-cli**: keep `--set-shell`, `--set-scrollback`, `--about`,
    `--colour-table`; drop `--wait` or implement it (wait for the child and
    return its status, as GNOME Terminal's `--wait`).
11. **Search** (item 61): type-to-search, case and regex options.
12. **Size overlay** (item 35).
13. **D1: upstream's `-e`.** Upstream reads `-e` as "every word after it
    is the command", and a single word after it with the shell's syntax as
    a command line for `/bin/sh -c`; getopt has no such reading, and the
    port's tree refuses `-e` (section 6.1). The GNU way to give a command
    is `--` or the first operand (`atomos-console -- vim FILE`,
    `atomos-console vim FILE`), and a command line is `--command=LINE`.
    Keeping `-e` as upstream reads it would mean a word the reader does
    not read as getopt does. A third way getopt does read: `-e` as
    `--command`'s letter, which the port's help shows today -- `-e LINE`,
    one word run through `/bin/sh -c` -- which keeps `-e "ls -al /"` but
    refuses `-e vim FILE` as an extra operand. Recommendation: drop; `--`.
    Who might miss it: a program that starts a terminal by
    `x-terminal-emulator`'s or xterm's `-e` convention; nothing in atomos
    does. **Decided 2026-12-27** (the coordinator, on desktopgrammar's
    review): dropped. The tree refuses it, the pre-filter no longer takes
    it, and `--command` has no letter in GLib's parser, so GLib refuses
    `-e` too.
