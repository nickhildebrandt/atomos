# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-control-center | git+https://gitlab.gnome.org/GNOME/gnome-control-center | 636312669359ad271317248032734f688c822da2 | 636312669359ad271317248032734f688c822da2 | GPL-2.0-or-later |

This crate, the Settings of the atomos Desktop, is a port of **GNOME
Settings** (gnome-control-center), repository
<https://gitlab.gnome.org/GNOME/gnome-control-center>, to Rust. GNOME is
named here as the origin only; the product is "Settings" of the atomos
Desktop. `docs/desktop/ports/settings.md` says what the port keeps, what it
changes and why.

It ports the shell -- the application and its command line
(`shell/cc-application.c`), the window with its sidebar, search and
navigation (`shell/cc-window.c`, `shell/cc-panel-list.c`) -- and the panels
this slice carries to Rust in `src/`; what decides without GIO or GTK --
the panels, their search and each page's content -- is in the sibling crate
`atomos-system-settings-model`, which carries its own `ATTRIBUTION.md`. It
takes `shell/cc-window.blp`, rewritten as `data/ui/window.ui` for the kit's
sidebar, the panels' pages drawn by one page, `data/ui/page.ui`, from the
model's views, as their rows are; from `shell/style.css`, the rule the
port's pages use, in `data/style.css`; the app icons
`org.gnome.Settings.svg` and `org.gnome.Settings-symbolic.svg`, renamed for
the port's application ID, under `data/icons/`; the panels' icons from
`panels/*/icons/`, under their own names, in `data/resources/icons/`,
compiled into `data/resources/settings.gresource` -- the Sound panel's
speakers (`panels/sound/icons/audio-speaker-*.svg`, `audio-subwoofer.svg`)
under the names upstream's `sound.gresource.xml` gives them, with
`-symbolic`, among the actions, as upstream's resource places them; the
settings schema's `last-panel` key, the desktop entry and the AppStream
metainfo, in `data/`; and upstream's `po/*.po`, whose messages this crate's
`po/` keeps by (context, msgid).

## Licence

GNOME Settings is licensed GPL-2.0-or-later (`COPYING`, `meson.build`, the
metainfo's `project_license`, the headers of its files). This crate is
GPL-3.0-or-later, as every port of the atomos Desktop is (decision 0103),
which upstream's licence allows; the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Upstream's about dialog (`shell/cc-application.c`) takes its developer
  from the metainfo, "The GNOME Project", and states its copyright as
  "© 1998 The GNOME Project".
- Copyright holders named in the headers of the files the port follows:
  Red Hat, Inc. (2010; `panels/power/cc-power-panel.c`), William Jon McCann
  (2008), Richard Hughes (2010-2015; the power and network panels), Intel,
  Inc. (2010; the date and time page, the keyboard panel), Kalev Lember
  (2013), Gotam Gorabh (2023), Thomas Bechtold (2012), Aleksander Morgado
  (2013), Endless, Inc. (2016).
- The translations: the translators named in the header of each upstream
  `po/*.po`.

The about dialog (the kit's) names upstream's authors and copyright as
upstream's own dialog states them, its licence (GPL-2.0-or-later) and the
port's.

### Files under another licence than the crate's

- `data/de.ts13.atomos.SystemSettings.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Icons

The icons carry no licence of their own in upstream's tree and are
therefore taken under upstream's GPL-2.0-or-later, and conveyed here under
GPL-3.0-or-later with the rest.

## What atomos changed

- Each page is read and written through the one service that owns its
  setting (decision 0217), over Varlink, D-Bus or the `PulseAudio` native
  protocol on the main loop; what another owner changes -- network
  profiles, the time zone map and automatic time zone, manual date and
  time, input sources -- is shown, not written.
- The pages are those decision 0340 lists; a panel whose service has no
  interface yet is listed and says it waits.
- Night Light, which the desktop does not have (the rulebook, R1.6):
  upstream's Displays description and keywords lose its words.
- The development profile, the global shortcuts provider and the
  `--verbose` option are not there; upstream's `launch-panel` action is
  the application's `app.show-panel`, which the shell's search runs with
  `app.show-search` (decision 0262 point 5).
- The kit's shortcuts dialog takes the place of upstream's, its messages
  kept.
- The window's size and maximised state are the compositor's to keep
  (decision 0361), not upstream's `window-state`.
- The person's picture is decoded in the confined decode helper (decisions
  0235, 0247), never in the Settings' process.
- The speaker test plays the port's own pink noise over the page's own
  connection, not recorded voices through GSound and libcanberra (decision
  0241); its button is "Test", without upstream's ellipsis (R23.6).
- No screenshots or release history.

## Not taken

- `gnome-control-center:panels/applications/` -- Apps and Default Apps: not a page of the Settings, which hold what a person changes at run time and show what the project decides (decision 0340)
- `gnome-control-center:panels/online-accounts/` -- Online Accounts: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/sharing/` -- Sharing: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/system/remote-desktop/` -- Remote Desktop: the project decides it, and System shows no row of it (decision 0340)
- `gnome-control-center:panels/system/region/` -- Region & Language: the project decides it, and System shows no row of it (decision 0340)
- `gnome-control-center:panels/wellbeing/` -- Wellbeing: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/color/` -- Color: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/multitasking/` -- Multitasking: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/printers/` -- the printers' queues: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/universal-access/` -- Accessibility beyond GTK's own switches: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/wacom/` -- Wacom: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/wwan/` -- Mobile Network: not a page of the Settings (decision 0340)
- `gnome-control-center:panels/sound/cc-alert-chooser-page.c` -- the alert sounds' chooser: no program of the session plays an alert sound yet (roadmap M22.437)
- `gnome-control-center:panels/system/users/cc-avatar-chooser.c` -- the avatar chooser: users are shown, never changed, pending the owner's ruling (roadmap M22.138)

## Files

- `gnome-control-center:shell/cc-application.c` -> `src/application.rs` -- the application and its command line: the kit's program with `--list`, `--search` and a panel's name, a panel it does not know said on the command line
- own -> `src/feeds/mod.rs` -- each page fed by the one service that owns its setting (decision 0217)
- own -> `src/feeds/sound.rs` -- the Sound page fed by PipeWire's `PulseAudio` server (decision 0241)
- own -> `src/journal.rs`
- `gnome-control-center:shell/shortcuts-dialog.blp` -> `src/keys.rs` -- the shortcuts and their sections: one table the kit builds its dialog from (R7.3)
- own -> `src/lib.rs` -- the crate's modules
- own -> `src/main.rs` -- the program's entry, which runs the application
- `gnome-control-center:shell/cc-application.c` -> `src/messages.rs` -- the application's messages: upstream's words, the desktop's one message type (CONTRIBUTING §5d rule 28)
- `gnome-control-center:shell/shortcuts-dialog.blp` -> `src/messages.rs` -- the shortcuts' titles: upstream's words, the desktop's one message type
- own -> `src/page/imp.rs` -- the page widget's instance, new in the port (decision 0217)
- `gnome-control-center:panels/sound/cc-level-bar.c` -> `src/page/mod.rs` -- a meter, `CcLevelBar`'s width and smoothing: drawn by the one page widget from the model's view (decision 0217)
- `gnome-control-center:panels/sound/cc-device-combo-row.c` -> `src/page/mod.rs` -- a drop-down of entries as `CcDeviceComboRow`: drawn by the one page widget
- `gnome-control-center:panels/sound/cc-volume-slider.c` -> `src/page/mod.rs` -- a volume and its button as `CcVolumeSlider`: drawn by the one page widget
- `gnome-control-center:panels/sound/cc-balance-slider.c` -> `src/page/mod.rs` -- the balance slider and its snap to the middle: one slider row for the three
- `gnome-control-center:panels/sound/cc-fade-slider.c` -> `src/page/mod.rs` -- the fade slider: one slider row for the three
- `gnome-control-center:panels/sound/cc-subwoofer-slider.c` -> `src/page/mod.rs` -- the subwoofer slider: one slider row for the three
- `gnome-control-center:panels/system/users/cc-user-page.c` -> `src/page/mod.rs` -- a person's picture as `AdwAvatar`, alone in its group: drawn by the one page widget
- own -> `src/portrait.rs` -- the person's picture decoded in the confined decode helper (decisions 0235, 0247)
- own -> `src/pulse.rs` -- the `PulseAudio` native protocol on GLib's main loop (decision 0241)
- own -> `src/resources.rs` -- the program's GResource of upstream's panel icons (decision 0109)
- own -> `src/row_item/imp.rs` -- a row's item, new in the port (decision 0217)
- own -> `src/row_item/mod.rs` -- a row's item, new in the port (decision 0217)
- `gnome-control-center:shell/cc-search-provider.c` -> `src/search_provider.rs` -- `org.gnome.Shell.SearchProvider2` for the Settings' pages: found by the window's own search and activated by the application's own actions (decision 0262)
- `gnome-control-center:shell/org.gnome.Settings.gschema.xml` -> `src/settings.rs` -- the schema's `last-panel` key: the window's size and state the compositor's (decision 0361)
- own -> `src/sources.rs` -- where each page's service is reached (decision 0217)
- `gnome-control-center:panels/sound/cc-output-test-window.c` -> `src/speaker_test.rs` -- the speaker test's dialog: its sound the port's own pink noise (decision 0241)
- `gnome-control-center:panels/sound/cc-output-test-wheel.c` -> `src/speaker_test.rs` -- the speakers' buttons: on the model's plan of five columns and three rows in place of a wheel
- own -> `src/varlink.rs` -- Varlink on GLib's main loop (decision 0136)
- `gnome-control-center:shell/cc-window.c` -> `src/window/imp.rs` -- the window's instance, its pages and actions: a gtk-rs subclass
- `gnome-control-center:shell/cc-window.c` -> `src/window/mod.rs` -- the window, its navigation and narrow layout: the kit's sidebar, the panels moving by the desktop's one motion
- `gnome-control-center:shell/cc-panel-list.c` -> `src/window/mod.rs` -- the sidebar's sections and System's subpages listed only while a search finds them: the matches in the sidebar's order (roadmap M22.18)
