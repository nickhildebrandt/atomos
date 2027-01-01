# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 48.7 | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the greeter of the atomos Desktop, is a port of **GNOME
Shell**'s login screen, the greeter GDM runs: its `js/gdm/` and
`js/ui/userWidget.js`, and the top bar of `js/ui/panel.js` in its `gdm`
mode (repository <https://gitlab.gnome.org/GNOME/gnome-shell>);
`docs/desktop/ports/greeter.md` says why and what. The login screen's
behaviour -- `LoginDialog` (the list, "Not listed?", the list and the
prompt in turn), `AuthPrompt` (the entry, its hint, the spinner, the
message, the cancel button), `UserWidget` (the person's picture and name),
the top bar's clock and the system menu's restart and power off -- is
ported to Rust in `src/window/`, `src/clock.rs` and `src/power.rs`; the
prompt in the library `atomos-login-client`, which the lock screen shares,
and the decisions without GTK in the sibling crate `atomos-greeter-model`,
each of which carries its own `ATTRIBUTION.md`. GNOME is named here as the
origin only: a program has an about dialog where it names its origin; the
login screen has none, so the origin is named here and in the manual.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

GDM's interfaces are not spoken: the greeter speaks the login daemon's,
`de.ts13.atomos.Login`, which is atomos's own. logind's
`org.freedesktop.login1.Manager` is spoken, not copied.

### Authors

`js/gdm/loginDialog.js`: Copyright 2011 Red Hat, Inc. The GNOME Project, as
upstream's `gnome-shell.doap` names its maintainers: William Jon McCann,
Owen Taylor, Colin Walters, Marina Zhurakhinskaya, Florian Muellner and
Georges Basile Stavracas Neto. The translators are named in each
catalogue's header.

### Style, interface definitions and translations

- **Style**: the login screen's rules of gnome-shell's compiled dark
  stylesheet, `gnome-shell-dark.css` (`#lockDialogGroup`,
  `.login-dialog*`, `.user-widget`, `.user-icon`), rebuilt for GTK in
  `data/style.css`.
- **Interface definitions**: the window, rebuilt as `data/ui/window.ui`
  in upstream's order.
- **Translations**: gnome-shell's catalogues and, for the clock's format,
  gnome-desktop 44.3's, as Debian 13 ships them, whose messages of the
  greeter this crate's `po/` keeps by (context, msgid).

## What atomos changed

- The greeter is a unit of the system manager of its own and the one
  client of the compositor in greeter mode; it makes one connection to the
  login daemon, once, and ends where it is lost, so that its unit starts a
  greeter that makes a fresh one.
- Every reply is held to its call and cut to what a person can be shown;
  a message stays long enough to be read; the entry is emptied on every
  change of the screen, and while the window is suspended; an empty secret
  is not sent; every control carries its accessible name.
- The pages cross-fade, the desktop's one motion for one view's state for
  another (decision 0257); a failed entry does not wiggle, since that
  motion has no shake.
- The person's picture is the name's initials: AccountsService waits for
  roadmap M12.1.
- The top bar has no accessibility menu, as nothing for blind, deaf or
  otherwise disabled people is built (D-20261226-1638); the power menu
  offers restart and power off, not suspend, and only where logind allows
  them outright.
- The session menu, the banner and the `org.gnome.login-screen` keys are
  not carried: the desktop is the one session, and a machine's
  configuration says the rest through its project.

## Not taken

- `gnome-shell:js/gdm/authList.js` -- GDM's other ways in (smartcards, fingerprints): any other way in is a PAM module, whose prompts the greeter shows as it shows any
- `gnome-shell:js/ui/status/accessibility.js` -- the accessibility menu: nothing for blind, deaf or otherwise disabled people is built (D-20261226-1638)

## Files

- `gnome-shell:js/ui/panel.js` -> `src/clock.rs` -- the top bar's clock in gdm mode, its format gnome-desktop's as the model words it: the greeter shows the date and the time as gnome-shell's top bar does
- own -> `src/command_line.rs`
- `gnome-shell:js/gdm/util.js` -> `src/greeter.rs` -- `ShellUserVerifier`'s calls and their outcomes, carried out for the model over the login daemon's connection: GDM is not ported, the login daemon is atomos's own
- own -> `src/journal.rs`
- own -> `src/lib.rs`
- own -> `src/main.rs`
- own -> `src/messages.rs` -- the messages looked up in the program's domain
- `gnome-shell:js/ui/status/system.js` -> `src/power.rs` -- the system menu's restart and power off in gdm mode, without suspend, offered only where logind allows them outright: the greeter has no polkit agent
- `gnome-shell:js/misc/loginManager.js` -> `src/power.rs` -- logind's power calls, asked without interaction after a confirmation: logind refuses rather than asks
- own -> `src/program.rs` -- the program, a system unit that connects to the login daemon's socket
- own -> `src/window/imp.rs` -- the template's subclass
- `gnome-shell:js/gdm/loginDialog.js` -> `src/window/mod.rs` -- `LoginDialog`, `UserList` and `UserListItem` on GTK 4 and libadwaita, the pages cross-faded, no session menu or banner: decision 0257, one session
- `gnome-shell:js/ui/panel.js` -> `src/window/mod.rs` -- the top bar in gdm mode, the clock in its middle and the power menu at its end, no accessibility menu: D-20261226-1638
