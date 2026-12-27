# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 48.7 | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the greeter of the atomos Desktop, is a port of **GNOME
Shell**'s login screen, the greeter GDM runs: its `js/gdm/` and
`js/ui/userWidget.js`, and the top bar of `js/ui/panel.js` in its `gdm`
mode, as gnome-shell **48.7** has them, which Debian 13 ships, checked
against its `main` branch at commit **119761e55a61** (2026-12-21)
(repository <https://gitlab.gnome.org/GNOME/gnome-shell>);
`docs/desktop/ports/greeter.md` says why and what. GNOME is named here as
the origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

GDM's interfaces are not spoken: the greeter speaks the login daemon's,
`de.ts13.atomos.Login`, which is atomos's own. logind's
`org.freedesktop.login1.Manager` is spoken, not copied.

## Authors

`js/gdm/loginDialog.js`: Copyright 2011 Red Hat, Inc. The GNOME Project, as
upstream's `gnome-shell.doap` names its maintainers: William Jon McCann,
Owen Taylor, Colin Walters, Marina Zhurakhinskaya, Florian Muellner and
Georges Basile Stavracas Neto. The translators are named in each
catalogue's header.

## What was taken

- **Code**: the login screen's behaviour -- `LoginDialog` (the list, "Not
  listed?", the list and the prompt in turn), `AuthPrompt` (the entry, its
  hint, the spinner, the message, the cancel button), `UserWidget` (the
  person's picture and name), the top bar's clock and the system menu's
  restart and power off -- ported to Rust in
  `src/window/`, `src/clock.rs` and `src/power.rs`; the prompt in the
  library `atomos-login-client`, which the lock screen shares, and the
  decisions without GTK in the sibling crate `atomos-greeter-model`, each
  of which carries its own `ATTRIBUTION.md`.
- **Style**: the login screen's rules of gnome-shell 48.7's compiled
  dark stylesheet, `gnome-shell-dark.css` (`#lockDialogGroup`,
  `.login-dialog*`, `.user-widget`, `.user-icon`), rebuilt for GTK in
  `data/style.css`.
- **Interface definitions**: the window, rebuilt as `data/ui/window.ui`
  in upstream's order.
- **Translations**: gnome-shell 48.7's catalogues and, for the clock's
  format, gnome-desktop 44.3's, as Debian ships them, whose messages of the
  greeter this crate's `po/` keeps by (context, msgid).

## What was left out, and what waits

- GDM's other ways in (`js/gdm/authList.js`), the session menu, the banner
  and the `org.gnome.login-screen` keys: section 4 of the port.
- The wiggle of a failed entry: the desktop's one motion (decision 0257)
  has no shake.
- The person's picture: AccountsService waits for roadmap M12.1; the
  avatar is the name's initials.
- The accessibility menu, as nothing for blind, deaf or otherwise
  disabled people is built (the owner, 2026-12-26, D-20261226-1638):
  section 5 of the port, D3. Suspend in the power menu: section 4.
- A program has an about dialog where it names its origin; the login
  screen has none, so the origin is named here and in the manual.
