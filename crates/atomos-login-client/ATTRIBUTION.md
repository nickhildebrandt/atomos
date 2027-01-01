# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 48.7 | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the login daemon's client of the atomos Desktop, holds the
prompt of GNOME Shell's login screen, which the greeter and the lock
screen show: a port of `js/gdm/authPrompt.js` and `js/ui/userWidget.js` of
**GNOME Shell** (repository <https://gitlab.gnome.org/GNOME/gnome-shell>)
-- `AuthPrompt` (the entry, its hint, the spinner, the message, the cancel
button) and `UserWidget` (the person's picture and name), ported to Rust in
`src/prompt/`; `docs/desktop/ports/greeter.md` says why and what. GNOME is
named here as the origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

GDM's interfaces are not spoken: the connection speaks the login
daemon's, `de.ts13.atomos.Login`, which is atomos's own, and is not taken
from upstream.

### Authors

`js/gdm/authPrompt.js` and `js/ui/userWidget.js`: The GNOME Project, as
upstream's `gnome-shell.doap` names its maintainers: William Jon McCann,
Owen Taylor, Colin Walters, Marina Zhurakhinskaya, Florian Muellner and
Georges Basile Stavracas Neto.

### Interface definition, style and words

The prompt is rebuilt as `data/ui/prompt.ui` in upstream's order. Its
style is its program's: the greeter's `data/style.css` holds the login
screen's rules, and its words are its program's catalogues.

## What atomos changed

- Every screen empties the entry, and a window told it is suspended
  empties it too: what was typed outlives no state of the model.
- A password is kept, never copied: the password entry types into a
  buffer of wiped memory, GTK is given a mask of it, and the answer is
  lent from there to the call that writes it into wiped memory again.
- The client connects to the login daemon's socket itself, watched on
  GLib's main loop, and whatever the daemon gets wrong ends the
  connection.
- The avatar shows the name's initials: atomos has no AccountsService.
- The entry does not wiggle on a failure: the desktop's one motion
  (decision 0257) has no shake.
- Caps Lock is said by GTK's password entry itself, as every password
  entry of the desktop says it.

## Not taken

None.

## Files

- own -> `src/connection.rs` -- the connection to the login daemon, whose interface is atomos's own
- own -> `src/lib.rs`
- own -> `src/password_buffer/imp.rs` -- the entry buffer's subclass
- own -> `src/password_buffer/mod.rs` -- a password entry's text kept in wiped memory and masked for GTK
- own -> `src/prompt/imp.rs` -- the template's subclass
- `gnome-shell:js/gdm/authPrompt.js` -> `src/prompt/mod.rs` -- `AuthPrompt`'s entry, hint, spinner, message and back button on GTK 4 and libadwaita, every screen emptying the entry, no wiggle, Caps Lock said by GTK's entry: decision 0257, the record's F4 and D5
- `gnome-shell:js/ui/userWidget.js` -> `src/prompt/mod.rs` -- `UserWidget`'s avatar and name, the avatar the name's initials: atomos has no AccountsService (roadmap M12.1)
