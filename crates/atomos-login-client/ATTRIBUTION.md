# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 48.7 | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the login daemon's client of the atomos Desktop, holds the
prompt of GNOME Shell's login screen, which the greeter and the lock
screen show: a port of `js/gdm/authPrompt.js` and `js/ui/userWidget.js`
as gnome-shell **48.7** has them, which Debian 13 ships, checked against
its `main` branch at commit **119761e55a61** (2026-12-21) (repository
<https://gitlab.gnome.org/GNOME/gnome-shell>);
`docs/desktop/ports/greeter.md` says why and what. GNOME is named here as
the origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

GDM's interfaces are not spoken: the connection speaks the login
daemon's, `de.ts13.atomos.Login`, which is atomos's own, and is not taken
from upstream.

## Authors

`js/gdm/authPrompt.js` and `js/ui/userWidget.js`: The GNOME Project, as
upstream's `gnome-shell.doap` names its maintainers: William Jon McCann,
Owen Taylor, Colin Walters, Marina Zhurakhinskaya, Florian Muellner and
Georges Basile Stavracas Neto.

## What was taken

- **Code**: `AuthPrompt` (the entry, its hint, the spinner, the message,
  the cancel button) and `UserWidget` (the person's picture and name),
  ported to Rust in `src/prompt/`.
- **Interface definition**: the prompt, rebuilt as `data/ui/prompt.ui`
  in upstream's order.

Its style is its program's: the greeter's `data/style.css` holds the
login screen's rules, and its words are its program's catalogues.
