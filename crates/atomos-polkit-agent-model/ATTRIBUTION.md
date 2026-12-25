# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the model of the polkit agent of the atomos Desktop, is a port
of parts of **GNOME Shell**'s authentication agent
(`js/ui/components/polkitAgent.js`) as its `main` branch stands at commit
**119761e55a61** (2026-12-21) (repository
<https://gitlab.gnome.org/GNOME/gnome-shell>). GNOME is named here as the
origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

## Authors

The GNOME Project, as upstream's `gnome-shell.doap` names its maintainers:
William Jon McCann, Owen Taylor, Colin Walters, Marina Zhurakhinskaya,
Florian Muellner and Georges Basile Stavracas Neto. `polkitAgent.js`
carries no copyright line of its own.

## What was ported, file by file

- `js/ui/components/polkitAgent.js` (`AuthenticationDialog`:
  `_onSessionShowError`, `_onSessionShowInfo`, `_onSessionRequest`,
  `_onSessionCompleted`, `_initiateSession`, the user chosen in its
  `constructor`) -> `conversation` (the conversation's phases and what
  the dialog shows after each thing the helper says) and `accounts` (the
  identity chosen first, and its name).
- The same file's messages ("Authentication Required", "Administrator",
  "Cancel", "Authenticate", "Password", "Sorry, that didn't work. Please
  try again.") -> `text`.

New in the port, with no upstream counterpart: the helper's line protocol
as polkit 127 and later speak it on their socket (`helper`; upstream uses
`libpolkit-agent-1`), the bounds of a request polkitd hands over
(`request`), the identities offered as a list, a
conversation that ends before the helper says a word as the service
unavailable, and an answer the helper would cut refused before it is
written.
