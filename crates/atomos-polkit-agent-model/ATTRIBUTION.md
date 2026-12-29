# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the model of the polkit agent of the atomos Desktop, is a port
of parts of **GNOME Shell**'s authentication agent
(`js/ui/components/polkitAgent.js`) (repository
<https://gitlab.gnome.org/GNOME/gnome-shell>). GNOME is named here as the
origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors

The GNOME Project, as upstream's `gnome-shell.doap` names its maintainers:
William Jon McCann, Owen Taylor, Colin Walters, Marina Zhurakhinskaya,
Florian Muellner and Georges Basile Stavracas Neto. `polkitAgent.js`
carries no copyright line of its own.

## What atomos changed

- The dialog's decisions are a state machine without GTK, GLib or a bus:
  each line of the helper's and each act of the person gives the effects
  the program carries out.
- The helper's line protocol is spoken as polkit 127 and later speak it on
  their socket, where upstream uses `libpolkit-agent-1`.
- A request polkitd hands over is bounded and judged before anything of it
  is shown, and one for no process is refused.
- The identities are offered as a list, the one upstream chooses first.
- A conversation that ends before the helper says a word is the service
  unavailable, and one that ends after PAM spoke with no answer given is a
  failure that stops, where upstream starts the helper again without end.
- An answer the helper would cut is refused before it is written.

## Not taken

None.

## Files

- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/accounts.rs` -- the identity chosen first in `AuthenticationDialog`'s constructor, and its name, the real name from the account's GECOS: atomos has no AccountsService (roadmap M12.1)
- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/conversation.rs` -- `AuthenticationDialog`'s `_onSessionShowError`, `_onSessionShowInfo`, `_onSessionRequest`, `_onSessionCompleted` and `_initiateSession` as a state machine, the helper started again only after an answer was written: no loop without end (the porting record's F2)
- own -> `src/helper.rs` -- polkit's agent helper line protocol, which upstream speaks through polkit's `libpolkit-agent-1`
- own -> `src/lib.rs`
- own -> `src/request.rs` -- the bounds of a request polkitd hands over
- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/text.rs` -- the file's messages byte for byte, and the port's own added: so that upstream's translations apply unchanged
