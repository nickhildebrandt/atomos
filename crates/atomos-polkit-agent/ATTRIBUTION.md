# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the polkit agent of the atomos Desktop, is a port of **GNOME
Shell**'s authentication agent (`js/ui/components/polkitAgent.js`) as its
`main` branch stands at commit **119761e55a61** (2026-12-21) (repository
<https://gitlab.gnome.org/GNOME/gnome-shell>);
`docs/desktop/ports/polkit-agent.md` says why and what, and decision 0244
how it authenticates. GNOME is named here as the origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

polkit's interfaces (`org.freedesktop.PolicyKit1.AuthenticationAgent`,
`org.freedesktop.PolicyKit1.Authority`) and its helper's line protocol are
spoken, not copied: no polkit source is taken.

## Authors

The GNOME Project, as upstream's `gnome-shell.doap` names its maintainers:
William Jon McCann, Owen Taylor, Colin Walters, Marina Zhurakhinskaya,
Florian Muellner and Georges Basile Stavracas Neto. `polkitAgent.js`
carries no copyright line of its own; the translators are named in each
catalogue's header.

## What was taken

- **Code**: the dialog's behaviour in `polkitAgent.js` --
  `AuthenticationDialog` (the user chosen, the prompt, the error and the
  information, the failure and the retry, cancelling) and
  `AuthenticationAgent` (one request at a time, the queue) -- ported to
  Rust in `src/dialog/`, `src/authentication.rs` and `src/agent.rs`; the
  decisions without GTK in the sibling crate `atomos-polkit-agent-model`,
  which carries its own `ATTRIBUTION.md`.
- **Interface definitions**: the dialog's layout, rebuilt as
  `data/ui/dialog.ui` on libadwaita's dialog in upstream's order (title,
  message, avatar, name, entry, error, information, Cancel and
  Authenticate).
- **Translations**: upstream's `po/*.po`, whose messages of the agent this
  crate's `po/` keeps by (context, msgid).

## What was left out, and what waits

- The shell's own modal dialog, its animations and the keyring prompt
  beside it: the compositor shows the agent as its trusted prompt
  (decision 0244); the keyring prompt is the secret service's.
- The user's picture and the confirmation of a user without a password:
  both read AccountsService, which waits for roadmap M12.1; the avatar is
  the name's initials.
- `libpolkit-agent-1` (`PolkitAgentListener`, `PolkitAgentSession`): the
  agent speaks polkitd's interface through GDBus and the helper's socket
  itself.
- A program has an about dialog where it names its origin; a trusted
  prompt has none, so the origin is named here and in the manual.
