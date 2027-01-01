# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the polkit agent of the atomos Desktop, is a port of **GNOME
Shell**'s authentication agent (`js/ui/components/polkitAgent.js`)
(repository <https://gitlab.gnome.org/GNOME/gnome-shell>);
`docs/desktop/ports/polkit-agent.md` says why and what, and decision 0244
how it authenticates. GNOME is named here as the origin only. A program
has an about dialog where it names its origin; a trusted prompt has none,
so the origin is named here and in the manual.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

polkit's interfaces (`org.freedesktop.PolicyKit1.AuthenticationAgent`,
`org.freedesktop.PolicyKit1.Authority`) and its helper's line protocol are
spoken, not copied: no polkit source is taken.

### Authors

The GNOME Project, as upstream's `gnome-shell.doap` names its maintainers:
William Jon McCann, Owen Taylor, Colin Walters, Marina Zhurakhinskaya,
Florian Muellner and Georges Basile Stavracas Neto. `polkitAgent.js`
carries no copyright line of its own; the translators are named in each
catalogue's header.

### Interface definitions and translations

- **Interface definitions**: the dialog's layout, rebuilt as
  `data/ui/dialog.ui` on libadwaita's dialog in upstream's order (title,
  message, avatar, name, entry, error, information, Cancel and
  Authenticate).
- **Translations**: upstream's `po/*.po`, whose messages of the agent this
  crate's `po/` keeps by (context, msgid).

## What atomos changed

- The dialog's behaviour in `polkitAgent.js` -- `AuthenticationDialog`
  (the user chosen, the prompt, the error and the information, the
  failure and the retry, cancelling) and `AuthenticationAgent` (one
  request at a time, the queue) -- is Rust in `src/dialog/`,
  `src/authentication.rs` and `src/agent.rs`; the decisions without GTK
  are in the sibling crate `atomos-polkit-agent-model`, which carries its
  own `ATTRIBUTION.md`.
- The agent is a program of its own, not a part of the shell: the
  compositor shows it as its trusted prompt (decision 0244).
- It speaks polkitd's interface through GDBus and polkit's
  socket-activated helper on its socket itself, in place of
  `libpolkit-agent-1` (`PolkitAgentListener`, `PolkitAgentSession`); no
  program is started, polkit's set-user-ID helper least of all.
- It answers polkitd's own account alone, places a request's subject in
  its own session again and refuses one of another session (defence in
  depth, decision 0244); where polkitd leaves the bus every request ends,
  where it comes back the agent registers again, and at most 16 requests
  wait behind the dialog shown.
- Where polkitd offers more than one identity, a list offers them, the one
  upstream takes chosen first.
- The helper starts again only after an answer was written; otherwise the
  dialog says the service is unavailable, or the failure, once, and leaves
  Cancel and the identities: upstream's retry is a loop without end where
  the helper cannot start or PAM refuses before it asks.
- An answer the helper would cut -- longer than its 512 bytes, or with a
  line break -- is refused before it is written, and says why.
- The entry is emptied as the answer is taken, the agent's own copies are
  cleared once written, and the answer never reaches a bus or the journal.
- The avatar is the name's initials, and a user without a password is not
  asked to confirm: both need AccountsService (roadmap M12.1). An echoed
  prompt keeps the entry's peek icon, as GTK hides what is typed without
  it.

## Not taken

- `gnome-shell:js/ui/modalDialog.js` -- the shell's own modal dialog and its animations: the compositor shows the agent's own window as its trusted prompt (decision 0244)
- `gnome-shell:js/ui/components/keyring.js` -- the keyring prompt beside the agent: the secret service's, not the agent's
- `gnome-shell:js/ui/userWidget.js` -- the user's picture, which reads AccountsService: that waits for roadmap M12.1, and the avatar is the name's initials

## Files

- `gnome-shell:src/shell-polkit-authentication-agent.c` -> `src/agent.rs` -- the registration as the session's agent, `initiate` and `cancel`, on GDBus without `libpolkit-agent-1`, the caller judged as polkitd and the registration made again with a polkitd that comes back: decision 0244
- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/agent.rs` -- `AuthenticationAgent`'s one request at a time and its queue, at most 16 waiting and every request ended where polkitd leaves: the porting record's F6
- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/authentication.rs` -- `AuthenticationDialog`'s session signals, `_ensureOpen` and its retry, driven by the model's state machine over the helper's socket instead of `PolkitAgentSession`, the answer cleared from memory: decision 0244, the porting record's F5
- own -> `src/command_line.rs`
- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/dialog/imp.rs` -- the entry, Authenticate and Cancel connected as `AuthenticationDialog`'s constructor connects them, the identities' list added: GTK 4's template subclass, the porting record's F1
- `gnome-shell:js/ui/components/polkitAgent.js` -> `src/dialog/mod.rs` -- `AuthenticationDialog`'s window on libadwaita's dialog, the identities a list and the avatar the name's initials: the porting record's F1 and D1
- own -> `src/fault.rs`
- own -> `src/helper.rs` -- polkit's socket-activated helper spoken on GLib's main loop, in place of polkit's `libpolkit-agent-1`
- `gnome-shell:src/shell-polkit-authentication-agent.c` -> `src/interface.rs` -- the agent's calls read and its registration asked, from polkit's interface definitions over GDBus: decision 0244
- own -> `src/journal.rs`
- own -> `src/lib.rs`
- own -> `src/main.rs`
- own -> `src/messages.rs`
- own -> `src/program.rs`
- `gnome-shell:src/shell-polkit-authentication-agent.c` -> `src/session.rs` -- the session the agent registers for, found in logind's records, and a request's subject placed in it again: defence in depth, decision 0244
