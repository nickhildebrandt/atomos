# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 48.7 | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the model of the greeter of the atomos Desktop, is a port of
parts of **GNOME Shell**'s login screen, the greeter GDM runs: its `js/gdm/`
and `js/ui/userWidget.js` (repository
<https://gitlab.gnome.org/GNOME/gnome-shell>), what the login screen
decides without GTK, GLib or a socket. GNOME is named here as the origin
only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors

`js/gdm/loginDialog.js`: Copyright 2011 Red Hat, Inc. The GNOME Project, as
upstream's `gnome-shell.doap` names its maintainers: William Jon McCann,
Owen Taylor, Colin Walters, Marina Zhurakhinskaya, Florian Muellner and
Georges Basile Stavracas Neto.

## What atomos changed

- The login screen is one state machine (`conversation`): `AuthPrompt`'s
  phases, `ShellUserVerifier`'s failures in a row and a message's reading
  time -- at least two seconds, as `main` holds it -- and `LoginDialog`'s
  list, "Not listed?" and the username asked; the entry is empty on every
  change of the screen.
- The list of people is sorted by the name shown, then by account, one
  order for every machine and every start: atomos keeps no count of
  logins, by which AccountsService sorts.
- The login daemon's replies are read and bounded for the call they answer
  (`reply`), where upstream speaks GDM's D-Bus interfaces through libgdm.
- The wait after failures is counted down (`LockedOut`), where GDM leaves a
  wait to `pam_faillock`'s messages.
- A connection lost or broken is the end of the greeter, which its unit
  starts again.
- The power menu's items carry no ellipsis, as every command's label (the
  desktop's rulebook, R23.6); the messages new in the port -- the wait
  counted down and a refused session -- are added to upstream's.

## Not taken

None.

## Files

- own -> `src/conversation.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- `gnome-shell:js/gdm/loginDialog.js` -> `src/conversation.rs` -- `LoginDialog`'s list, "Not listed?" and the username asked, as states of one machine: the program holds no state of its own
- `gnome-shell:js/gdm/authPrompt.js` -> `src/conversation.rs` -- `AuthPrompt`'s phases and what each reply and act changes, the entry emptied on every change: the record's F4
- `gnome-shell:js/gdm/util.js` -> `src/conversation.rs` -- `ShellUserVerifier`'s failures in a row and a message's reading time, the daemon's wait counted down and a lost connection the end: the record's F1 and F3, decision 0270
- own -> `src/lib.rs`
- own -> `src/people.proptest-regressions` -- proptest's kept failing cases for the tests of the module beside it
- `gnome-shell:js/gdm/loginDialog.js` -> `src/people.rs` -- `UserList.addUser`'s persons, sorted by the name shown and then by account: atomos keeps no count of logins
- own -> `src/reply.rs` -- the login daemon's calls and each reply read and bounded for the call it answers
- `gnome-shell:js/gdm/loginDialog.js` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply unchanged
- `gnome-shell:js/gdm/authPrompt.js` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply unchanged
- `gnome-shell:js/gdm/util.js` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply unchanged
- `gnome-shell:js/ui/shellEntry.js` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply unchanged
- `gnome-shell:js/ui/status/system.js` -> `src/text.rs` -- the power menu's messages, its items without their ellipsis: the desktop's rulebook, R23.6
