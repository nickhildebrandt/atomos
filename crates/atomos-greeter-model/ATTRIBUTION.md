# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-shell | git+https://gitlab.gnome.org/GNOME/gnome-shell | 48.7 | 119761e55a61a56d1098ef1bb402cd7da60bf3cf | GPL-2.0-or-later |

This crate, the model of the greeter of the atomos Desktop, is a port of
parts of **GNOME Shell**'s login screen, the greeter GDM runs: its `js/gdm/`
and `js/ui/userWidget.js` as gnome-shell **48.7** has them, which Debian 13
ships, checked against its `main` branch at commit **119761e5** (2026-12-21)
(repository <https://gitlab.gnome.org/GNOME/gnome-shell>). GNOME is named
here as the origin only.

## Licence

GNOME Shell is licensed GPL-2.0-or-later (`COPYING`, and the notice its
source files carry). This crate is GPL-3.0-or-later, as every port of the
atomos Desktop is (decision 0103), which the "or later" of upstream's
licence allows; the text is in `LICENSES/GPL-3.0-or-later.txt`.

## Authors

`js/gdm/loginDialog.js`: Copyright 2011 Red Hat, Inc. The GNOME Project, as
upstream's `gnome-shell.doap` names its maintainers: William Jon McCann,
Owen Taylor, Colin Walters, Marina Zhurakhinskaya, Florian Muellner and
Georges Basile Stavracas Neto.

## What was ported, file by file

- `js/gdm/authPrompt.js` (`AuthPrompt`: `_onAskQuestion`,
  `_onShowMessage`, `_onVerificationFailed`, `_onVerificationComplete`,
  `reset`, `cancel`, `clear`, `begin`, `finish`; the statuses of
  `AuthPromptStatus`) -> `conversation` (the phases, what each reply and
  each act of the person changes, the entry emptied on every change).
- `js/gdm/util.js` (`ShellUserVerifier`: `_verificationFailed`,
  `_canRetry`, `allowed-failures`, `_getIntervalForMessage`, the message
  shown at least 2 s as `main` has it) -> `conversation` (the failures in
  a row, [`conversation::ALLOWED_FAILURES`], and how long a message is
  read).
- `js/gdm/loginDialog.js` (`LoginDialog`: `_onReset`,
  `_askForUsernameAndBeginVerification`, `_onUserListActivated`,
  `_loadUserList`, `_updateDisableUserList`; `UserList.addUser`) ->
  `conversation` (the list, "Not listed?" and the username asked) and
  `people` (who is listed, and in which order).
- The messages of these files ("Not listed?", "Username", "Password",
  "Cancel", "Authentication error", "Sorry, that didn't work. Please try
  again.", "Login Window", and the top bar's
  "Accessibility", "Large Text", "High Contrast", "Power Off...",
  "Restart...") -> `text`.

New in the port, with no upstream counterpart: the login daemon's replies
read and bounded (`reply`; upstream speaks GDM's D-Bus interfaces through
libgdm), the wait after failures counted down (`LockedOut`; GDM leaves a
wait to `pam_faillock`'s messages), and a connection lost or broken as the
end of the greeter, which its unit starts again.
