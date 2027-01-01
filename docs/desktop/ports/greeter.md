# Porting GNOME's login screen (gnome-shell 48.7, checked against main at 119761e55a61)

The porting specification of `atomos-greeter`, `atomos-greeter-model`
and `atomos-login-client` ([the playbook](../porting.md), step 0.2): which upstream is ported and
why, the map of its parts to Rust modules, the login screen's states, what
is dropped, where the port departs (**F**: a weakness the port fixes;
**D**: a departure that waits for a product decision or another row), its
translations and what waits. How the greeter, the daemon, the session and
the lock fit together is [the login](../login.md); this page is the
greeter's.

## 1. Which upstream

GNOME's login screen is gnome-shell in its `gdm` mode: the dialog in
`js/gdm/loginDialog.js`, the prompt in `js/gdm/authPrompt.js`, the
person's picture and name in `js/ui/userWidget.js`, the list of other ways
in in `js/gdm/authList.js`, GDM's conversation in `js/gdm/util.js`, and the
top bar of `js/ui/panel.js` with the clock, the accessibility menu and the
system menu. GDM itself -- its daemon, its workers, its D-Bus interfaces --
is not ported: [the login daemon](../login.md) is atomos's own.

The port reads `main` at **119761e55a61** (2026-12-21, 51.1) and 48.7,
the version Debian 13 ships, whose catalogues translate its words. Where
`main` behaves better it takes `main`'s behaviour: a message held for two
seconds at least (merge request 4054, F3) and the entry emptied at once on
a failure (F4). Its words are 48.7's, which every catalogue of Debian's
translates: `main`'s Back and Submit buttons beside the entry have no
translation there yet, and wait (D4).

| | |
|---|---|
| Program | `atomos-greeter`, in `/usr/lib/atomos`; its command line is its tree's (`atomos_greeter::command_line`): `--login-socket=PATH`, the login daemon's socket, which its unit names; it answers `--help` and `--version`, and refuses any other command line with the usage status 2 |
| Domain | `atomos-greeter` |
| Upstream licence | GPL-2.0-or-later |
| Port's licence | GPL-3.0-or-later (decision 0103) |

It is no app: no desktop entry, no application ID, no about dialog. It is
a unit of the system manager of its own, `atomos-greeter.service`, run as
the account `atomos-greeter` in that account's session slice
(`user-<uid>-session.slice`), and the one client of the compositor in
greeter mode. It connects to the login daemon itself, at the socket its
command line names (`--login-socket PATH`,
`/run/atomos-login/de.ts13.atomos.Login`), and reaches the compositor as
any GTK program does, by `WAYLAND_DISPLAY`, which its unit sets. The
daemon answers it by its unit, and the compositor in greeter mode serves
it by its unit (block greeterunit, 2026-12-25): no descriptor is handed
to it.

## 2. Architecture map

```text
  compositor, greeter mode                       atomos-login
  +-----------------------------------+          +----------------------+
  | serves one client: a process of   |          | de.ts13.atomos.Login |
  | the unit atomos-greeter.service   |          |  ListPeople, Begin,  |
  +-----------------^-----------------+          |  Answer, Cancel,     |
                    | Wayland, at                |  StartSession        |
                    | WAYLAND_DISPLAY            | the greeter judged   |
                    |                            | by its unit          |
                    |                            +----------^-----------+
  atomos-greeter (atomos-greeter.service)                   | --login-socket PATH
  +-----------------|---------------------------------------|----------+
  | program.rs   the daemon connected, GTK started, the end |          |
  | atomos-login-client: connection.rs, the socket on       | Varlink  |
  |   GLib's loop: calls written, replies read -------------+          |
  | greeter.rs   events into the model, its reactions out              |
  |                 |                         ^                        |
  |                 v                         |                        |
  |   atomos-greeter-model: conversation.rs (the state machine),       |
  |   reply.rs (a reply read for its call, bounded), people.rs,        |
  |   text.rs (the messages)                                           |
  |                 |                         ^                        |
  |                 v  screens                |  what the person did   |
  | window/  the top bar, the list, the pages                          |
  | atomos-login-client: prompt/ the prompt, password_buffer/ its      |
  |   secret, kept and masked                                          |
  | clock.rs, power.rs (logind on the system bus)                      |
  +--------------------------------------------------------------------+
```

| Upstream part | What it holds | Rust target |
|---|---|---|
| `loginDialog.js` `LoginDialog` | the list, "Not listed?", the user selection box, the switch between list and prompt | app `window/` (the pages and the list), model `conversation.rs` (when each is shown) |
| `loginDialog.js` `UserList`, `UserListItem` | a person's row: avatar and name, ordered | app `window/` (`set_people`), model `people.rs` (the order, the name shown) |
| `authPrompt.js` `AuthPrompt` | the entry, its hint, the spinner, the message, the cancel button, Caps Lock's warning (GTK's own, D5) | client `prompt/` and `password_buffer/`, model `conversation.rs` (`Screen`) |
| `userWidget.js` `UserWidget` | the person's picture and name | client `prompt/` (an avatar of initials, D1) |
| `util.js` `ShellUserVerifier` | GDM's conversation: the prompts, the messages, failures, retries, the session opened | model `conversation.rs` and `reply.rs`, client `connection.rs`, app `greeter.rs` |
| `authList.js` `AuthList` | a choice among GDM's other ways in (smartcards, fingerprints) | dropped (section 4) |
| `panel.js` gdm mode | the top bar: the clock in the middle, the power menu at the end | app `window/`, `clock.rs` |
| `status/system.js`, `misc/loginManager.js` | restart and power off through logind | app `power.rs` |
| `status/accessibility.js` | the accessibility menu | dropped (D3) |

## 3. The login screen

One state machine holds every state of the screen, the model's
`Conversation`; the window and the connection hold none of their own. Each
event -- a reply read, the connection lost, the person's choice, an answer
confirmed, Escape, time passed -- goes into it, and its reaction comes out:
at most one call, and the screen, whenever what is shown changes.

```text
            ListPeople
 Listing ---------------> People <------------------------------------+
                           |  ^  \ "Not listed?"                      |
                 a person  |  |   v                                   |
                 chosen    |  |  Naming --(an account typed)--+       |
                           v  |                               v       |
                      Beginning(person) <--- Begin(account) --+       |
                           |   ^ failure 1, 2: asked again at once    |
             a step with   |   |                                      |
             a prompt      v   |                                      |
                      Asking --(answer)--> Judging --failure 3--> Reading
                        |                    | no prompt, no notes     |
                 Escape | Cancel             v                         |
                        v               Starting --StartSession-->  Started
                   Cancelling                                         (end)
 LockedOut(seconds): Waiting, a second at a time, then Begin again.
 ListPeople answered Unavailable: Unlisted ("The accounts cannot be read
 just now", 5 s) --> Relisting (ListPeople again, shown alike) --> People.
 The connection lost, or a reply no call is answered with:
 Unavailable ("Authentication error", read) --> Gone (exit 69).
```

- **What PAM says is shown as PAM says it.** A secret prompt is the
  password entry, a visible one an entry that shows what is typed; the
  prompt's words are the entry's hint -- "Password" translated where PAM
  asks `Password:`, its own words without the colon otherwise; information
  and errors are the message line, an error in the warning colour. The
  greeter asks no start PIN, as no machine has one (decision 0080, amended
  2026-12-30; roadmap M8.66); a PAM module that asks for a PIN of its own
  is shown as it asks, as any prompt is. A
  sign-in with Identity is a PAM conversation with Identity's Unix client
  (roadmap M6.14), shown as any other: nothing in the greeter is
  Identity's.
- **The entry is emptied on every change of the screen.** `Prompt::show`
  empties both entries and hides a revealed password before it shows
  anything else, and every change of the model's state is a screen: no
  state carries an answer typed in another.
- **The entry is emptied while nobody sees it.** Told its window is
  suspended -- the screen dark or the session away for three seconds,
  xdg-shell's `suspended` -- the greeter empties both entries by the one
  emptying every screen does (`Prompt::empty`), the password buffer's
  bytes wiped. The model is not told: the authentication under way stays
  where it is, a prompt nobody answers ends by its own deadline, which
  runs on while the window is suspended, and an answer awaited ends by
  its reply or its timeout, whose screen empties the entry again. Told it
  is not, the window draws itself anew: the compositor shows the
  greeter's window again only as it draws after its return, never its
  picture from before (`atomos-compositor`'s `desktop::occlusion`).
- **A password is kept, never copied.** The password entry types into the
  client's `PasswordBuffer`, not GTK's: what the person types is kept in
  512 bytes reserved once (PAM's longest answer) in memory that is wiped
  where text is taken away and when it goes; GTK reads a mask of as many
  characters while the text is hidden -- it draws a hidden text by its
  length alone -- and every listener of an insertion is told the mask.
  The answer is lent from there, borrowed, as it is confirmed, written by
  `atomos_varlink`'s `secret_call` straight into memory that is wiped
  when it goes, queued in memory that is wiped once sent, and the next
  screen empties the entry. What stays, and is said: while the person
  shows the password (the peek icon), GTK reads and copies it as it does
  any text on the screen; and GTK's input path holds each typed piece
  briefly on its way into the buffer -- the input method's commit, a
  key's text -- which no safe binding reaches. A visible answer is on the
  screen, and read as GTK gives it.
- **No session without `StartSession`'s success.** `StartSession` is
  called only after a step without a prompt that answers the call awaited
  -- at once where it holds no note, once its notes are read otherwise --
  and the greeter ends as started only on its success.
- **Fail closed.** The connection ended, a reply that does not come within
  60 seconds, a reply where no call awaits one, a reply in another call's
  shape or with an error the call is never answered with, a second
  message beside the reply awaited, a call from the daemon, a reply that
  says more follow, a message longer than 64 KiB:
  each ends the attempt with "Authentication error", the entry empty and
  closed, the cause said to the journal, and then the greeter, with exit
  code 69 -- its unit starts it again, and the new greeter connects anew.
  So does a greeter whose command line names no absolute path of the
  daemon's socket, or that finds nobody listening there: it says why to
  the journal and ends with 69 before GTK opens anything.
- **The wait is counted down.** `LockedOut(seconds)` shows "Too many
  failed attempts. Try again in m:ss." a second at a time, with the entry
  closed, and asks again at its end; Escape leaves it for the list. A
  screen reader is told the wait once, as it begins.
- **A prompt waits 100 seconds.** A prompt left unanswered that long is
  cancelled and the list shown again, within the daemon's own wait for an
  answer (120 s) and its bound on a silent connection under way (150 s):
  the attempt ends as going back ends it, never as a lost connection.

## 4. Dropped, and why

- **GDM's other ways in** (`authList.js`; smartcards, fingerprints, the
  `org.gnome.login-screen` keys that switch them): atomos's way in is the
  login daemon's PAM conversation; any other is a PAM module, whose
  prompts the greeter shows as it shows any.
- **The session menu**: atomos has one session, the desktop; there is no
  other to choose.
- **The banner and the disable-user-list keys**: they are `dconf`
  settings of GDM's; a machine's configuration says the same through its
  project (roadmap M22.17's wiring).
- **The wiggle of a failed entry**: the desktop's one motion (decision
  0257) has no shake; the failure is said by the message line, and to a
  screen reader.
- **Suspend in the power menu**: the row asks for restart and power off.

## 5. Departures

- **F1. A connection that cannot be lost unseen.** GDM's shell talks to a
  daemon on the system bus and reconnects; the greeter makes one
  connection, once, and ends where it is lost, so that its unit starts a
  greeter that makes a fresh one rather than an attempt left half under
  way.
- **F2. Every reply held to its call.** A reply is read for the call
  awaited and refused where the call cannot be answered with it; what it
  carries is cut to what a person can be shown -- 512 people, the last 32
  notes, 512-byte texts marked where cut, an hour's wait -- and never
  refused for its length, which would keep a person whose stack says much
  out for good; `read_login_reply` fuzzes that reader.
- **F3. A message read before it goes.** The line of a third failure, a
  refused session or a lost connection, and the notes before a session,
  stay for 48 ms a character, two seconds at least, as `main` holds them
  (merge request 4054), and 20 seconds at most, so that the session they
  precede is asked for while the daemon still waits.
- **F4. The entry emptied at once**, on a failure as `main` does, and on
  every other change too (section 3).
- **F5. An empty secret is not sent.** A stray Enter in an empty
  password entry is no guess: the daemon counts every failed attempt
  (decision 0270). A visible prompt may be answered empty ("press Enter").
  Whether anything is typed is told by the entry's length: no copy of the
  password is made to tell it.
- **F6. Every control named.** The power menu, the back button, the
  entries and the rows each carry their accessible name, the menu's inner
  button too (`atomos_desktop_kit::accessible`); a new message is announced to a
  screen reader as it is shown, a wait once.
- **F7. Nothing typed outlives the dark.** gnome-shell runs in the
  compositor and is never told it is suspended; its prompt keeps what was
  typed while the screen is off, and shows it when it is lit. The greeter
  is a client, told, and wipes it (section 3); its compositor shows no
  picture of it from before the dark.
- **F7. A list that cannot be given just now is waited out.** Where
  systemd's user database does not answer the login daemon, its list is
  answered `Unavailable` (decision 0317 point 4): the greeter says that the
  accounts cannot be read just now, asks again every five seconds on the
  connection it keeps, and never ends for it, so that its unit's start
  limit is not spent on an outage; gnome-shell's login screen, whose list
  is AccountsService's, has no such state.
- **D1. The avatar is the name's initials.** GDM shows AccountsService's
  picture, else a generic icon; atomos has no AccountsService (roadmap
  M12.1), and the desktop's polkit dialog shows initials as well.
- **D2. Dark only.** gnome-shell's login screen is dark whatever the
  person's style, and so is the port: its pictures are dark alone, where
  the block asked for light ones too.
- **D3. No accessibility menu.** Nothing for blind, deaf or otherwise
  disabled people is built (the owner, 2026-12-26, D-20261226-1638): the
  top bar has no accessibility menu, so neither large text nor high
  contrast, which the port's menu offered until then, nor the screen
  reader, zoom, the screen keyboard or the keyboard's and pointer's aids.
- **D4. No Back and Submit buttons.** `main`'s buttons have no
  translation in Debian's catalogues yet; the back button and Enter do
  what they do.
- **D5. Caps Lock said by GTK's entry.** GTK's password entry shows its
  own indicator while Caps Lock is on, as every password entry of the
  desktop does; gnome-shell's entry has none and puts "Caps lock is on"
  under it. One warning, not two.

**Restart and power off.** logind's polkit defaults in Debian's systemd 257
let the active session's processes power off and restart outright --
`org.freedesktop.login1.power-off`, `reboot` and their `-multiple-sessions`
forms are `allow_active=yes`, `auth_admin_keep` for inactive and other
sessions -- while ignoring an inhibitor asks an administrator
(`power-off-ignore-inhibit`, `auth_admin_keep`). The greeter's session is
the seat's active one, and it has no polkit agent: an act is offered only
where logind's `CanPowerOff` or `CanReboot` answers `yes`, asked without
interaction after the person confirmed it, and a refusal is said to the
journal.

## 6. Translations

Every message is the model's (`text.rs`), and every catalogue is taken
over by context and identifier from gnome-shell 48.7's and, for the
clock's format, gnome-desktop 44.3's, as Debian ships them, read back with
`msgunfmt` as a developer's step; the desktop shell's catalogues are made the same
way. The messages new in the port -- the wait counted down, a refused
session and the accounts that cannot be read just now (decision 0317
point 4) -- are translated too: every language of `po/LINGUAS` translates
every message, as R9.5 says.

`tests/translations.rs` holds the template, the catalogues and the list
to the sources.

## 7. What waits

- **The compositor's greeter mode** -- built (2026-12-25, block
  greeterunit, roadmap M22.366): the greeter is the unit
  `atomos-greeter.service` of the account `atomos-greeter`, its compositor
  serving it alone on a socket in its unit's runtime directory, the login
  daemon answering it by its unit; its account and PAM service are laid.
  What stays the wiring's (block greeter2): the boot to the login screen
  and the daemon's unit.
- **The hand-over** (block greeter2, the acceptance of its QEMU case;
  roadmap M22.366, 2026-12-26): the person's session started, the
  greeter's last frame cross-faded by the person's compositor (the owner,
  2026-12-22, question 14.9: one compositor per session).
- **The budgets** (block 46-loginsuites): the time from the greeter's
  start to its first frame, and from Enter to the session.
- **The lock screen's client** (M22.11, built as `atomos-shell lock` by
  M22.109), which shows the same prompt over the same connection,
  `atomos-login-client`'s, for its own person.
