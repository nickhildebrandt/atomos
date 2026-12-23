# Porting GNOME Shell's polkit agent (main at 119761e55a61)

The porting specification of `atomos-polkit-agent` and
`atomos-polkit-agent-model` ([the playbook](../porting.md), step 0.2):
which upstream is ported and why, the map of its parts to Rust modules, the
dialog, its translations, what is dropped, and where the port departs
(**F**: a weakness the port fixes; **D**: a departure that waits for a
product decision or another row). How the agent authenticates, and how the
compositor will start it, is [decision 0244](../../decisions/0244-the-polkit-agent-asks-polkit-s-socket-activated-helper.md).

## 1. Which upstream

GNOME Shell keeps its polkit agent inside the shell: the dialog in
`js/ui/components/polkitAgent.js` (474 lines), the registration and
the requests in `src/shell-polkit-authentication-agent.c` over polkit's
`libpolkit-agent-1`. The port follows `main` at **119761e55a61**
(2026-12-21), the newest code and the newest catalogues.

| | |
|---|---|
| Program | `atomos-polkit-agent`, in `/usr/lib/atomos` |
| Domain | `atomos-polkit-agent` |
| Upstream licence | GPL-2.0-or-later |
| Port's licence | GPL-3.0-or-later (decision 0103) |

It is no app: no desktop entry, no application ID, no about dialog. It is a
component of the session, started by the compositor (decision 0244, point
7), as GNOME Shell's agent is a part of the shell.

## 2. Architecture map

polkitd calls the agent (`BeginAuthentication`, `CancelAuthentication`) on
the system bus; the agent judges the caller and the subject, queues the
request and shows the dialog; the conversation speaks to polkit's helper
on `/run/polkit/agent-helper.socket` -- the account, the cookie, then one
answer per prompt -- and the helper, as root, tells polkitd the outcome
(`AuthenticationAgentResponse2`); polkitd then ends the agent's call.


| Upstream part | What it holds | Rust target |
|---|---|---|
| `shell-polkit-authentication-agent.c` (registration, `initiate`, `cancel`) | `PolkitAgentListener` for the session, one request at a time | app `agent.rs` (GDBus, the calls judged, the queue), `interface.rs` (the interface, the calls read), `session.rs` (the agent's session, a subject placed in it) |
| `polkitAgent.js` `AuthenticationDialog` | the dialog, the session's signals, retry | app `authentication.rs` (a request's conversation), `dialog/` (the window), model `conversation.rs` (what each line does), `accounts.rs` (the identity chosen first and its name), `text.rs` (the messages) |
| `polkitAgent.js` `AuthenticationAgent` | the queue, the dialog's end (held while locked: the compositor's, decision 0244) | app `agent.rs` |
| `libpolkit-agent-1` `PolkitAgentSession` | the set-user-ID helper started and spoken to | model `helper.rs` (the line protocol), app `helper.rs` (the socket) |

## 3. The dialog

Upstream's order, on libadwaita's dialog, 400 pixels wide: the title
"Authentication Required", polkitd's message, the avatar of 96 pixels, the
name ("Administrator" for root), the entry (its hint PAM's prompt, a
password hidden with a peek icon), PAM's error in the error colour, PAM's
information dimmed, Cancel and Authenticate. The pictures are the window
tests' references, `crates/atomos-polkit-agent/tests/golden/`.

## 4. Departures

- **F1. Identities as a list.** Upstream offers the one identity it
  chooses (the person's own, else root, else the first). The port chooses
  the same one first and offers the others in a drop-down.
- **F2. No loop without end.** Upstream starts the helper again after
  every failure, whatever came before; where the helper cannot start, or
  PAM refuses before it asks (`pam_faillock` on a locked account), that is
  a loop without end, each round a new root helper. The port starts it
  again only after an answer was written; otherwise it says the service is
  unavailable, or the failure, once, and leaves Cancel and the identities.
- **F3. An answer the helper would cut.** The helper reads an answer as
  one line of at most 512 bytes; upstream writes what is typed as it is, so
  a longer answer, or one with a line break, reaches PAM cut or as two
  answers. The port refuses it before writing and says why.
- **F4. The subject in the agent's session.** polkitd chooses the agent by
  the subject's session; the port checks the placement again and refuses a
  request for another session (defence in depth, decision 0244, point 6).
- **F5. An answer cleared.** The entry is emptied as the answer is taken,
  the agent's own copies are cleared once written (`zeroize`), and the
  answer never reaches a bus or the journal; the copy GLib hands out of the
  entry is freed uncleared, which no safe binding reaches.
- **F6. polkitd followed.** Upstream's library registers again when
  polkitd comes back; so does the port, and it ends every request of the
  polkitd that left. It answers polkitd's account (`polkitd`) alone, and at
  most 16 requests wait behind the dialog shown.
- **D1. The avatar is the name's initials**, and a user without a password
  is not asked to confirm: both need AccountsService (roadmap M12.1).
- **D2. The echoed prompt keeps its peek icon.** GTK's password entry hides
  what is typed when its icon is taken away, so an echoed prompt shows what
  is typed with the icon left, which hides it again.

## 5. Translations

Upstream's catalogues, merged into the port's template by (context,
msgid): every language that translates every message is in `po/LINGUAS`;
the messages new in the port ("Authentication is not available: ...",
"This answer cannot be given: ...", "Identity") are listed in
`po/untranslated.tsv` until a translator gives them.

## 6. What waits

- polkit 128 on a machine with a desktop session, built from Debian's source with its
  helper socket and without the set-user-ID helper (decision 0244, block
  polkit128).
- The compositor starting the agent as its trusted prompt (M22.3's
  components), and the desktop module laying the program and its
  catalogues.
- The QEMU step: a `pkexec`-style action prompted and answered, once the
  three above stand.
