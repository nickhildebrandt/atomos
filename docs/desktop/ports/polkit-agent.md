# Porting GNOME Shell's polkit agent (main at 119761e55a61)

The porting specification of `atomos-polkit-agent-model` ([the
playbook](../porting.md), step 0.2): which upstream is ported and why, the
map of its parts to Rust modules, the dialog, and where the port departs
(**F**: a weakness the port fixes; **D**: a departure that waits for a
product decision or another row).

**The program is gone (2027-01-02, block polkitagentout; D-20261224-0210).**
There are no agents on atomos ([decision
0297](../../decisions/0297-one-protected-dialog-for-every-secret-and-approval.md),
point 4), and GTK leaves atomos ([decision
0393](../../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)):
`atomos-polkit-agent` -- the agent on the system bus, its GTK dialog, its
speech with polkit's helper, its tests, references and catalogues -- is
removed whole, and with it the model's helper protocol (`helper.rs`) and
the bounds of polkitd's request (`request.rs`). The model stays for the
protected dialog (roadmap M22.229), which renames it. What was built is
read from develop at **f5500f95ea8**: the program's crate,
`atomos-polkit-agent`, with its dialog (`dialog/mod.rs` and `dialog.ui`)
and its references (`asking`, `failed`, `german`, `identities`,
`informed`, `unavailable`), which the user interface library's prompt view
(uipromptview) takes its reference from.

## 1. Which upstream

GNOME Shell keeps its polkit agent inside the shell: the dialog in
`js/ui/components/polkitAgent.js` (474 lines), the registration and
the requests in `src/shell-polkit-authentication-agent.c` over polkit's
`libpolkit-agent-1`. The port follows `main` at **119761e55a61**
(2026-12-21), the newest code and the newest catalogues.

| | |
|---|---|
| Crate | `atomos-polkit-agent-model` |
| Upstream licence | GPL-2.0-or-later |
| Port's licence | GPL-3.0-or-later (decision 0103) |

## 2. Architecture map

| Upstream part | What it holds | Rust target |
|---|---|---|
| `polkitAgent.js` `AuthenticationDialog` | the dialog, the session's signals, retry | `conversation.rs` (what each of PAM's messages and each act of the person does), `accounts.rs` (the identity chosen first and its name), `text.rs` (the messages) |

## 3. The dialog

Upstream's order, on libadwaita's dialog, 400 pixels wide: the title
"Authentication Required", polkitd's message, the avatar of 96 pixels, the
name ("Administrator" for root), the entry (its hint PAM's prompt, a
password hidden with a peek icon), PAM's error in the error colour, PAM's
information dimmed, Cancel and Authenticate. The removed program's
references hold it (f5500f95ea8, above).

## 4. Departures

- **F1. Identities as a list.** Upstream offers the one identity it
  chooses (the person's own, else root, else the first). The port chooses
  the same one first (`accounts::chosen`) and offers the others.
- **F2. No loop without end.** Upstream starts the conversation again
  after every failure, whatever came before; where the service cannot
  start, or PAM refuses before it asks (`pam_faillock` on a locked
  account), that is a loop without end. The port starts it again only
  after an answer was written; otherwise it says the service is
  unavailable, or the failure, once, and leaves Cancel and the identities.

## 5. What waits

The protected dialog (M22.229) renames the model, asks it for the
authority's questions through the login daemon, and draws it with the
user interface library (M22.564).
