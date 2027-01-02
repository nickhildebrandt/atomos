# 0244 -- The polkit agent asks polkit's socket-activated helper, and runs as the compositor's prompt role

**Date:** 2026-12-21 · **Status:** amended; accepted (block polkitagent; polkit 128
built from Debian's source by block polkit128, the coordinator 2026-12-22)
· **Paragraphs:** §3, §12c
· rulebook R14.1, R18.6, R22.34, R22.35, R22.37, R22.38 · roadmap M22.13,
M12.1, M22.16 · **Builds on:** [0150](0150-atomos-dbus.md) (GDBus in a
GLib process), [0216](0216-a-peer-s-identity-by-its-pidfd.md) (a process
of a session found one way) · **Amended by:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: the dialog drawn by atomos's own library

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736): point 4's dialog keeps GNOME
> Shell's look and conversation, and is drawn by atomos's own user interface
> library on the graphics card (D-20261226-1714), no longer on GTK 4 and
> libadwaita; the agent then speaks the system bus through `atomos-dbus`, as
> every atomos program does (0150 as amended the same day). The block
> uipromptview carries it; until it lands, point 4 holds as written.

> **Amended 2027-01-02** (block polkitagentout; D-20261224-0210,
> D-20261226-1736; [0297](0297-one-protected-dialog-for-every-secret-and-approval.md)
> point 4, proposed: no agents): point 4's program is removed whole --
> `atomos-polkit-agent`, its GTK dialog, its registration with polkitd,
> its speech with polkit's helper, its tests, translations and journal
> messages. No image carried it and no polkit daemon ships, so nothing
> can register an agent; atomos's own authority, not yet landed (block
> 01-authority, M4.125), is to answer the agents' methods `NotSupported`.
> Its model, `atomos-polkit-agent-model`, keeps GNOME Shell's
> conversation, the identities named and the dialog's messages for the
> protected dialog (roadmap M22.229), which renames it; polkit's helper
> protocol (`helper`) and the bounds of polkitd's request (`request`) left
> with the program, and with them the fuzz targets `read_polkit_helper` and
> `check_polkit_request`. The dialog's look and its references are read
> from develop at f5500f95ea8 (`crates/atomos-polkit-agent/src/dialog/`,
> `tests/golden/`).

## Context

Row M22.13 asks for the polkit agent of a person's session: the dialog in
which a person authenticates when a program of theirs asks polkit for an
action that needs it -- `pkexec`, udisks mounting a disk, systemd starting
a unit. GNOME Shell has it in its own process (`js/ui/components/
polkitAgent.js` over `shell-polkit-authentication-agent.c` and polkit's
`libpolkit-agent-1`). M12.1 plans polkit 127 or later with its
socket-activated helper and claims that no polkit binary is set-user-ID
(desktop-quality SE-33); Q-364 makes elevation run0, nothing
set-user-ID.

How an agent authenticates, read from polkit 128's sources:

- polkitd hands a request to the agent of the subject's session by
  `BeginAuthentication(action, message, icon, details, cookie,
  identities)`. The agent must never tell polkitd the person is
  authenticated itself: polkitd takes `AuthenticationAgentResponse2` from
  **root alone** ("Only uid 0 may invoke this method",
  `polkitbackendinteractiveauthority.c`), with the cookie, the identity and
  -- from the socket-activated helper -- the agent's pidfd and user.
- That root party is polkit's helper, `polkit-agent-helper-1`. It reads the
  account and the cookie, runs PAM's `polkit-1` service with the agent as
  its conversation over a line protocol, and on success tells polkitd.
  - **Set-user-ID**, started by the agent with the account as an argument
    (polkit up to 126; still the fallback in 127 and 128).
  - **Socket-activated** (polkit 127 and later): systemd listens on
    `/run/polkit/agent-helper.socket` (`Accept=yes`) and starts one
    hardened helper per connection (`NoNewPrivileges=yes`,
    `ProtectSystem=strict`, `PrivateNetwork=yes`, `RestrictSUIDSGID=yes`,
    ...). The agent connects and writes the account and the cookie; the
    helper takes the agent's identity from the socket (`SO_PEERPIDFD`,
    `SO_PEERCRED`), so polkitd binds the answer to the agent's process.

**Debian trixie's polkit is 126-2** (checked 2026-12-21 against the
archive's sources and the build machine's packages): `polkitd` and
`polkit-agent-helper-1` **set-user-ID root**, no socket unit, no socket in
`libpolkit-agent-1`. Its helper carries CVE-2026-4897 (an unbounded
cookie line read by the set-user-ID helper, a local denial of service),
which Debian's security tracker marks `<no-dsa>` for trixie and which
polkit 128 fixes (with CVE-2026-85498, a flaw the first fix brought in;
forky and sid have 128-1). Everything else the agent speaks --
`RegisterAuthenticationAgent`, `BeginAuthentication`,
`CancelAuthentication` -- is the same in 126 and 128.

## Decision

1. **The agent authenticates through polkit's socket-activated helper and
   no other way.** It connects to `/run/polkit/agent-helper.socket`,
   writes the account and the cookie, reads the helper's lines and writes
   each answer back (`atomos-polkit-agent-model::helper`). It never starts
   a program: the set-user-ID helper is an external command (§3) and a
   set-user-ID binary (SE-33, Q-364), and is never started, also not as a
   fallback. Where the socket cannot be reached, the dialog says the
   service is unavailable.
2. **Not the login daemon's PAM path.** `atomos-login` is a service
   account without root by design (M22.16), and polkitd answers root
   alone; making it root, or giving polkitd a second way to hear an
   authentication, would put two programs on one job and a password
   verifier beside the bus -- against "one job and least privilege per
   program" and against polkit's own design. polkit's helper is the
   established implementation; the agent reaches it as an ordinary
   socket client.
3. **Trixie's polkit 126 is not enough.** Registration works with it, the
   authentication does not: it has no socket helper. The desktop machine
   needs polkit 127 or later -- 128, for its helper fixes -- with the
   socket units enabled and the set-user-ID bit of
   `polkit-agent-helper-1` never shipped. M12.1, which the owner decided,
   already asks for exactly that ("polkit 127+ with the socket-activated
   helper", "no polkit binary setuid"), so it is built from Debian's newer
   source in the build sandbox, as OpenZFS and Suricata are
   ([§12c](../../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions);
   block polkit128, the coordinator 2026-12-22); the agent is built for it
   now and fails closed without it.
4. **A program of its own, GDBus.** `atomos-polkit-agent`, in
   `/usr/lib/atomos` with the desktop's other internal programs, speaks
   the system bus through GDBus (decision 0150, R14.1), and shows GNOME
   Shell's dialog on GTK 4 and libadwaita. Its model,
   `atomos-polkit-agent-model`, holds the helper protocol, the request's
   bounds, the identities' names, the subject's placement and GNOME
   Shell's conversation, without GTK, fuzzed.
5. **Bound to the person's session.** The agent finds its session as a
   process of a session is found (decision 0216, `atomos-peer`): an open
   session of its own user, class `user`, opened through the PAM service
   `atomos-desktop`, whose scope lists its process -- else it does not
   start (exit 69). It registers for that session
   (`unix-session`, its ID), which polkitd checks against the caller.
6. **Who it answers.** A call is carried out only for the connection that
   took the agent's registration and owns `org.freedesktop.PolicyKit1` at
   the time of the call, running as polkitd's account -- `polkitd`, the
   user polkit's build and the system bus's policy for its name give it
   (`User=polkitd`; uid 997 on the build machine), looked up in the account
   database; anything else is refused with polkit's `Failed`. Where polkitd
   leaves the bus, every request ends, withdrawn, and where it comes back,
   the agent registers with it again, as polkit's agent library does; one
   that refuses the agent ends it (exit 69). At most 16 requests wait
   behind the dialog shown; more are refused. A request is shown only
   for a subject in the agent's session, placed as polkitd places it --
   the process's group in the session's scope, or in the person's service
   manager while the session is their display session
   (`sd_pid_get_session`, `sd_uid_get_display`) -- and refused for another
   session, another person, the system, a subject not named or ended. An
   answer goes to the helper's socket alone, never to a bus or a journal
   line; the entry is emptied as it is taken, and the agent's own copies
   are cleared once written (the one GLib hands out of the entry is freed
   uncleared, beyond a safe binding's reach).
7. **The compositor starts it as the role of its trusted prompt** (the
   decision; the compositor's lane wires it):
   - started by the compositor from its absolute path on a pre-connected
     Wayland socket (`WAYLAND_SOCKET`), as every shell component is
     (R22.34), in the session's scope, so that it is the session's
     process polkitd and the agent itself require; restarted under the
     components' budget (R22.38);
   - its surface is the **trusted prompt**: every output dimmed and the
     secure badge shown while it is up (R18.6), the keyboard its alone,
     never in a capture (R22.37), its entry never handed to an input
     method (SE-31);
   - not shown while the session is locked: the prompt waits for the
     unlock, as GNOME Shell's does (`sessionMode.isLocked`);
   - the start itself is the compositor's clause of §3, which R22.34 says
     is written when M22.3 builds the components' start.

## GNOME Shell's agent, ported, and where it departs

Kept: the title and polkitd's message, the avatar and name ("Administrator"
for root), the entry hidden until PAM asks and its hint PAM's prompt
("Password" translated where PAM asks `Password:`), PAM's error and
information each replacing the other, "Sorry, that didn't work. Please try
again." on a failure unless PAM's own error shows, the helper asked again
for the same identity after a failed answer, the dialog shown only once the
helper asks or says something (`_ensureOpen`), Cancel and Escape, one
request at a time.

Departures:

- **A list of identities** where polkitd offers more than one, GNOME
  Shell's choice first (the person's own, else root, else the first);
  GNOME Shell offers that one alone.
- **No endless loop.** GNOME Shell starts the helper again after every
  failure. Here it is started again only after an answer was written: a
  conversation that ends before the helper said a word -- the socket
  unreachable, PAM unable to start, polkitd refusing the helper -- is the
  service unavailable, said once; one that fails after PAM spoke with no
  answer given -- `pam_faillock` refusing a locked account before it asks,
  a helper that dies while it asks -- says the failure and stops, leaving
  Cancel and another identity. Upstream loops there without end, each
  round a new root helper.
- **An answer the helper would cut is refused** before it is written:
  longer than PAM's 512 bytes, or with a line break, which the helper reads
  as the next answer.
- **The avatar is the name's initials**: atomos has no AccountsService,
  whose picture GNOME Shell shows, nor its "no password" mode, which GNOME
  Shell asks to confirm; both wait for M12.1's AccountsService.

## Alternatives

- **The set-user-ID helper**, as polkit 126 has it: an external command
  (§3) and a set-user-ID root binary reading a line from an unprivileged
  caller (CVE-2026-4897 is in that read), against SE-33 and Q-364.
- **The login daemon authenticates**: polkitd would not hear it (root
  alone), or the daemon would become root; refused above.
- **The agent inside the compositor**, as GNOME Shell has it inside the
  shell: a password typed into the process that holds every client's
  input and the GPU; a separate, restartable process is R22.38's.
- **`libpolkit-agent-1` through its C library**: a second D-Bus stack and
  GObject's agent beside GDBus, and polkit 126's library has no socket
  client; the protocol is twelve lines of grammar, fuzzed here.

## Consequences

- Rows left (M22.13): polkit 128 on the desktop machine with the socket
  units and without the set-user-ID bit (block polkit128); the compositor
  starting the agent as its prompt role; the desktop module laying the
  program and its catalogues; the QEMU step of a `pkexec` prompt
  answered, which needs all three. Its first step speaks to the real
  socket-activated helper of that build, and replaces the window tests'
  fake helper -- written from polkit 128's sources, which it quotes -- as
  the proof of the protocol.
- Realtime audio (media1, M22.100) waits for the same polkit.
- The agent's journal says what was asked, refused and how it ended --
  the action and the subject's process, never an answer or a cookie.

## Where polkit 128 comes from

Settled without a question (the coordinator, 2026-12-22): M12.1 already
asks for polkit 127 or later with the socket-activated helper and no
set-user-ID polkit binary, and Debian 13 ships 126. polkit is therefore
built from Debian's own 128-1 source package (forky and sid) in the build
sandbox -- Debian's packaging and patches, its signed archive as the
source -- with the socket units enabled and `polkit-agent-helper-1`
installed without its set-user-ID bit, as its own block (polkit128).
trixie's 126 cannot authenticate through the agent, and its helper's
CVE-2026-4897 stays open there.

## Amended 2026-12-22: the subject placed by `atomos-peer`

Point 4's model no longer holds the subject's placement. A process's
control group file is read by one reader, `atomos-peer`'s `unit::group`
(decision 0216, amended the same day), which places the subject in a
session's scope (`Group::session`) or in a unit of the person's manager
(`Group::manager`); the agent's `session` module asks it, and the
model's `placement` is deleted. The judgment of point 6 is unchanged,
but for one case it now refuses: a subject in a group of the person's
manager that is no unit's -- the manager's own group or one of its
slices, which hold no process of a unit -- is not taken for the
manager's.
