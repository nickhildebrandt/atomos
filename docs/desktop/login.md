# The login: the daemon, the greeter, the session and the lock

How a person comes to their session on an atomos Desktop, and how the
locked session is opened again (roadmap M22.16, M22.17, and the lock's
share of M22.11). GNOME does this with GDM: a privileged daemon, a
gnome-shell in greeter mode, and gnome-session. atomos does it with a small
daemon of its own, an unprivileged GTK 4 greeter in the compositor's
greeter mode, and system units, as the owner decided on 2026-12-18
(desktop-quality DQ-3, DQ-12, DQ-18; rust-desktop §6).

What is built and what still waits is said at the end, plainly.

## The parts

```text
  atomos-greeter.service: its logind session    atomos-login (service account,
  (class greeter, PAM service atomos-greeter)   group shadow)
  +-------------------------------------+       +------------------------------+
  | compositor, greeter mode (leader)   |       | ListPeople, Begin, Answer,   |
  |   | connects, hands the connection  | Varl. | Cancel, StartSession         |
  |   v                                 | ink   |   |                |         |
  | greeter (GTK 4) --------------------+------>|   v                v         |
  +-------------------------------------+       | Linux-PAM      systemd:      |
                                                | /etc/pam.d/    StartUnit     |
  atomos-desktop@alice.service: its session     | atomos-login   (polkit: this |
  (class user, PAM service atomos-desktop)      |                template only)|
  +-------------------------------------+       +---------------------+--------+
  | compositor (leader)                 |                             |
  |   | connects, hands it to role Lock |  Begin, for alice only      |
  |   v                                 |                             |
  | lock screen ------------------------+-----> (the same daemon)     |
  +-------------------------------------+ <---------------------------+
                                            started, the greeter ended
```

- **The login daemon**, `atomos-login`: the only part that sees a
  password. It lists the machine's people, runs PAM's transaction for an
  account, counts every failed attempt against the machine's lockout, and
  asks systemd to start the session of the person it authenticated. It
  starts no process of its own as anybody.
- **The greeter**: GNOME's login screen in look and behaviour, a GTK 4
  program that the compositor in greeter mode starts on a pre-connected
  socket, as the one client of that compositor -- in greeter mode there is
  no public Wayland socket at all.
- **The session**: a system unit per person, `atomos-desktop@<account>`,
  with `User=` and `PAMName=`, which opens the logind session -- class,
  seat, the devices the compositor takes -- and runs the person's
  compositor under the unit baseline. It starts while the greeter still
  holds the screen, and the greeter ends only once the person's session
  is in front; at log out the greeter starts before the session ends
  ([the handover](#the-handover), decision 0269).
- **The lock screen**: a role the person's compositor starts on a
  pre-connected socket (desktop-quality SE-17), which takes the lock by
  `ext-session-lock-v1` and asks the same daemon whether its own person's
  password is right. Only the lock role unlocks, and only after the daemon
  said yes (SE-24).

## The handover

The screen changes hands between the greeter's compositor and a person's
without a black frame (decision 0269). Every compositor takes the screen
with the **handover frame** -- black, with the firmware's logo where the
firmware drew it -- and reveals its content through it once a client
draws, or from its first frame where it starts no client of its own to
wait for; it conceals its content behind the same frame before it gives the
screen up. Both sides draw the same picture, so the switch itself changes
no pixel.

The order is one protocol for logging in, logging out and switching
person:

1. **The next holder opens the screen first.** Its session starts away
   from the front and its compositor takes the DRM device through logind.
   The device must never be closed by its last holder in between: the
   kernel then restores its own black framebuffer.
2. **The current holder conceals**: the greeter on the login daemon's
   yes, while the person's session starts; a person's compositor on log
   out, or after locking when switching person.
3. **logind switches** the session in front, at the login daemon's
   request.
4. **The next holder reveals**: its first frame is the handover frame,
   then its content fades in.
5. **The former holder ends**: the greeter after a login, the person's
   session after a log out; a person's session stays, locked, when
   switching.

Not `Conflicts=` with the greeter ended first: that closes the device
before the next holder opens it.

Step 4 for a session that was in front before -- switching back to a
person -- waits for the wiring: until every switch runs through these
steps, a compositor cannot know the handover frame is on the screen when
it comes to the front (a key switches without a concealing), and shows
its content at once rather than a frame of black first.

## The daemon's interface

`io.atomos.Login`, spoken in Varlink -- a JSON object per message, ended by
a NUL -- on `/run/atomos-login/io.atomos.Login`. Its description is
[`io.atomos.Login.varlink`](../../crates/atomos-login/data/io.atomos.Login.varlink),
which `varlinkctl introspect` reads from the daemon itself. The messages are
read and written by `atomos-varlink` (decision 0136), which also answers
`org.varlink.service`; the daemon adds only its interface's methods, their
parameters and its errors.

| Method | Who | What |
| --- | --- | --- |
| `ListPeople` | the greeter | the persons who may log in: account and name |
| `Begin(account?)` | the greeter, naming a person; a lock screen, naming none or its own | starts PAM's transaction; the first step |
| `Answer(answer)` | the caller of `Begin` | the answer to the step's prompt; the next step |
| `Cancel` | the caller of `Begin` | ends the transaction; no guess spent |
| `StartSession` | the greeter | starts the session of the person it authenticated |

A step carries the lines PAM's modules said since the last one, and the
prompt to answer -- a password, or a visible answer; no prompt means the
person is authenticated. An authentication that fails says which way:
`AuthenticationFailed` (a wrong password, or an account that may not log in
now), `LockedOut` with the seconds until the next attempt is taken,
`Unavailable` where it failed closed.

**Who is answered** is the kernel's and logind's word, never the
caller's (`atomos-peer`, decision 0216). The kernel names the process at
the other end by a pidfd (`SO_PEERPIDFD`) and the user it ran as
(`SO_PEERCRED`); logind's records say which session that process is in,
of which class, opened through which PAM service, and which process opened
it. A unit with `PAMName=` does not keep its processes: `pam_systemd`
moves its main process into the session's scope, `session-<id>.scope`,
and everything it starts is born there. The DQ-3 spike proved it on a
booted kiosk: weston, the unit's main process, is the session's leader,
its whole tree is in the scope and none is in the unit's own group. The
scope is not delegated, so no process of the session can make a group of
its own below it, and roles cannot be told apart by their groups.

So the daemon answers **a session's leader**, and nobody else:

- the greeter is the leader of a session of class `greeter` opened
  through `atomos-greeter`, running as the greeter's account;
- a lock screen is the leader of a session of class `user` opened through
  `atomos-desktop`, running as a person of this machine.

The leader is the compositor. It connects to the daemon and hands the
connection to the role it starts, the greeter or the lock screen, as it
hands each role its own pre-connected Wayland socket (desktop-quality
SE-17). The panel, an input method and an app run in the same session, but
none of them is its leader, so none can ask whether a password is right or
spend the machine's guesses. The pidfd names the process that connected
for as long as it is open, and the process must still be there once it is
judged, so a reused number passes nothing. Every connection that is not
answered is closed at once, unanswered, and why is written to the journal.
A QEMU test reads a real kiosk session's records and judges them with this
very matcher.

A connection that says nothing for an answer's time and a step's (150 s)
is ended, and of the eight connections served at once the last is kept
for the greeter: lock screens never keep the machine's screen from it.

## PAM

The service is `/etc/pam.d/atomos-login`: `pam_unix` for `auth` and
`account`. The transaction authenticates and checks the account. A
password that has expired is refused, with what the module says of it,
and is not changed here: `pam_unix` writes the shadow file only as root,
which the daemon is not, so a change it began would always fail. Such a
refusal spends no guess. Then it holds PAM to the account
it was started for: a module that changed `PAM_USER` fails it, so that a
session only ever starts as the person who was asked for.

It **fails closed**, always (SE-24): an answer that does not come within
120 s, a step of PAM's that does not come within 30 s, a conversation
abandoned, a message of a style PAM's standard does not define, a module
that cannot reach what it needs (`PAM_AUTHINFO_UNAVAIL`) -- each ends the
transaction without success. A conversation that failed once stays
failed, so an answer that came too late for its prompt is never taken for
the next one. A transaction that a client gave up runs on until its module
returns. At most eight run at once, and a Begin beyond them is answered
`Unavailable`.

The daemon's own copies of a password are
wiped when they go: the bytes read from the connection, the frame, the
answer handed to PAM, and the answer PAM holds. So are the copies made for
PAM when a later one of the same round could not be made. Three copies
it does not control are not wiped:

- When the JSON string holds an escape sequence, serde_json builds the
  decoded string in a scratch buffer of its own.
- A call the protocol refuses -- a method it does not have, a parameter
  it does not take -- is dropped as serde_json parsed it. A password sent
  under a wrong name stays in freed memory.
- Each PAM module keeps whatever copies it makes itself.

PAM's helpers -- `unix_chkpwd`, a program `pam_exec` runs -- are started
from the daemon's threads and inherit its signal mask, in which `SIGTERM`
and `SIGINT` are blocked: the main thread waits for them. A helper still
running when the daemon is stopped ignores systemd's `SIGTERM` and is
ended by the `SIGKILL` that follows for what is left of the unit. The
helpers `pam_unix` runs end within a moment of their own.

PAM is told who asks: `PAM_RUSER` is the greeter's account or the
person's whose lock screen asks, so `pam_unix`'s line of each failure
tells the greeter from a lock screen.

PAM's binding is `atomos_syscall::pam` (DQ-12): Linux-PAM declared by hand
in `atomos-syscall`'s `raw` module under its preconditions PAM-1 to PAM-5,
the conversation PAM calls back its one function of more than one call.

## The lockout

At most **four failed attempts an hour, for the whole machine** -- every
account and every caller together -- as the storage design gives
atomos's own PAM step (§7.6, roadmap M6.27): below the six an hour the TPM
forgives, so that typing errors never raise the dictionary-attack counter
a person's data and the PIN will share once the TPM verifies the
password.

- A wrong password, an unknown account and a module's own limit count; a
  cancelled attempt, an account refused for another reason and a failure
  of the system's do not.
- An answer is **counted as a failure before PAM sees it**, as the TPM's
  own dictionary-attack counter counts an authorization before checking
  it. The failure is on the disk first, the file and its directory
  synchronised. A verdict that is no wrong guess takes it back. A power
  cut, a crash, or a verdict that never comes in between leaves it
  counted: no guess is ever free.
- A failure that cannot be written is never made into a guess: the answer
  is refused as `Unavailable`. That fails closed, and the daemon's state
  directory is the unit's own, so it does not happen in practice.
- Four answers handed at once take the four places, so parallel
  connections buy no extra guesses. A caller that begins and never answers
  holds none: connections left waiting at a prompt cannot lock the owner
  out.
- The failures are kept in `/var/lib/atomos-login/failures`, written whole
  by a rename: a restart of the daemon or of the machine buys no attempt. A
  file that cannot be read is taken as the limit reached when it is read
  -- the lockout fails closed -- and written anew so: the machine is free
  again a window later, rather than locked at every start.
- A clock set back counts the failures it put in the future as now.

## The daemon's unit, at the baseline

The daemon runs as a **service account of its own**, `atomos-login`
(CONTRIBUTING §12b), a member of `shadow` so that `pam_unix` reads the
hashes itself: no root, no capability, and no set-group-id helper
(`unix_chkpwd`, which `NoNewPrivileges` would void anyway). It reaches only
Unix sockets (`RestrictAddressFamilies=AF_UNIX`, no network), keeps its
failures in its state directory and its socket in its runtime directory,
and starts a session only where polkit allows it:
`org.freedesktop.systemd1.manage-units` for `atomos-desktop@*.service`,
`start` alone, for the account `atomos-login` alone.

**No exception to the baseline.** The daemon reads only its own pidfd's
`/proc/self/fdinfo`, logind's records and the scopes' `cgroup.procs`, which
are everyone's to read, so `ProtectProc=invisible` and `ProcSubset=pid`
stay. The one thing the unit must not set is `PrivatePIDs=`: a caller
outside the daemon's PID namespace has no process ID it can name, and is
refused. The baseline does not set it. The unit is `Type=notify`: the
daemon says `READY=1` once its socket is bound and served, and the
greeter's unit is ordered after it.

## Recovery and the kiosk

- **No getty in normal operation** (DQ-9, DQ-18). The greeter's unit
  restarts the greeter; after three failures in 60 s (`StartLimitBurst=3`,
  `StartLimitIntervalSec=60`) its `OnFailure=` starts one getty on a fixed
  console. A unit property says this rather than code of the daemon's,
  which the decision's wording ("the login daemon starts one getty") meant.
- **The kiosk** logs in automatically, with no password: its session unit
  starts at boot. Whether that start goes through the daemon (M22.15's
  wording) or stays the kiosk's own unit, as today, is open (below).

## What is built, and what waits

Built (2026-12-21): the daemon (`atomos-login`) with its Varlink interface,
the caller check by logind session (`atomos-peer`'s `session`), PAM's
transaction and its fail-closed cases, the lockout, the session start
through systemd; Linux-PAM's binding in `atomos-syscall`; a fuzz target for
the greeter's calls (`read_login_call`); the DQ-3 spike's QEMU test, which
judges a real kiosk session with the caller check's matcher.

Waiting, each its own block:

1. **The wiring** into the desktop module, once the desktop machine's
   session unit is on develop: the template `atomos-desktop@.service`, the
   greeter's unit and account, the daemon's unit and its account, the PAM services, the polkit rule and polkit itself with its
   hardening drop-in, `desktop:` for more than one person, and the QEMU
   cases (a wrong password, the lockout, the session starting as the right
   person only).
2. **The greeter**, GTK 4 with GNOME's look, its window tests and goldens.
3. **The compositor's greeter mode**: no public listener, one supervised
   greeter client, the compositor ending when the greeter ends; and in both
   modes the compositor connecting to the daemon and handing the
   connection to the greeter or the lock role. The handover frame each
   compositor takes and gives the screen up through is built (decision
   0269, M22.166); the order of [the handover](#the-handover) is the
   wiring's.
4. **The lock screen's client** (M22.11): GTK 4 cannot hold an
   `ext_session_lock_surface` on Debian 13 (gtk4-layer-shell's session lock
   arrives in 1.1, trixie has 1.0.4); the lock role's toplevel is placed by
   the compositor as the lock surface instead, while the lock itself is
   taken and released by the protocol.
5. **The rest of M22.16**: the person's datasets opened at login (M6.27),
   `oom_score_adj` and the KMS thread's realtime grant, the standby
   power-off.
