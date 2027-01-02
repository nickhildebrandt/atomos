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
  atomos-greeter-session.service: its logind    atomos-login (service account,
  session (class greeter, PAM atomos-greeter)   group shadow)
  +-------------------------------------+       +------------------------------+
  | compositor, greeter mode (leader)   |       | ListPeople, Begin, Answer,   |
  +-------------------------------------+ Varl. | Cancel, StartSession         |
      ^ Wayland, judged by its unit       ink   |   |                |         |
  +---+---------------------------------+       |   |                |         |
  | atomos-greeter.service (GTK 4),     |------>|   v                v         |
  | user-<g>-session.slice, as greeter  |       | Linux-PAM      systemd:      |
  +-------------------------------------+       | /etc/pam.d/    StartUnit     |
                                                | atomos-login   (polkit: this |
  atomos-desktop@alice.service: its session     |                template only)|
  (class user, PAM service atomos-desktop)      |                              |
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
  account, holds every answer to the project's password policy (decision
  0270), counts every failed attempt against its account's run, and
  asks systemd to start the session of the person it authenticated. It
  starts no process of its own as anybody. Its unit starts it as
  `atomos-login serve --socket=PATH --attempts=PATH --offline=PATH`, and
  PAM runs `atomos-login verify --socket=PATH` (below); it answers
  `--help` and `--version` as every program does.
- **The greeter**, the login screen: GNOME's login screen in look and
  behaviour, a GTK 4 program the system manager starts as a unit of its
  own, `atomos-greeter.service`, as the greeter's account, in that
  account's session slice, bound both ways to its compositor's unit,
  `atomos-greeter-session.service` -- the compositor in greeter mode,
  leader of the greeter's logind session, which starts no program and
  serves the login screen's unit alone: every other connection to its
  socket is closed before a byte of it is read. The greeter connects to
  the login daemon itself (`--login-socket`), which answers it by the same
  unit (Q-652, answered 2026-12-25).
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
without a black frame (decisions 0269 and 0294). Every compositor takes the screen
with the **handover frame** -- black, with the firmware's logo where the
firmware drew it -- and reveals its content through it once a client
draws, or from its first frame where it starts no client of its own to
wait for; it conceals its content behind the same frame before it gives the
screen up, and leaves that frame on the screen as it ends
(`DRM_IOCTL_MODE_CLOSEFB`). Both sides draw the same picture, so the
switch itself changes no pixel. At login the picture is the greeter's own
last frame instead, the **baton**: calm, the person's picture on the
background, with no entry field; the person's compositor starts with a
copy of it and cross-fades into the desktop.

The order is one protocol for logging in, logging out and switching
person:

1. **The next holder opens the screen first.** Its session starts away
   from the front and its compositor takes the DRM device through logind.
   The device must never be closed by its last holder in between: the
   kernel then restores its own black framebuffer.
2. **The current holder hands over**: the greeter on the login daemon's
   yes, while the person's session starts, by drawing its baton and
   handing it to the daemon for the person's session alone; a person's
   compositor conceals on log out, or after locking when switching
   person. The frame it ends with stays on the screen.
3. **logind switches** the session in front, at the login daemon's
   request.
4. **The next holder reveals**: its first frame is the copy of the baton
   after a login and the handover frame otherwise, set with every plane
   in one commit; then its content fades in.
5. **The former holder ends**: the greeter after a login, the person's
   session after a log out; a person's session stays, locked, when
   switching.

Not `Conflicts=` with the greeter ended first: that closes the device
before the next holder opens it.

Measured at a sign-in by keys on the desktop image (`qemu::greeter`,
block greeter2, 2026-12-31): the person's unit was up 283 ms before the
login screen's compositor ended (345 ms in a second run) -- the device
held by one of the two all the while.

Step 4 for a session that was in front before -- switching back to a
person -- waits for the wiring: until every switch runs through these
steps, a compositor cannot know the handover frame is on the screen when
it comes to the front (a switch nobody announced -- root's, or a
background session's -- conceals nothing), and shows its content at once
rather than a frame of black first. A switch by key is announced: the
compositor reads Ctrl+Alt+F*n* itself and conceals before it asks for
it.

## The daemon's interface

`de.ts13.atomos.Login`, spoken in Varlink -- a JSON object per message, ended by
a NUL -- on `/run/atomos-login/de.ts13.atomos.Login`. Its description is
[`de.ts13.atomos.Login.varlink`](../../crates/atomos-login/data/de.ts13.atomos.Login.varlink),
which `varlinkctl introspect` reads from the daemon itself. The messages are
read and written by `atomos-varlink` (decision 0136), which also answers
`org.varlink.service`; the daemon adds only its interface's methods, their
parameters and its errors.

| Method | Who | What |
| --- | --- | --- |
| `ListPeople` | the greeter | the persons who may log in: account and name |
| `Begin(account?)` | the greeter, or root's programs through PAM, naming a person; a lock screen, naming none or its own | starts PAM's transaction; the first step |
| `Answer(answer)` | the caller of `Begin` | the answer to the step's prompt; the next step |
| `Cancel` | the caller of `Begin` | ends the transaction; no guess spent |
| `StartSession` | the greeter | starts the session of the person it authenticated |

A step carries the lines PAM's modules said since the last one, and the
prompt to answer -- a password, or a visible answer; no prompt means the
person is authenticated. An authentication that fails says which way:
`AuthenticationFailed` (a wrong password, or an account that may not log in
now), `LockedOut` with the seconds until the account's next attempt is
taken -- a wait, never a lock for good --
`Unavailable` where it failed closed.

**Who is answered** is the kernel's and logind's word, never the
caller's (`atomos-peer`, decision 0216). The kernel names the process at
the other end by a pidfd (`SO_PEERPIDFD`) and the user it ran as
(`SO_PEERCRED`); logind's records say which session that process is in,
of which class, opened through which PAM service, and which process opened
it. A unit with `PAMName=` does not keep its processes: `pam_systemd`
moves its main process into the session's scope, `session-<id>.scope`,
and everything it starts is born there. The DQ-3 spike proved it on a
booted kiosk: its compositor, the unit's main process, is the session's leader,
its whole tree is in the scope and none is in the unit's own group. The
scope is not delegated, so no process of the session can make a group of
its own below it, and roles cannot be told apart by their groups.

So the daemon answers root, the login screen by its unit, a lock screen
by its session's leadership, and nobody else:

- root, the user every program of the machine's own that asks PAM runs
  as -- `login` on a console, polkit's helper -- through
  `atomos-login verify` (below); it may begin for any person, and never
  start a session;
- the greeter is a process of the login screen's unit,
  `atomos-greeter.service`, listed in that unit's own control group
  directly in the greeter's account's session slice
  (`/user.slice/user-<g>.slice/user-<g>-session.slice/atomos-greeter.service`),
  running as the greeter's account (`atomos-peer`'s `Rule::SystemUnit`);
- a lock screen is the leader of a session of class `user` opened through
  `atomos-desktop`, running as a person of this machine.

**The greeter by its unit** (Q-652, answered 2026-12-25): the greeter is
a unit of the system manager, as each of the shell's parts is, rather
than a program the compositor starts -- one mechanism for every part of
the desktop. A unit that is no session's leaves its processes in its own
group, which only root can write (`cgroup.procs` of a system unit, not
delegated): a process of the greeter's account elsewhere -- in its
logind session's scope, in its service manager, in a unit of another
name -- is in another group, and a unit of the same name under another
slice, a person's service manager's among them, has another path. The
greeter's compositor runs in that session's scope, not in the greeter's
unit, and is no greeter to the daemon. What the leader's check gave stays
given: the kernel names the peer by its pidfd, the process must be alive
once judged, and no other process of the account can reach the greeter's
(`kernel.yama.ptrace_scope=1`, as on every machine with a desktop
session, Q-577: a process attaches only to what it started, PID 1 starts
the greeter in the machine's user namespace, and none of the account's
holds `CAP_SYS_PTRACE` there --
[a namespace of its own](../modules/hardening.md#who-may-trace-a-process)
would give it that).
No second greeter: the unit is one, and the system manager runs it once.

The lock screen keeps the leader's check: its compositor connects and
hands the connection to the role it starts, as it hands each role its own
pre-connected Wayland socket (desktop-quality SE-17). The panel, an input
method and an app run in the same session, but none of them is its
leader, so none can ask whether a password is right or spend a person's
guesses. The pidfd names the process that connected
for as long as it is open, and the process must still be there once it is
judged, so a reused number passes nothing. Every connection that is not
answered is closed at once, unanswered, and why is written to the journal.
A QEMU test reads a real kiosk session's records and judges them with this
very matcher.

A connection that says nothing for an answer's time and a step's (150 s)
while an authentication is under way is ended. An idle one is kept
however long it is silent -- the greeter on its list of people, a lock
screen on its clock: the leader handed its role the one connection it
has, which the role cannot make again, and only the greeter, a leader or
root holds a connection at all. Of the eight connections served at once the last is
kept for the greeter: lock screens never keep the machine's screen from
it. The machine's people are read as a connection is taken: an account
added while the greeter waits is listed, and can be named, once the
greeter starts again -- after the next session, or the next boot.

## PAM

The service is `/etc/pam.d/atomos-login`, which the desktop module lays
in the step that installs the daemon: `pam_unix` for `auth` and
`account`, without `nullok`, so that an account whose password field is
empty signs nobody in, each then ended by `pam_deny` -- `pam_unix`'s
answer ends the facility (`[success=done default=die]`), so `pam_deny`
is reached only where a line is lost or a module does not load, and
that ends in a refusal, never a pass. `password` and `session`, which
the daemon never calls, are `pam_deny` alone: Linux-PAM takes a
facility a service's file lacks from `other`. Nothing is `@include`d.
Every image that starts the daemon holds this, by the build's audit
(`atomos-engine`'s `the_login_daemon_s_pam_service_ends_in_pam_deny`).
The transaction authenticates and checks the account. A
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
wiped when they go: the bytes read from the connection, read straight
into secret memory, the frame, the answer handed to PAM, and the answer
PAM holds. So are the copies made for PAM when a later one of the same
round could not be made; a call the daemon refuses -- no call, a method
it does not have, a parameter it does not take, a password where the
method takes none or in a form it does not take -- and every parameter
it does not hand on; and a reply, written into secret memory, that says back what
the caller sent, as Varlink's own interface does with the interface it
was asked to describe. A test scans the daemon's memory for a password
it was sent, case by case. Three kinds of copies it does not control are
not wiped:

- What atomos-json's reader makes and drops itself (roadmap M3.104 is
  their carrier): a JSON string that holds an escape sequence is decoded
  into a scratch buffer of its own; a member named twice in one object
  has its first value replaced by the second; what was parsed of a frame
  that is no JSON, where it breaks off; and, where a frame is no JSON or
  has bytes after its call, the pieces of it the search for the error's
  line leaves on the reading thread's stack. A password sent so stays in
  freed memory or on that stack.
- What the normaliser of the `unicode-normalization` crate holds itself,
  while an answer is brought into its one form: where a character
  decomposes into more than four, as U+FDFA does into eighteen, or more
  than four combining marks stand in a row, it moves the characters it
  holds to the heap, and every character after them passes through that
  room, which it frees unwiped. The answer's normal form itself is
  written into a string made at its size, never moved, and wiped.
- Each PAM module keeps whatever copies it makes itself.

PAM's helpers -- `unix_chkpwd`, a program `pam_exec` runs -- are started
from the daemon's threads and inherit its signal mask, in which `SIGTERM`
and `SIGINT` are blocked: the main thread waits for them. A helper still
running when the daemon is stopped ignores systemd's `SIGTERM` and is
ended by the `SIGKILL` that follows for what is left of the unit. The
helpers `pam_unix` runs end within a moment of their own.

PAM is told who asks: `PAM_RUSER` is `root` for a program through
`verify`, and otherwise the greeter's account or the
person's whose lock screen asks, so `pam_unix`'s line of each failure
tells the greeter from a lock screen.

PAM's binding is the crate `atomos-pam` (DQ-12), which the login daemon
alone depends on, so that no other program asks for libpam when it is
linked ([decision 0039](../decisions/0039-linked-against-debian.md)): its
declarations of Linux-PAM generated from the library's headers by `cargo
xtask build binding` ([decision
0261](../decisions/0261-atomos-openssl-the-one-openssl-boundary.md)), its
`raw` module under the preconditions PAM-1 to PAM-6, the conversation PAM
calls back its one function of more than one call.

## One judge for every way in

A password is judged in one place, the daemon, whichever way a person
comes: the greeter, a lock screen, a text console or a polkit prompt. The greeter and the lock screen speak to it themselves. Every
program of the machine's own that asks PAM -- `login` on a console and
polkit's helper `polkit-agent-helper-1`; there is no `sudo`, no `su` and
nothing set-user-ID on an atomos machine, as elevation is `run0` and polkit
(Q-364) -- has its `auth` handed to it by one line of its PAM stack:

```text
auth  required  pam_exec.so  expose_authtok seteuid stdout quiet /usr/lib/atomos/atomos-login verify --socket /run/atomos-login/de.ts13.atomos.Login
```

`pam_exec` asks the password through the program's own conversation and
writes it -- `seteuid` running `verify` with the effective user of the
program that loaded the stack, which is root for both -- followed by a NUL,
to `atomos-login verify`'s standard input;
`PAM_USER` names the account. `verify` takes the NUL off, begins for that
account as root, answers the daemon's one password prompt with it, and
exits with what the daemon said, in the meanings of the command-line
standard's exit codes (CLI-050): 0 authenticated; 4 refused -- done, and
the password does not hold; 1 waits -- the daemon could not judge it now
(the seconds on standard output, which `stdout` shows the person); 3 the
daemon could not be reached or failed closed, no verdict; 2 is a command
line its tree refused, as for every program. Every exit but 0 fails the stack:
nothing in it may fall through to `pam_unix`, or a console would be the
weaker door. A second prompt, or a visible one, is never answered from one
typed password: `verify` cancels and refuses.

So there is one rate-limit state, one list, one normal form and one PAM
transaction for all of them; the daemon's own stack, `atomos-login`, is the
one that reads the shadow file. SSH stays keys only and asks no password.
Wiring these stacks into an image waits with the daemon's wiring (below,
roadmap M6.29).

## The policy at the door

Every answer is taken in its **normal form** (Unicode NFKC) before PAM sees
it, so that a password typed on another keyboard, or with an accent typed
apart, is the same password; a password is set in that form too (decision
0270). The rest of the policy -- the length, the list, the project's and
the person's names -- is held where a password is set; at the door an
answer is only right or wrong.

A right password that is on **the list of compromised passwords** every
machine carries (`atomos-password-policy`'s common list) is to be changed
at that login, before the session starts (decision 0270's amendment of
2026-12-23, the owner's): the evidence is that others know it. The change
is asked only after the right password, so a list that grows -- when a
source is adopted, or a newer version of one -- locks nobody out, the
machine's owner included. Until a person can
change their password at the machine (roadmap M6.29), the daemon lets the
person in and says so in the step's notes, *change it now*, and writes a
warning to the journal naming the account and never the password.

## The wait after failures

**Five failures in a row on one account are free; then each next attempt
waits**, from 30 s, doubling with each further failure, up to an hour; a
day without a failure forgets the run, and the right password ends it.
There is no permanent lock: a guesser who tries without end gets some two
dozen tries a day on one account, and the person is never locked out for
good (NIST SP 800-63B-4 §3.2.2; decision 0270). Anybody at the machine's
screen or console can make an account wait, by typing wrong passwords for
it -- that is the price of one count for every way in, which NIST accepts
-- but never for more than an hour at a time, and the right password,
once the wait is over, ends the run. A
password the TPM judges at a person's store is weighed by [the machine's
offline tries](#the-machines-offline-tries) as well: each person's own
line of tries at the TPM, with these figures, kept beside this one and
never ended by a sign-in.

- A wrong password counts; an account that is no person's is answered
  `NoSuchPerson` before any answer, and spends nothing; a cancelled attempt, an
  account refused for another reason and a failure of the system's do not.
- An answer is **counted as a failure before PAM sees it**, as the TPM's
  own dictionary-attack counter counts an authorization before checking
  it. The failure is on the disk first, the file and its directory
  synchronised. A verdict that is no wrong guess takes it back. A power
  cut, a crash, or a verdict that never comes in between leaves it
  counted: no guess is ever free.
- A failure that cannot be written is never made into a guess: the answer
  is refused as `Unavailable`. That fails closed, and the daemon's state
  directory is the unit's own, so it does not happen in practice. A
  success that cannot be written still lets the person in.
- Answers handed at once each take their place first, so parallel
  connections buy no extra guesses. A caller that begins and never answers
  spends none.
- The runs are kept in `/var/lib/atomos-login/attempts` -- the login
  daemon's own file, in a kept place of its own under the early key, not
  among the persons' records (the coordinator's ruling of 2026-12-31 on
  coretech-r121) -- one line per account, written whole by a rename: a
  restart of the daemon or of the machine buys no attempt. A file that cannot be read makes **every
  account wait an hour** from when it is read -- the throttle fails closed
  -- and is written anew so: the machine is free again an hour later,
  rather than at every start.
- A clock set back counts the failures it put in the future as now.
- The greeter, every lock screen and every program through `verify` count
  against the one run of the account they name.

## The person's store key

Each person has a **store key** on each machine, the key of their own
store of passwords and keys (Passwords and Keys, decision 0316 point 4 as
amended 2026-12-30; roadmap M6.36). Only the person opens it, an
administrator neither: it is never escrowed. It is derived from the
person's **one record** on the machine, R, from which the key of their
files, K, is derived too -- each under a label of its own, neither from
the other (`"atomos person store key"`, `"atomos person home key"`) --, so
that the person has one secret per machine to seal anew when their
password changes, and whoever holds K opens nothing of the store.

- **Made at the first login.** Once PAM has said a person's password is
  right at the login screen or at their lock screen, the daemon opens
  their record with it, or, at their first login on this machine, makes
  R, 32 random bytes, derives S, and wipes R. R is the person's, not
  the machine's: carried on import to a new machine, it gets new wraps
  there, and S and K stay what they were; until the import is built,
  each machine makes its own at the person's first sign-in. Every record lies in
  `/var/lib/atomos-persons`, which no person reads: the state pool's
  dataset `atomos-persons` where the machine has a pool, the same path on
  its own disk where it has none. A record holds R sealed under the
  password and this machine's TPM: Argon2id over the password gives the
  authorization of a secret the TPM keeps under its dictionary-attack
  protection, and R is sealed under both. A copy of the record opens
  nothing without this TPM, and a wrong guess at it is counted by the TPM.
  A second record for one person is never written: one made while
  another login of the same person made one is refused. The console and
  polkit, which ask through `verify`, open nothing of it.
- **Named by nobody's name.** Each record's file is named by HMAC-SHA-256
  of the person's user id under the machine's **naming key**, 32 random
  bytes made with the first record and sealed by this TPM with an empty
  authorization, which never fails, and outside its dictionary-attack
  protection (`noDA`), so that a TPM in lockout still opens it and every
  record is still found; it lies beside the records as `names`, and a
  naming key sealed otherwise is refused. A disk's holder learns from the names
  neither who has a record nor whose a record is. The records lie in a
  kept state place, which no backup sends (D-20261230-0806-14), and
  would open on no other machine anyway -- each needs this TPM. After a
  lost machine, the person's way back is their recovery code (see
  [Caveats](#caveats)). Where the naming key's file is gone or does not open while
  records lie beside it, the daemon says so and touches nothing: it never
  makes a new naming key beside records it would name none of.
- **Handed to the store**, `atomos-credentials-store@<uid>`, before the
  person is told they are in -- at the login screen, and again at each
  unlock of the lock screen: the store drops the key when the machine
  goes to sleep, and when the person's last session on the machine ends
  -- they sign out, or a locked session reaches its 24-hour end. The
  drop for a sleep is the one the store's end calls too; the daemon
  watches no session of its own for it. The daemon first has systemd start the person's store and
  waits, within a bound, for systemd's word that its start job ended --
  once the store said it is ready --, an event, never a look again; a
  store that runs already ends its job at once. A key that does not reach
  the store is said in the journal and told to the person, who locks the
  screen and unlocks it to have it handed again. **After a suspend, the
  person types their full password** to unlock -- a fingerprint cannot
  open the store key, which only the password and the TPM open -- and the
  key is handed again. A machine that is locked but running keeps the key
  in the store, so nothing the person keeps stops working while they are
  away, until their last session ends. The key goes over the store's socket,
  `/run/atomos-credentials-store/<uid>/key`, in a file of secret memory of
  its own (`memfd_secret`), never in ordinary memory: the daemon sends it
  only after it has judged the process at the other end, by its pidfd, to
  be of the person's store unit, as that unit's own control group lists
  it. The store binds its socket itself: a socket systemd listens on for
  it would name systemd as the process at the other end. The daemon never
  writes into the file once handed, so that a store slower than the
  daemon waits never takes a key wiped half way; the store wipes it as it
  takes it, and the kernel clears secret memory's pages as the file's
  last descriptor closes.
- **A password changed elsewhere** -- in Identity, on another machine --
  opens nothing of the record: the TPM counts that try as a failure, so
  the daemon asks it with that password once while it runs, and asks for
  the password before it. Each answer is charged to the person's own
  line of tries at the TPM before the TPM is asked, and goes to the TPM
  only while [the machine's gate, the person's own wait and their
  share](#the-machines-offline-tries) let it; one that opens nothing -- a
  typo -- changes nothing, is said, and the question is asked again,
  until a wait stops it. The right one opens R, which is sealed anew under the
  current password. A cancel, or a wait, changes nothing: the next login
  asks again.
- **A password before that is not known** -- an administrator reset the
  password, or it is forgotten -- is said by leaving the question empty:
  the daemon says what that means, that the passwords and keys stay
  locked until the recovery code opens them, and asks once more. Only an
  empty answer again sets the record aside, as `<name>.locked-<second>`
  beside it, never deleted; a new store key is made, and the person is told that their
  passwords and keys are kept locked, to be opened with their recovery
  code. **The password before, found again, still opens the file set
  aside**: nothing of it is changed. No typo ever sets anything aside.
- **A file this machine's TPM did not make** -- the TPM was cleared, or the
  mainboard replaced -- is told by the TPM's own answer as it loads the
  file's object (`TPM_RC_INTEGRITY`), never by a busy TPM, one in
  lockout, or none: the record is set aside, never deleted, a new R is
  made, the person is told that their passwords and keys are kept locked
  for their recovery code, and the journal says it as a security event
  (`login-store-key-replaced`). Where the TPM says so of the naming key,
  no record beside it opens on this TPM either, and whose each is nobody
  can say any more: the naming key and every record are set aside, a new
  naming key is made, the login that found it is told so, and each
  person's next login makes a new record.
- **Room for a second wrap.** The record names the wrap that follows its
  first line -- `wrap password` --, so that the recovery code's wrap of R
  follows as lines of its own once it is built; this version reads the
  password's alone.
- A TPM that refuses -- in dictionary-attack lockout, or not there -- or a
  store that takes nothing lets the person in all the same, and is said in
  the journal; the person is told that their passwords and keys stay
  locked.
- Each person's key is opened under a lock of their own, so that two
  sign-ins of one person never make two records; every try at the TPM,
  its password's derivation among it, is made under the one lock of the
  tries (below), so two persons' sign-ins at once open their stores one
  after the other, and a slow TPM holds the next person's until it
  answers.

## The machine's offline tries

Every try the daemon makes at the TPM with a password -- the one PAM took,
at each sign-in and unlock, and a password before, a guess nothing online
vetted -- is weighed three times before the TPM sees it, under one lock
(D-20261230-0240-6 and D-20261230-0939, as amended 2026-12-31; decision
0270 as amended 2026-12-31; REQ-VAULT-356). A person whose password the
sign-in vetted is let in always; what a held try holds is their store
alone. So no try of the daemon's reaches the TPM at or past the gate,
whatever person or way to the machine makes it; a power cut is counted by
the TPM and said, and cuts alone can still reach the lockout REQ-VAULT-98
sets (below, what it does not hold).

- **Each person's own wait.** Every try is charged to the person's own
  line of tries at the TPM before the TPM is asked: five wrong ones in a
  row are free, then each next waits, from 30 s doubling to an hour --
  the figures of [the wait after failures](#the-wait-after-failures) --,
  and a day without a wrong one forgets the run. A try that opens the
  record is given back whole, as is one the TPM says it did not make --
  in its lockout, busy, the record another TPM's --; a wrong one stays,
  and so does any other answer, which may have come after the TPM
  counted it. The line is the tries' own, in
  `/var/lib/atomos-login/offline` beside the sign-ins' `attempts`, the
  daemon's place of attempts, kept across starts: a right password at
  the sign-in ends the sign-ins' run, never this one, so the five free
  tries do not come back with each sign-in. **One person's wrong tries
  hold that person alone**: while their wait runs, every other person's
  tries go on.
- **Each person's share of the TPM's count.** Beside the lines, the same
  file keeps a ledger: every failure a person put into the TPM's count and
  has not yet seen it forgive, the oldest first, and the count as it was
  last read -- a line `= <count> <account> <account> ...`. Each try is
  charged to it with the line and given back with it. A rise of the count
  the ledger did not charge -- a start after a power cut, another system's
  tries -- is entered as nobody's, `-`, in its place among the persons'
  failures. While five of a person's failures stand there (**the share**,
  one constant beside the gate, no setting), their next try is held,
  whatever their wait says. Only the TPM's own healing forgives: at each
  read of its figures, a fall of its count since the last read forgives so
  many failures, the oldest first, whoever's they are, a cut's in its
  turn, so that the cuts' failures heal as the count heals and never stand
  behind a person's. No wall clock, start of the machine, right password
  or quiet day forgives one. A charge the TPM never counted -- the daemon
  stopped between the charge and the try -- makes the next read a fall,
  which forgives the oldest failure on the ledger, whoever's: the total
  stays the TPM's, and one failure may move from one share to another's,
  or from a cut's to a person's.
- **The machine's gate.** Before it asks, the daemon reads the TPM's
  count of failed passwords (`TPM_PT_LOCKOUT_COUNTER`), its lockout
  (`TPM_PT_MAX_AUTH_FAIL`), the time in which it heals one failure
  (`TPM_PT_LOCKOUT_INTERVAL`), whether its lockout authorization is set
  (`TPMA_PERMANENT`'s `lockoutAuthSet`) and whether its last start
  followed a shutdown (`TPMA_STARTUP_CLEAR`'s `orderly`), in one
  `TPM2_GetCapability`. A try goes to the TPM only while the count stands
  below the gate: where the lockout authorization is set, as atomos's
  setup sets it, the TPM's lockout less four -- **28 of 32** --; where
  it is clear, as on a TPM another system holds, **four**, as whoever
  starts another system resets the count with the empty authorization,
  so that each such start buys the gate's tries anew; and never past one
  below the TPM's own lockout, so that no try of the daemon's locks the
  TPM out -- a lockout shuts every object under its protection, another
  system's among them.
- **Held, let in.** A try that is held is not made: the person is let in
  with their passwords and keys locked, told so and when to sign in again
  -- in whole minutes, never the TPM or a count --, for their own wait,
  their share and the gate alike, and the journal says it
  (`login-offline-try-waits`, with the share where it holds;
  `login-offline-tries-used-up` with the TPM's figures). Where the share
  holds, the time told is an interval of the TPM's for each failure to be
  forgiven until one of the person's is, while the TPM runs and no other
  failure begins its interval again. The gate, the person's wait and their
  share are read before the password before is asked for, too, so that a
  person is asked it only where it can be tried (the coordinator's ruling
  of 2026-12-30 on storekey: a password the sign-in accepted lets the
  person in, always; what waits is their store alone).
- **Read and tried under one lock.** The TPM's figures, the ledger's
  forgiveness, the person's wait and share, the charge and the try are
  taken under one lock of the daemon's, so that two sign-ins at once never
  both try at the last place below the gate: the second reads the count
  the first left. The password's derivation is among it, so two persons'
  sign-ins at once open their stores one after the other, each some part
  of a second.
- **What it holds, in figures.** One person's wrong tries, at any pace,
  across any starts of the machine and any time off, bring the TPM's count
  to five at most above the power cuts' failures it has not yet healed --
  far below the gate of 28 -- ([decision
  0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md),
  the throttle's figures as amended 2026-12-31): one person's wrong tries
  hold that person alone, on a laptop shut every evening as on a machine
  that runs. Five persons' shares together, 25, stay below the gate too; a
  sixth person's reaches it, and there every person waits for the TPM.
  Across starts this holds only where the place of attempts outlives them,
  which the login daemon's own unit keeps (M22.16): until then each start
  of a machine begins with an empty file, as an older copy put back does
  (below), and gives each person their share again -- the ledger holds
  within one start only. Its claim across reboots of the desktop image,
  roadmap M6.44, is built with 00-greeter2's block, and the login screen
  ships on no image before it. **The price:** a thief who has the machine
  has 28 tries over several persons' records before the gate, then four an
  hour as the TPM heals; where the TPM's lockout authorization is clear,
  four tries for each start of another system (the warning
  `tpm-shared-with-another-system`), and there one person's wrong tries
  hold the others again once they bring the count to four.
- **An older copy of the file.** A file of tries put back from an older
  copy -- a backup restored, a dataset rolled back -- buys a person their
  own tries back, the share among them: its ledger is older, and what the
  TPM counted since is a rise it enters as nobody's. It buys nothing past
  the TPM's count: the gate reads the count itself, which no file holds,
  so the copy put back again and again brings the count to the gate and no
  further. A file that cannot be read loses its ledger with its lines;
  every person then waits the longest wait, an hour, and the gate holds as
  before.
- **What it does not hold.** The TPM heals only while it runs, and
  begins its interval again at each start: a person held by their share
  waits for the TPM's running time, not the wall clock's -- on a laptop
  shut every evening, an interval of the TPM's for each failure ahead of
  theirs, a cut's among them, counted only while it is on. A **power cut**
  is a failure the TPM may count at the next start, which no gate meters:
  its failure heals in its turn, but 28 cuts before the TPM has healed
  them hold every person's store at the gate, a quarter of an hour for
  each failure at or past it, and cuts alone can reach the TPM's own
  lockout. The four the gate keeps below the lockout do not bound them.
  The daemon says every start the TPM signs as following no shutdown, as a
  security event with the TPM's count (`login-tpm-start-unorderly`).
- **The TPM's figures, whichever they are.** A machine's TPM is set as
  REQ-VAULT-98 sets it -- 32 failures to its lockout, one healed every 900
  seconds of its running, a lockout of a day -- by the device's setup
  (05-setupdeviceact2), not by the daemon. On a TPM another system set,
  the daemon reads that TPM's own figures, takes its gate from them, and
  says them. The TPM's seal of K and the project services' objects are
  not under its dictionary-attack protection (`noDA`), nor is the
  machine's naming key, so the persons' records are the count's only
  users of atomos's.
- **The wait is "at the latest".** The TPM heals one failure for each
  interval it runs without one, and tells nobody how much of the current
  one has run; the wait said is one interval for each failure at or past
  the gate, so the next try may come sooner, never later. Nothing heals
  while the machine is off or asleep; no restart of the daemon or of the
  machine, power cut or copied disk gives a try back at the TPM, as the
  count lives in the TPM.
- **What it does not hold: an older record.** R stays the same when it is
  sealed anew under a changed password, and a record is the seal as it
  stood when it was written. Whoever keeps a copy of a record from before
  a password change, knows the password it was sealed under, and can lay
  the copy back at its name -- root on the machine, or someone with the
  disk and this machine's TPM -- opens R, and so S and K, with the old
  password: the TPM counts each guess the same, but cannot tell an older
  record from the current one. Nothing yet counts a record's generation;
  until something does, this residual stands, and a password changed
  because someone else learned it does not shut them out of a copy they
  took before.

## The daemon's unit, at the baseline

The daemon runs as a **service account of its own**, `atomos-login`
(CONTRIBUTING §12b), its unit in `shadow` (`SupplementaryGroups=`; the
account itself is a member of no group, as no account atomos makes is but
where `users.groups` says so) so that `pam_unix`'s helper, `unix_chkpwd`,
which it starts for the account asked, reads the hashes through the
daemon's own group: no root, no capability, and no
set-group-ID bit, which no file of an image carries ([decision
0325](../decisions/0325-no-file-of-an-image-raises-a-privilege.md)) and
`NoNewPrivileges` would void anyway. It reaches only
Unix sockets (`RestrictAddressFamilies=AF_UNIX`, no network), keeps its
attempts and the persons' records each in a kept place of its own, reached
by its path, whose mount it requires (`ReadWritePaths=`,
`RequiresMountsFor=`, no state directory), and its socket in its runtime
directory,
and starts a session only where polkit allows it:
`org.freedesktop.systemd1.manage-units` for `atomos-desktop@*.service`,
`start` alone, for the account `atomos-login` alone.

**No exception to the baseline.** The daemon reads only its own pidfd's
`/proc/self/fdinfo`, logind's records and the scopes' `cgroup.procs` --
and a person's credential store's unit's, before it hands the store key
--, which are everyone's to read, so `ProtectProc=invisible` and `ProcSubset=pid`
stay. The one thing the unit must not set is `PrivatePIDs=`: a caller
outside the daemon's PID namespace has no process ID it can name, and is
refused. The baseline does not set it. The unit is `Type=notify`: the
daemon says `READY=1` once its socket is bound and served, and the
greeter's unit is ordered after it.

A password the daemon holds is in its memory for a moment, and none of it
reaches the disk: no swap device and no compressed swap take its pages
(`MemorySwapMax=0`, `MemoryZSwapMax=0`), and no core of it is written
(`LimitCORE=0`). Its attempts' file, `/var/lib/atomos-login/attempts`,
is the login daemon's own file, in a kept place of its own: mode 0600 and
the daemon's account's -- it writes it as `atomos-login`, which no other
program runs as -- in a directory of mode 0700 that is the daemon's alone,
the dataset `atomos-login` where the machine has a pool, under the early
key as every kept place is, so that a start of the machine gives no
guesser fresh tries.

**Its own `AppArmor` profile, enforced.** The daemon judges every
password on the machine, so its unit names its profile by
`AppArmorProfile=` without `-`, and the one loader of every enforced
profile, `atomos-apparmor-profiles.service`, loads it before the daemon
starts: it never runs unconfined. The profile is compiled from the daemon's manifest
and the trace of a person signing in at the login screen, once with a wrong
password and once with the right one. It covers PAM's reads, `pam_unix`'s
helper and the shadow file, and the system bus for `StartUnit` and
`Activate`. It reads nothing of a person's home.

## Recovery and the kiosk

- **No getty at all** (DQ-9; the owner's D-20261226-1715, 2026-12-26
  17:15: no text login on any console, a machine administered by SSH).
  The greeter's unit restarts the greeter; after three failures in 60 s
  (`StartLimitBurst=3`, `StartLimitIntervalSec=60`) the session's failure
  maps the consoles to the screen, as emergency mode does, and the
  machine stays reachable over SSH. *Amended 2026-12-27* (nologinserial):
  until then DQ-18's getty on a fixed console was to start there, its
  `login` asking the daemon through `verify` (decision 0270 §3), with an
  administrator's key at the console as the way in while the daemon is
  down (Q-645 (c), M6.32); no image starts a getty now, and whether
  D-20261226-1715 ends that console way too is put to the owner. Over
  SSH an administrator gets in by their personal key (Q-178), and there
  is no second, weaker way (Q-645). *Amended 2026-12-24 (lane
  foldfleft):* that console way, where it stands, is the key's signature
  over the console's challenge, made on the administrator's own computer
  and carried on a stick, of which the console reads exactly one named
  file and nothing else, the stick's file system opened by the kernel
  (D-20261223-0640-5); the FIDO2 token once named beside it is gone --
  second factors and passkeys belong to atomos Identity alone
  (D-20261223-0733-2; decision 0270's amendment of that day). Whether the
  console's stick is an exception to the rule that, locked, new hardware
  gets no driver (D-20261223-0624) is open with the owner, and so is
  whether the recovery key (decision 0060) may also be typed there: for
  now not, for 0270 point 3's reason.
- **The kiosk** logs in automatically, with no password: its session unit
  starts at boot, its own unit, and never through the daemon or the
  greeter (the owner, 2026-12-22; M22.15's wording, "logged into by the
  login daemon's kiosk autologin", amended so): no PAM conversation, no
  greeter, nothing a passer-by can type into. The session is its
  compositor's, which runs as an account of its own, `atomos-kiosk-screen`;
  the program it shows runs beside it as the configuration's account and
  cannot end it. A machine with a session for people never carries it
  ([`kiosk`](../modules/kiosk.md)).

## Caveats

- **A lost machine's sealed data has no way back yet.** No backup holds
  a person's record, and no record opens without the TPM that sealed it.
  The way back is the person's own recovery wrap of R, a second wrap of
  the record under their recovery code, which is not built yet; until
  it is, what a lost machine sealed -- the person's store and the files
  under K -- stays locked on any other machine.
- **An older copy of a record** opens under the password it was sealed
  with ([the machine's offline tries](#the-machines-offline-tries), the
  last point): nothing counts a record's generation yet.

## What is built, and what waits

Built (2026-12-22, roadmap M0.200): the session's end -- a logout through
logind, the compositor ending the person's graphical session before it
gives the screen back ([desktop](../modules/desktop.md), "The session's
end") -- which the greeter's wiring takes as it is.

Built (2026-12-21): the daemon (`atomos-login`) with its Varlink interface,
the caller check by logind session (`atomos-peer`'s `session`), PAM's
transaction and its fail-closed cases, the session start through systemd;
since 2026-12-22 (decision 0270) the password policy at the door, the
per-account wait in place of the machine's lockout, root's `verify` for
programs through `pam_exec`; Linux-PAM's binding (the crate `atomos-pam` since 2026-12-24); a fuzz target for
the greeter's calls (`read_login_call`); the DQ-3 spike's QEMU test, which
judges a real kiosk session with the caller check's matcher.

Built (2026-12-29, roadmap M6.36): [the person's store
key](#the-persons-store-key) -- opened or made in the daemon's transaction,
sealed under the password and the TPM (`atomos_tpm::person`), the password before asked until it opens the key or the wait
stops it, the file set aside, never deleted, only on the person's word or
the TPM's answer that it is not its own, and the key handed to the store,
once systemd started it, in secret memory (`atomos_secret::handover`),
each against a stand-in TPM, systemd and store in the daemon's tests and
against a software TPM in `atomos-tpm`'s and `atomos-login`'s oracles
(amended 2026-12-29, the review's fix round). Changed 2026-12-30
(D-20261230-0108-4, D-20261230-0240-6): one record R per person and
machine in `/var/lib/atomos-persons`, S and K derived from it, the
records named under the machine's naming key; and [the machine's offline
tries](#the-machines-offline-tries), one count, the TPM's own (as
D-20261230-0939 rules it, the same day). Changed 2026-12-31 (38-personwait;
D-20261230-0939 and D-20261230-0240-6 as amended that day): every try at
the TPM, the password PAM took among them, weighed by the machine's gate
-- 28 of 32 where the TPM's lockout authorization is set, four where it is
clear -- and charged to the person's own line of tries, kept in the place
of attempts; a person held let in, told when their store opens; the naming
key sealed `noDA`; and a start the TPM signs as following no shutdown said
as a security event. Changed 2026-12-31 (personledger; decision 0270 as
amended that day): beside each person's line, a ledger of the failures
they put into the TPM's count, forgiven only as that count falls, the
oldest first, a rise it did not charge entered as nobody's and forgiven
in its turn; a person's try held while five of theirs stand there --
within one start until the place of attempts outlives it (M22.16, M6.44).

Built (2026-12-31, block greeter2; roadmap M22.17 and M22.16's wiring;
amended 2027-01-02, decisions-r110 R110-1): the login screen and its
daemon are laid, but the machine opens its one person's session as it
starts, with nothing asked, until persons have their ways to sign in -- a
stopgap with its last day (`ci/temporary-code.tsv`, M22.16, Q-712), which
07-setuppersons turns to the login screen and takes out; no field or
setting selects it. Her session that fails for good gives the screen to
the login screen, on the second console. The desktop module lays the
daemon's unit, `atomos-login.service` -- at the baseline with no exception,
`Type=notify`, its memory and cores kept off the disk ([the daemon's
unit](#the-daemons-unit-at-the-baseline)) -- its account `atomos-login` (declared by the module, made by the
accounts' composer), the unit in `shadow` and, for the persons' records,
`tss` with the TPM, and the PAM services `atomos-desktop`, `atomos-greeter` and
`atomos-login` from one table, each unit's `PAMName=` from the same row
([desktop](../modules/desktop.md)). A person's session is the unit
`atomos-desktop@<account>.service`: at a sign-in the daemon starts it once
the password is right, while the login screen holds the screen, waits for
systemd's job to end, asks logind to bring her session in front, and
answers the greeter once logind says it is; the greeter then ends, its
compositor with it. No unit conflicts with another. Once the machine
starts to its login screen, her session is on the second console, never
started at boot, and her unit's clean end, a logout, starts the login
screen again.

Waiting, each its own block:

1. **The rest of the wiring**: `desktop:` for more than one person
   (REQ-LOGIN-175, 03-secondpersonwalls); the console's and polkit's stacks handed to
   `verify`; a password stack that refuses every program setting a
   password, so that a password is changed through the daemon alone; the
   QEMU claims that a weak password is refused at the console and in the
   greeter alike and that their count is one (M6.29).
2. **The greeter**: the program is built (2026-12-22, `atomos-greeter`
   and its model; [its port](ports/greeter.md)) on the login client,
   `atomos-login-client` -- the connection, the prompt and its password
   buffer, which the lock screen shares -- and held to the real daemon by
   its window tests, and started by its own unit beside the compositor's
   greeter mode (item 3); it ends once the daemon said the person's
   session is in front (block greeter2).
3. **The compositor's greeter mode** -- built (2026-12-23, block
   greetermode; 2026-12-25, block greeterunit, roadmap M22.366;
   [the compositor's map](ports/compositor.md)): `--greeter` binds its
   socket in its unit's runtime directory and serves on it the login
   screen's unit alone -- a process of `atomos-greeter.service` in the
   greeter's account's session slice, as that account, in the role
   `Greeter`; every other connection is closed before a byte of it is
   read, and said. It starts no program and holds no connection to the
   daemon: the greeter connects itself (`--login-socket`), answered by its
   unit. The desktop module lays both units, the account `atomos-greeter`
   and its PAM service ([desktop](../modules/desktop.md)): the compositor's
   unit wants the login screen's, each bound to the other, so that a stop
   of either stops the other; the login screen started again alone on a
   failure, three times in a minute at most, then failed, which stops its
   compositor (DQ-18); a compositor that crashed is started again, and the
   login screen, its display gone, ends and is started again after it. The
   compositor's unit starts where the session the machine opens at boot
   failed for good (block greeter2; decisions-r110 R110-1), and at boot
   once 07-setuppersons turns it. The greeter's keys and role
   carry over from block greetermode. The handover frame each compositor
   takes and gives the screen up through is built (decision 0269,
   M22.166); the order of [the handover](#the-handover) is built (block
   greeter2), its baton and fade are 47-greeter's.
   Built with it: **a compositor that restarts -- a crash, a restart asked
   for -- starts locked** where its session was not known to be unlocked
   (locked, or its lock changing), before it accepts input or draws a
   client; it keeps the record in its unit's file descriptor store
   ([desktop](../modules/desktop.md)). A session never locked starts as it
   did. The lock role's connection keeps what it has until its own blocks
   (lockclient1, loginforms). **The login screen's liveness waits**, a
   row of its own: the compositor holds the greeter privileged and never
   ends it as hung, so a login screen that hangs holds the screen until
   its unit or an administrator ends it -- nothing yet tells a hung one
   from a slow one (a watchdog of the unit's, or the compositor's ping).
4. **The lock screen's client** (M22.11): GTK 4 cannot hold an
   `ext_session_lock_surface` on Debian 13 (gtk4-layer-shell's session lock
   arrives in 1.1, trixie has 1.0.4); the lock role's toplevel is placed by
   the compositor as the lock surface instead, while the lock itself is
   taken and released by the protocol.
5. **The store key's unit settings** (roadmap M6.36): laid 2026-12-31
   (greeter2): the daemon's unit has the TPM (`DeviceAllow=/dev/tpmrm0 rw`
   and the device's group, `TpmRole::PersonsRecords`) and reaches its two
   kept places by path -- the records in `/var/lib/atomos-persons`, the
   attempts in `/var/lib/atomos-login` -- in `ReadWritePaths=` and
   `RequiresMountsFor=`, with no `StateDirectory=` (the coordinator's note
   of 2027-01-02 09:24).
   Until then the
   QEMU claim `store_handed`
   (`crates/atomos-cli/tests/qemu/store_handed.rs`) starts the daemon as
   a transient unit of root's on a PAM stack of the test's, on the desktop
   image and its own TPM, with the login screen and the store stood in by
   the test's guest program (`tests/programs/store_handed_guest.rs`) in
   the login screen's unit and in a store unit made of a runtime
   template: no store to start said to the person, the store started and
   waited for at the next login and the key handed to it, a changed
   password asking for the one before after a typo, another unit's
   process at the store's socket handed nothing, a password PAM refuses
   never reaching the TPM -- and the TPM's own counter read back once the
   machine is off: the changed password and the typo, two failures. No key
   after a suspend until the unlock waits for the store's side
   (22-credentialstore). A reset of the TPM's lockout through the vault's
   lockout authorization, braked, ledgered and notified (Q-481), waits for
   the first act that resets it.
6. **The rest of M22.16**: the person's datasets opened at login (M6.27),
   `oom_score_adj`, the standby power-off. The KMS thread's realtime grant
   is not the daemon's: it is `atomos-realtime`'s, a program of its own
   that holds `CAP_SYS_NICE` (decision 0253, M22.150), so that this daemon
   keeps no capability and `ProtectProc=invisible`.

None of the blocks above lifts the refusal of a second person at one seat
(REQ-LOGIN-175, 2026-12-30): it is a condition on several blocks, not a
block of its own. `desktop:` for more than one person stays refused,
whatever of the above has landed, until the walls between persons stand --
the lock that refuses logind's `Unlock` and locks before a switch asked by
a key (REQ-LOGIN-73 and REQ-LOGIN-181, M22.109; the compositor's lock role
is granted to no unit yet), no device kept by a session at the back
(REQ-LOGIN-171, M22.775 and the rows it names), the person's bus their own
(REQ-LOGIN-172, M22.378), their network profiles changed on their own
requests alone (REQ-LOGIN-173, M21.31) and the lock before a switch of
person (REQ-LOGIN-174, M22.777).
