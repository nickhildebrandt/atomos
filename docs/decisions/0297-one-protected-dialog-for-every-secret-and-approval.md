# 0297 -- One protected dialog for every secret and approval, and atomos's own authority

**Date:** 2026-12-23 · **Status:** proposed (the study trusteddialog, 2026-12-22/23, corrected by
the planning block dialogbriefs; written by the block dialogrecord). It
rests on the owner's decisions of 2026-12-22 22:27, 22:28, 22:29 and 22:31,
22:33, 22:41 and 22:42, on his answer in Q-616, and on the coordinator's
decision of 22:31 on elevation. Of the seven questions to the owner
(below), five were settled by him on 2026-12-23, and the other two, run0
through the authority (3) and the narrowing of the prompt-free elevation
over SSH (7), on 2026-12-27 (D-20261227-1526-31, -32); all stand below as
settled. The record stays proposed while accessmodel's question on
`auth_admin` (below) is open: raised in accessmodel's report, not yet put
to the owner. Each implementing block appends here, dated, what it
settles, and amends the records it changes. References to the study (its
sections, its lab runs, its reviews' findings F2 to F8) are to
trusteddialog's report, kept with the project's coordination records.
· **Amended by:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
2026-12-26: the dialog drawn by atomos's own library on the graphics card;
the owner's answers of 2026-12-27 15:26 (D-20261227-1526-31, -32):
questions 3 and 7; D-20261230-0009 (the owner, 2026-12-30: no machine has
a start PIN);
[0456](0456-who-may-do-what-on-a-device-as-one-model.md), 2026-12-31
(D-20261229-2236, D-20261229-2312): question 6's "no sixth right"
replaced by `administer`, and the certificate's right of question 7 the
one that makes root there; [0406](0406-bluetooth-leaves-atomos-1-0.md),
2026-12-27: the Bluetooth agent no asker

> **Amended 2026-12-27** by [decision 0406](0406-bluetooth-leaves-atomos-1-0.md)
> (the owner, D-20261227-1045): the Bluetooth agent is no asker of the
> dialog's: Bluetooth is gone.

**Paragraphs:** CONTRIBUTING sections 3, 5, 12 and 14; rulebook R1.5,
R18.6, R22.34, R22.36, R22.38; roadmap, claimed for the blocks that build
this design and written by each of them: M4.124, M4.125, M4.127, M4.128,
M6.31, M22.227 to M22.238, and M4.126, held on question 3 (dropped
2026-12-28: question 3 answered no); the existing rows
it amends are named under Consequences.

**Builds on:** [0096](0096-the-administrators-rights.md) (its fixed rights),
[0216](0216-a-peer-s-identity-by-its-pidfd.md) (a peer by its pidfd),
[0228](0228-the-d-bus-broker-s-core.md) (the broker),
[0270](0270-one-password-policy-enforced-through-the-login-daemon.md)
(one verifier, one count),
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (one
permission model)

> **Amended 2026-12-26** by
> [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
> (the owner's order of 2026-12-26 12:11, D-20261226-1736, and his answer of 17:14,
> D-20261226-1714: applications draw on the graphics card alone, the views
> of security among them, with no processor renderer, not as a fallback
> either, D-20261226-1715-2): the dialog keeps its look, its sandbox's
> other walls and its one way of asking, and is drawn by atomos's own user
> interface library on the graphics card, no longer with cairo. Its
> sandbox's "no devices" gives way to the render node alone, with the
> graphics calls it needs allowed one by one (decision 0293's ioctls by
> request number), and `MemoryDenyWriteExecute` is measured with Mesa on
> the test laptop's card (block uipromptview); if the driver needs memory
> both writable and executable, it is put to the owner then. Its memory
> started ahead (about 25 MB) is measured again on that path. The
> protected surface stays out of screenshots and casts. No screen reader
> reads the dialog: accessibility is not wanted (D-20261226-1638).

> **Amended 2026-12-28** (the block confinementrecord; the owner's
> answers of 2026-12-27 15:26, D-20261227-1526-31 and -32, and of
> 2026-12-28 03:05, D-20261228-0305-4; the study confinementwhole §4.10;
> decision [0411](0411-rights-and-separation-of-every-program-as-one.md)):
>
> - **Question 3 is answered no.** The owner (in German; translated): "we
>   said we stay with run0". run0 stays systemd's own; no program of
>   atomos's own takes its place; the dialog shows the unit and the
>   caller, not the command; 10-elevate stays withdrawn (roadmap M4.126
>   with it).
> - **Who is an administrator follows groups** (the same answer): the
>   owner asked for "simple group rules, which come through Identity
>   anyway", and where there is no Identity, rules in the YAML
>   (translated). This restores the owner's Q-364 of 2026-12-12 --
>   administrative groups declared in the project's YAML or in Identity --
>   and changes the coordinator's ruling of 2026-12-22 22:31 (Context,
>   below: "from the project's signed administrator list alone; Identity
>   never grants rights") and point 4's "from the signed administrator
>   list alone". The study's one question for the owner, F1, whether a new
>   membership takes effect only once signed, so that whoever breaks into
>   Identity makes no administrator, he answered on 2026-12-28 03:05
>   (D-20261228-0305-4): a new administrator is valid only once an
>   existing one has signed; carried by 01-onepermregister. **The later
>   word stands** (the coordinator's ruling, 2026-12-28): D-20261227-1526-31
>   and D-20261228-0305-4 replace D-20261225-0852's "without the control
>   plane a project has exactly one administrator"; several administrators
>   are possible without Identity, by the YAML's groups, each further one
>   valid once an existing one has signed. The rest of D-20261225-0852
>   stands. The groups are built by 04-adminidentity, which the
>   coordinator re-frames for them and which amends 0096, Q-392 and Q-482.
> - **Question 7 is answered yes**, as the owner put it (translated): "only
>   with an administrator's certificate and never from the same machine, so
>   that malware does not log itself in" -- the question's own words, which
>   he read out and approved ("makes sense in any case"). A root-granting
>   action goes without a prompt over SSH only where both hold, each read
>   from a source the person cannot write: the login used an administrator's
>   certificate holding a right that makes root on this machine, by
>   `may_become_root` (*amended 2026-12-31*, [decision
>   0456](0456-who-may-do-what-on-a-device-as-one-model.md), D-20261229-2236
>   and D-20261229-2312: before, "holding a right on this machine", which
>   read literally gave root to a holder of `lock` or `diagnostics`); and
>   the connection did not come from the machine itself -- the route back to
>   the peer leaves by an interface that leads off the machine (a physical
>   link or a configured tunnel), never by the loopback or an interface the
>   machine made for its own pods, virtual machines, containers or
>   development environments, since malware in a guest on the same machine
>   is "the same machine". Both are read by 42-pamexit2's session registrar
>   -- the remote end from the SSH session's own socket, never from
>   `SSH_CONNECTION`, and, once the registrar records it beside the remote
>   end (the study's addendum A-7 to 42-pamexit2, not yet in its brief), the
>   administrator's certificate the login used -- and judged in the
>   authority's one predicate; carried by 43-sshrights, after 42-pamexit2
>   and so after systemd 263.
> - **The recommendation's fourth condition, "the key was not
>   agent-forwarded", is not built.** The owner did not ask for it, and no
>   server can read it: a signature made through a forwarded agent is the
>   same as one made where the key lies. Only the client can bound it
>   (OpenSSH's per-hop agent restrictions) or a key that needs a touch,
>   and an administrator's key is a file with a password
>   (D-20261227-2310-2). A check that could only always refuse is no
>   condition.

## Context

The owner decided on 2026-12-22, by voice:

- **22:27:** password prompts, approvals and the keyring run under a user of
  their own, and everything security-relevant goes through them -- polkit,
  WebAuthn, the TPM, password managers, the keyring -- on atomos's own D-Bus
  broker, security first.
- **22:28:** the protected dialog covers everything security-relevant,
  consent questions included, with a check that nothing asks another way.
- **22:29, made final at 22:31:** a person's privacy is theirs alone; a
  project never sets or presupposes a privacy setting.
- **22:33:** atomos gets a polkit of its own, entirely in Rust. Apps ask at
  the first use for notifications and for running in the background.
- **22:41 and 22:42:** isolation never causes an incompatibility, a further
  workaround or a dead end for the person; security stays first, and not
  obstructing decides between equally safe ways.

His answer to DQ-15 in Q-616 (2026-12-20): no secure attention key; the
anti-spoofing of trusted prompts is dimmed outputs and a badge no client can
overlap.

The coordinator decided at 22:31 (from Q-392, Q-364 and 0096): elevation
comes from the project's signed administrator list alone; Identity never
grants rights. (Changed 2026-12-27 by the owner's D-20261227-1526-31: see
the amendment of 2026-12-28 above.)

What the study found against these decisions:

- **Upstream polkit cannot take an agent under another uid.** Its
  registration refuses a non-root caller whose uid differs from the
  subject's (`polkitbackendinteractiveauthority.c:2832-2847`), an agent must
  sit inside the session, and any process of the person may register an
  agent when none is registered: a phishing slot by design.
- **Every prompt planned until then ran as the person**: the polkit agent of
  0244 as the compositor's prompt role, the keyring, the network secret
  agent, the permission service's prompt that 0274 has the compositor start.
  A process of the person's own uid reads, signals and attaches to all of
  them.
- **Measured** in a QEMU prototype (trusteddialog section 6, on a build
  VM): the whole path ran -- run0, systemd, an authority of atomos's own,
  the dialog under its own uid, a root verifier -- in 155 to 249 ms from the
  request to the dialog on screen without a process started ahead, at 25 MB.
  The person's own uid failed against the processes of the dialog, the
  authority and the bus on 14 of 16 levers; the other two, `cmdline` and
  `status`, are public for every process. A relay put in place of a socket
  in the person's runtime directory was caught only by the dialog's own peer
  check: a socket the person can reach is a hole.
- **Two reviews**, one an attacker's, found ways to misuse the real dialog
  the first draft left open (a forgeable app identity, a run0 command swapped
  in a compromised shell, a client cursor drawn over the prompt, the custody
  of a listening Prompt socket, set-user-ID programs that still verify the
  password). The decision below closes all but the run0 swap, which is
  question 3.

## Decision

1. **One dialog, `atomos-prompt`.** A system unit under an account of its
   own, one process per question, with one process started ahead per
   session (discarded at a switch of person).
   - Sandboxed as measured: an empty file system view (read-only `/usr`,
     fonts and the sockets it reaches), no network, `@system-service`
     without `@privileged`, no capabilities, `MemoryDenyWriteExecute` with cairo
     rendering, no devices, non-dumpable, no core dump, no swap.
   - Asked only by five askers -- the authority, the keyring, the permission
     service, the Network Manager and the login daemon (a sixth, the
     Bluetooth agent, went with Bluetooth, decision 0406) --
     through one interface, the Varlink interface `io.atomos.Prompt`, in
     fixed forms per asker. Strings from outside are shown as data, never as
     markup. Only identities the person's programs cannot forge are shown.
   - Input counts only from 400 ms after the dialog's first frame, and input
     from before that frame is discarded; there is no default button. One
     queue across all askers, with caps per person and asker and refusals
     that stick. Never on the person's accessibility bus.
   - The owner's "the TPM" of 22:27 reaches the secrets asked in the
     running session. This is the coordinator's reading of 22:27, recorded
     on 2026-12-23. Before the compositor runs no machine's start asks for
     a PIN: no machine has one (*amended 2026-12-30*, D-20261230-0009, the
     owner; [0080](0080-physical-access-and-the-pin.md) as amended), where
     this point said the machine's PIN stayed as 0080 said.
2. **Its connection to the compositor is made per question by the login
   daemon**, for a live question of that session: a socket pair whose end
   the compositor receives with the question's cookie and serves only while
   the cookie is live. No listening Prompt socket exists. The compositor
   serves it in the **Prompt role**: above everything, the pointer included
   (the compositor draws its own cursor while a prompt is up); input to it
   alone, synthetic input never; dimmed outputs and the badge, carrying a
   marker the person chose at setup that apps cannot know; never captured;
   cancelled at lock and at a switch of person. The compositor is
   non-dumpable and reads only system keymaps, cursors and fonts.
3. **Passwords typed there go to the login daemon, the one verifier**
   (0270), which tells the asker the outcome; a typed secret never goes back
   to an app. No set-user-ID or set-group-ID file and no file capability
   exists on any image (`unix_chkpwd`, `mount`, `umount` and `ssh-agent`
   stay as files without the bit, since PAM and services call them).
   The login daemon admits root callers from listed system units alone. The
   unlock and new-password fields are the dialog's.
   **Amended 2026-12-25** (M0.129 fix round 1, the review's pair 3): the
   parenthesis named `pppd` as a file kept without the bit (proposed by
   the block dialogrecord, 2026-12-23); that is superseded by decision
   [0300](0300-the-exit-from-debian.md) point 3 (the owner's voice,
   2026-12-23 02:06), an owner's decision over a lane's: `pppd` is removed
   from every image, and NetworkManager's `pppd` goes at roadmap M21.27.
4. **`atomos-authority` serves `org.freedesktop.PolicyKit1` on every image**,
   under an account of its own, without capabilities:
   - actions compiled at build; root-granting actions from the signed
     administrator list alone (changed 2026-12-27 by D-20261227-1526-31:
     administrators by groups, a new one valid once an existing one has
     signed, D-20261228-0305-4; the amendment of 2026-12-28 above). The
     owner's 2026-12-23 08:18 gives becoming root to project administrators
     alone and adds no right (question 6 below); this record reads that as
     0096's `full`, the one of its rights that allows everything (and,
     since 2026-12-31, `administer` on its scope: question 6 as amended);
   - no rule engine, no agents, no set-user-ID helper;
   - alone, not joined with the broker, the login daemon, the keyring or the
     dialog: least privilege per job, sharing crates, not a process;
   - Q-364's optional absence of the prompt stands as the owner gave it.
     Narrowing it over SSH to an administrator's certificate, never from the
     machine itself or a forwarded key (attacker review F6), would amend his
     decision, so it is question 7 below, and the authority builds Q-364's
     form until he answers (**answered 2026-12-27**, D-20261227-1526-32:
     over SSH, without a prompt only with an administrator's certificate and
     never from the machine itself; built in the authority's one predicate
     by 43-sshrights);
   - a presence check for a person's own tools: a caller checking its own
     subject for an action the catalogue lacks learns that its own person is
     present and is granted nothing more, since the answer gives it nothing
     it could not get by asking its person.
5. **The person's bus, keyring and portal run as system units under
   accounts of their own**, in the person's `user-<uid>-session.slice`, each
   with `User=` of its own account, reached at addresses the person cannot
   replace, their consent scoped per call and per connection. A person's
   apps are units of the system manager below the root-owned
   `user-<uid>-app.slice` (question 1 below), so the dialog and the keyring
   name an app by that root-owned unit path, read by atomos-peer. A restart
   action and a session-filtered reader of these services' journal are the
   person's way out (22:41); the keyring exports and imports through the
   dialog.
6. **What every asker shares:** the subject, read once from the kernel,
   the same object shown and granted (atomos-peer, 0216); presence, verdict
   and the access record (`atomos-access`, a new leaf crate, its verdict
   ordered so that an error is a refusal by construction); and the one way
   to ask, `io.atomos.Prompt` with its interface crate. The decision tables
   stay apart -- polkit's actions and the signed list in
   `atomos-authority-model`, a person's consent in `atomos-permissions` --
   because their inputs and scopes differ. A grant is a value only the
   dialog's client makes, from a closed set of origins. A document's own
   secret (a PKCS#12 passphrase) is typed in one widget of the desktop kit,
   inside the app that consumes it; a token's PIN goes to the service that
   holds the token, through the dialog's PIN form.

## The questions to the owner

The study asked three (1 to 3); dialogbriefs added three and numbered all
six as below, and the record's review added the seventh. These numbers are
kept, since briefs cite them. (dialogbriefs' own summary for the owner
numbered question 5 below as its "Q4" and question 6 as its "Q5".)

1. **An app's or a Console tab's name in the dialog.** The study
   recommended apps and tabs as units of the system manager, so that the
   name shown is one the person's programs cannot forge. **Settled
   2026-12-23** by the owner's 07:20 (the person's session in the user
   slice), 08:02 (no service manager per person) and 08:22 (the system
   manager starts a person's programs): a person's session, apps, sound and
   helpers included, lives in the person's user slice; no per-person service
   manager remains; the system manager starts a person's programs. Carried
   by 12-appunits (M22.238) with 01-sessionunits and 13-appunitname; 0238 is
   amended there, and shellglue's measurement of the person's manager (not
   yet on develop) gets its dated note from 01-sessionunits.
2. **Who starts the shell's parts.** The study recommended that the
   compositor start them again, on socket pairs it connects, against the
   owner's 2026-12-22 20:30. **Settled otherwise 2026-12-23** by the same
   decisions (07:20 and 08:22): the shell's parts are
   units of the system manager in the person's user slice, laid by
   00-sessioncompose; 07-shellpartsstart (M22.239) is withdrawn. Q-641 and
   R22.34 are amended by the blocks that build this.
3. **run0 through atomos's authority, which shows and starts the command.**
   **Settled no 2026-12-27** at 15:26 by the owner (D-20261227-1526-31; the
   amendment of 2026-12-28 above): run0 stays systemd's own, as the "With
   no" below says. The question as it was asked: systemd's run0 asks polkit
   about a transient unit, not about the command (lab run 7: `unit`, `verb`,
   `polkit.message`), so the dialog cannot show what will run, and a shell
   an attacker controls can swap the command after the person approved what
   they typed.
   - Recommended: yes. `run0` becomes atomos's thin client of
     `io.atomos.Elevate`; the authority resolves the executable, shows that
     argument vector in the dialog, marks a path the person can write, and
     starts exactly that transient unit itself (10-elevate, M4.126, held on
     this question). Elevating from a shell an attacker controls is then
     visible, not preventable.
   - With no: systemd's run0 stays as Q-364 writes it; the dialog shows the
     unit and the caller, not the command; 10-elevate is withdrawn; no pkexec
     front is needed, since no image ships pkexec or a caller of it.
   - Either way, settled by the owner's 08:18: becoming root is run0 and for
     project administrators alone; no sudo, ever.
4. **A compositor protocol for a person's own panels and overlays, granted
   in the dialog.** **Settled 2026-12-23** at 02:51 (the owner; record
   0232): the compositor offers that protocol to no client, so the
   dialog grants nothing of the kind.
5. **A person's own lock and dialog keeping a failure wait of their own**
   (attacker review F8: whoever reaches the greeter can make the owner wait
   at their own lock). The study recommended yes. **Settled no 2026-12-23**
   at 07:33 by the owner: failed passwords keep counting together
   everywhere, the person's own lock included, so that a thief gets no
   further tries anywhere. 0270's one count stands, at its stated price: an
   hour's wait at most, never a lasting lock.
6. **A sixth administrator right `elevate`** beside 0096's five
   (permissionseverywhere's recommendation). **Settled no 2026-12-23** at
   08:18 by the owner: becoming root is run0 and for project
   administrators alone; no right to elevate for anyone else; no sixth
   right; people who need tools work in development environments. This
   record reads root-granting actions as following `full` (point 4).
   **The clause "no sixth right" replaced 2026-12-31** ([decision
   0456](0456-who-may-do-what-on-a-device-as-one-model.md); the
   coordinator's D-20261229-2236 of 2026-12-29 on the owner's delegation,
   and D-20261229-2312): `administer` is a right of the catalogue, root on
   the machines of its scope that are not infrastructure, decided with
   `full` by one function, `may_become_root`; a right to act for persons,
   `persons`, is another, which gives no root. The rest stands: becoming
   root is run0 and for project administrators alone, and no right to
   elevate is given to anyone else.
7. **Prompt-free elevation over SSH narrowed to an administrator's
   certificate.** **Settled yes 2026-12-27** at 15:26 by the owner
   (D-20261227-1526-32; the amendment of 2026-12-28 above): the
   certificate and "never from the same machine", without the fourth
   condition on forwarded keys, which no server can read. The question as
   it was asked: Q-364 (the owner, 2026-12-12) gives root-granting
   actions an optional absence of the prompt, and says nothing of where the
   session came from. The attacker review (F6) found that this lets a
   process that reaches an administrator's session elevate without anyone
   typing anything: a program on the machine itself logging in over
   loopback, or a forwarded agent's key used from another machine.
   - Recommended: yes. Without a prompt only where all hold, each read from
     a source the person cannot write: the session is SSH's, its login used
     an administrator's certificate holding a right that makes root on
     this machine, by `may_become_root` (amended 2026-12-31 by decision
     0456, D-20261229-2236 and D-20261229-2312, as in the answer above),
     the connection did not come from the machine itself, and the key was
     not agent-forwarded; any condition that cannot be read trustworthily
     refuses.
   - Until he answers, and with no: the authority builds Q-364's form, the
     optional absence of the prompt for project administrators as the
     signed list declares it, without the conditions above; the conditions
     are kept in one predicate so that a yes adds them in one place.
   - With yes: Q-364 is amended (dated), and an administrator who used a
     forwarded key or logs in from the machine itself loses the prompt-free
     path; over SSH, where no prompt is shown, the action is refused.

## Alternatives

- **polkitd with a patch**: a patch carried for ever against upstream,
  JavaScript rules on a 101,000-line engine, and a history of CVEs in
  classes this design removes (set-user-ID, pid races, client-supplied uids,
  fail-open errors); the owner chose an authority of atomos's own (22:33).
- **An agent of the person's uid relaying to the dialog**: the person's own
  processes reach the relay, and the phishing slot stays.
- **The dialog started by the compositor as the person**: the person's uid
  reads and attaches to it, against 22:27.
- **A listening Prompt socket passed at session start**: the dialog would
  learn who called `listen()`, not who accepts; custody would rest on
  close-on-exec in every child of the compositor; one dialog account could
  reach every session.
- **The authority joined with the broker, the login daemon or the keyring**:
  one fault reaches all IPC, the shadow file, or the secrets; sharing crates
  gives the gain without the loss.
- **One dialog process for the whole session**: one question's secret or
  state could reach the next.
- **An askpass for foreign tools**: it returns the typed secret to an app.
- **A rule that scans the code for other ways of asking**: an absence scan,
  against the owner's rule of 2026-12-22 05:29; one way to ask is made by
  construction instead (13-onewaytoask, M4.128).

## Consequences

- **Records to amend, each by the block that changes it:**
  - [0244](0244-the-polkit-agent-asks-polkit-s-socket-activated-helper.md):
    superseded in points 1 to 3 and 5 to 7, and in point 4 but for the
    port of GNOME Shell's dialog on GTK 4 and libadwaita and its model's
    bounds: the program `atomos-polkit-agent`, its name and its speech on
    the system bus are superseded, since there are no agents (point 4) and
    the dialog is asked only through `io.atomos.Prompt` (point 1).
  - [0242](0242-atomos-s-own-secret-service.md): points 1, 2, 4, 6, 8, 9
    and 10.
  - [0245](0245-a-person-s-network-profiles.md): a person's profiles'
    secrets kept by the keyring under its account.
  - [0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md): the
    confirmation in the protected chooser.
  - [0270](0270-one-password-policy-enforced-through-the-login-daemon.md):
    the root caller class.
  - [0227](0227-the-portal-front-end-is-atomos-s-own.md) and
    [0219](0219-the-compositor-s-privileged-interfaces.md): the portal
    judged by its account.
  - [0274](0274-one-permission-model-one-store-two-ways-to-grant.md),
    sections 2, 5 and 6: the prompt is this dialog, not a program the
    compositor starts.
  - [0238](0238-apps-are-launched-by-d-bus-activation.md): question 1.
  - shellglue's measurement of the person's manager (not yet on develop):
    its dated note that the owner's 08:02 rests on it, from 01-sessionunits.
  - Q-364: the owner's 2026-12-23 08:18 (who becomes root); again if
    question 3 is answered yes (run0 as atomos's front); again if question 7
    is answered yes (the prompt-free elevation over SSH narrowed).
  - Q-641: question 2.
- **Rules:** R22.34 (a third origin of a privileged connection, the login
  daemon's per-question pair; its point, a connection no client can obtain,
  kept), R22.36 (the unlock field moves to the dialog), R22.38 (the dialog
  is started and restarted by the system, not the compositor).
- **Roadmap rows amended in place:** M22.13 (its agents), M22.83, M3.36,
  M12.1, M22.39, M22.107, M21.31, M22.20, M22.174, M6.29. 28-polkit128 is
  withdrawn.
- **Designs not yet recorded on develop that this one touches,** each
  named by its design and the lane that brings its record:
  - the graphics device's (lane graphicsdevice): its `login1.chvt` rule is
    compiled by the authority;
  - the hand-over between greeter and session (lane seamlessflow): prompts
    are cancelled before an announced switch;
  - the one accounts reader of the desktop kit (lane kitdedup): the
    authority and the dialog read accounts through it;
  - the device admission (lane deviceidentity, being redone by
    admissionredesign since the owner sent its design back on 2026-12-23 at
    08:22): the scanner's confirmation is in the chooser until the admission
    that replaces it decides otherwise.
- **What it costs:** a restart action and a session-filtered journal reader
  are needed for every service moved off the person's uid; about 25 MB per
  session for the process started ahead; the dialog renders with cairo, not
  GL; no screen reader reads the dialog until the compositor mediates
  reading (atomos has no screen reader yet, R1.5); `passwd`, `su`, `chfn`
  and `chsh` leave the images, and run0 and the Settings replace them.
- **What it makes easy:** one place shows every question and is tested
  once; a password typed in a running session gives rights only through
  this dialog; what is shown and what is granted are one object.
- **To reverse:** each asker holds one client of `io.atomos.Prompt`, so the
  dialog's place can change behind one interface; moving it back under the
  person's uid would undo the owner's 22:27 and is his alone to reopen.

## Settled by the implementing blocks

- **2026-12-23, accessmodel (M4.124): the cut's crates and their names.**
  - `atomos-access`, a leaf on `atomos-error` and `atomos-journal`
    alone, holds what every asker shares beneath its own tables:
    `presence` (permissionseverywhere section 6's five clauses, one pure
    function over facts the caller read; a fact not known is never
    presence, and its proof, `Present`, is a value only the function
    makes), `verdict` (`Grade`: `Refuse < Ask < Once < Allow`; a question
    is asked only with the proof of presence; the one conversion from a
    failed decision, `Verdict::of`, refuses and says the failure whole)
    and `record` (the access record's six fields, written in journald's
    native protocol by `atomos-journal`'s one writer, `native`; counted
    only where `_TRANSPORT=journal`, the mediator's `_SYSTEMD_UNIT` and
    `_UID` say a mediator's system unit wrote it and no
    `_SYSTEMD_USER_UNIT` is there). A process's identity is the caller's
    type, so that the subject stays atomos-peer's alone.
  - `atomos-authority-model` holds point 4's decisions without a bus:
    the image's actions' files compiled at build into one JSON table (no
    XML at run time; `atomos-xml`'s `read_declared` takes polkit's
    document type with no internal subset, which stays refused), the
    subject forms and details read bounded, who may check for whom, the
    thirteen actions that grant root (`ROOT_GRANTING`, each with its
    reason), the rules decided elsewhere (`DECIDED`), a package's rules
    file translated where it is declarative (`script`: an action or its
    beginning, a user, a group, `local`, `active`; `addAdminRule`, a
    `NOT_HANDLED` before another statement of its function and every
    other form refused at build, and so is a package's rule that would
    authorise an action granting root), temporary authorisations, and the
    decision. A subject of root is authorised as polkit authorises it --
    it holds every right already. A temporary authorisation is kept only
    for exactly what a mechanism's check named -- the subject's process
    and user, the action and the details -- by the proof the check alone
    makes. The record's sources gain `package`: a verdict from a
    package's translated rule is told from the project's own.
  - **The review's round (the coordinator's ruling, 2026-12-24 01:35).**
    Every action of the image that a person who is no administrator
    could be granted `yes` or `auth_self`, by its defaults or by a rule,
    stands on one classification -- root-granting (`ROOT_GRANTING`, now
    with libvirt's manage and API, mountfsd, PackageKit, import1,
    `machine1.manage-images` and realmd; fwupd's row removed 2026-12-28 by
    [decision 0416](0416-no-firmware-updates-before-1-0.md), since no image carries
    it) or ordinary (`ORDINARY` and the
    image's own rows), each with its reason -- or the build fails by its
    name: a new package's action stops the build until someone
    classifies it. A package's rule keys only on a group the project
    declares, or the build fails naming the file, the action and the
    group; an administrative group (`adm`, `sudo`, `wheel`) is met by
    the signed list's administrators alone, never by `/etc/group`
    (Q-364), and only such a rule may authorise an action that grants
    root. The login daemon's start of a session unit names each declared
    person's `atomos-desktop@<account>.service` exactly -- never root's.
    A challenge from a rule is met by a kept authorisation as a
    default's is; an implied authorisation carries its implying action's
    source; and `check` is the one entry that composes the steps, every
    failure on the way a refusal. The signed list's administrators are
    `administrators` in the table, apart from polkit's `owner`
    annotation.
  - **Open for the owner** (raised in accessmodel's report, not yet put
    to him; built as the recommendation until he answers): `auth_admin`
    is answered as an owner authenticating as themselves, and a subject
    who is no owner is refused at once -- never asked to have an
    administrator type their password for them -- for every action, not
    only for those that grant root, which his 08:18 settles. The
    recommendation, since Identity never grants and the signed list names
    who administers: no person types an administrator's password into
    another person's session. (Its premise changed 2026-12-27 by the
    owner's D-20261227-1526-31: administrators by groups, from Identity or
    without it from the YAML, a new one valid once an existing one has
    signed, D-20261228-0305-4; the recommendation itself does not rest on
    where the list comes from: whoever administers, no person types an
    administrator's password into another person's session.)
    And a caller who is neither root nor the action's owner checks for its
    own process alone, not for every process of its user as polkit lets
    it (an implementation detail, said here because it narrows polkit's
    interface).
- **2026-12-24, impliedaction: an action granted through another is
  classified too** (foldtrain4's finding, confirmed by the coordinator).
  The classification of the review's round counts an action a person who
  is no administrator could be granted through an action that implies it
  (`org.freedesktop.policykit.imply`, one step, as the decision's step 5
  takes it), and the build names both: "B, implied by A, which a person
  who is no administrator is granted by …". The build and the decision
  answer by one step 3 (`decide::answered_by`), the build for every rule
  that may apply and every standing at once; a property test holds them
  together over generated tables, subjects and temporary authorisations.
  Step 5 now takes the implying action through steps 3 and 4 as they
  stand: a temporary authorisation meets the implying action's challenge
  whatever answered it -- a rule's as a default's, as the review's round
  has it for the action itself -- and meets nothing where that action
  would not be asked; polkit's order, written once, both halves
  confirmed by the coordinator (2026-12-24, fix round of the block's
  review). The one action the images' real policies newly put on a row,
  `org.freedesktop.login1.set-wall-message` (implied by
  `login1.power-off` and `login1.reboot`), is ordinary (the coordinator,
  2026-12-24 19:20): it adds a line of text to the message of a shutdown
  the same person may already start.
- **2026-12-26, authority (M4.125, its first slice): the daemon.**
  `atomos-authority` answers polkit's interface by the model, resolving
  the caller and the subject through the kernel and logind: a process is
  told by its number and start time together, read while its pidfd is
  held, and refused where it ended meanwhile. The table names no
  administrator and nobody without the prompt (D-20261231-0133, which
  amends the coordinator's R3-2 of 2026-12-30): until 44-rootatscreen's
  certificate check stands, the administrator's one way to root, every
  administrator's (`auth_admin*`) challenge and every challenge of an
  action that grants root is refused, with one sentence that says what
  to do instead; only a person's own challenges and the presence check
  reach the prompt dialog. Until the protected dialog is wired, a check that
  would ask a person is refused at once with its reason under the result
  detail `de.ts13.atomos.Authority.reason`, and no check waits, so a
  cancellation finds none. The presence check of point 4 is the model's
  (`decide::check`): a caller's own process and an action the image lacks
  are challenged as `auth_self`, never kept; root's and a mechanism's
  check of such an action stays polkit's "not registered". Every answer
  carries its source, so that an access record of a package's or the
  project's refusal says which. **Two departures from polkit's interface,
  ours** (review of the slice; the coordinator, 2026-12-26): a caller that
  may not ask the check it asks -- another process, or details, by
  anybody but root or the action's owner -- and an action the image lacks
  are answered as a refusal, `is_authorized` false with its reason, where
  polkit answers `NotAuthorized` and `Failed` errors: every check is
  decided and recorded alike, and a caller reads either as "no". The
  caller is resolved as a connection's subject is, refused where its
  process runs as another user than it connected as -- a set-user-ID
  program's across its exec -- so that no caller passes as root, or as an
  action's owner, by what it became after it connected. The console
  switch's rule refuses everyone but the active session and the login
  daemon (0293 rule 2), whatever logind's own defaults
  (`allow_inactive` yes, `allow_any` `auth_admin_keep`, systemd v263).
- **2026-12-27, trustedcapture (M22.83): what a capture leaves out.**
  The trusted roles are one list, `ShellRole::is_trusted`: the lock
  screen, the login screen and the Prompt role (the question and its
  badge, both its windows). Every capture draws by one function of the
  compositor, `capture::elements`, which leaves out every surface of a
  client of a trusted role -- windows, popups, subsurfaces, a cursor
  surface, a drag's icon, and what is drawn for its window -- and the
  pointer while it is the compositor's own, and draws what lies beneath
  in their place: during a question, the dimmed desktop where the
  question stands and the top bar's region where the badge stands, as
  M22.83 asks ("its area drawn as the background beneath"), never a fill
  in the dialog's shape. That is the one form for every cause (the
  coordinator, 2026-12-27): a surface its client marks protected is left
  out the same way, through the same predicate, `capture::leaves_out` --
  a protected subsurface shows its parent's pixels, and where nothing is
  beneath, the background --, so that no capture shows that something was
  hidden there; the user interface library's design, section 2.3, notes
  it, and its block uiprotectedsurface builds it so. A capture asked while a question shows or the
  session is locked is refused, the lock named first where both hold; one
  taken before a lock hands on no picture once the session locked,
  whether or not it was unlocked since (the security list's L13). The
  login passage's baton (0294 point 4) is not built yet: the block that
  builds it (M22.16) keeps it out of `capture::elements` and tests that it
  is. The windows' return after suspension reads the same list (a window
  of a trusted role is drawn anew).

- **2026-12-29, compositorinputs (M22.228): point 2's "non-dumpable and
  reads only system keymaps, cursors and fonts".**
  - Non-dumpable: the compositor is undumpable from its exec (its program
    laid executable alone, decision 0365) and makes itself so before it
    reads any input; every compositor's unit writes `LimitCORE=0`
    (REQ-SEC-141). The person's other processes read neither its
    environment nor the map of its memory (`proc(5)`'s
    `PTRACE_MODE_READ_FSCREDS`), tested on the program. On a desktop
    machine, root's `SIGABRT` (a sent `SIGSEGV` Rust's standard library
    catches once) leaves no core of it where the kernel is told
    to start a helper for every dump, and a panic under its unit leaves
    its line, place and message in the journal (the desktop's QEMU test;
    the panic a stand-in's, as the compositor panics at no input and §6
    lets no test's switch make it).
  - Keymaps: every keymap is compiled from `/usr/share/X11/xkb` alone,
    without libxkbcommon's default places and the environment's names
    (REQ-COMPOSITOR-20); cursors: the pointer's image from
    `/usr/share/icons/Adwaita/cursors/default` alone (REQ-COMPOSITOR-21);
    the environment: written whole, by name -- what systemd and the PAM
    session tell a compositor (`COMPOSITOR_TOLD`) and what its unit says
    (`COMPOSITOR_OWN`), the unit's writer refusing any other, the running
    compositor's held to both on a desktop machine --, `HOME` taken out
    with the variables PAM sets, so that it names no place of the person's
    home (REQ-COMPOSITOR-22). Each was a breaker on the tree before: a keymap's
    rules laid in `~/.config/xkb`, `~/.xkb`, `XKB_CONFIG_EXTRA_PATH` or an
    empty `XKB_CONFIG_ROOT` ended the compositor at its start, and a
    cursor laid in `XCURSOR_PATH` or `XDG_DATA_HOME` was read in place of
    the system's.
  - Fonts: the compositor draws no text (dialogbriefs' correction 5); the
    font index on the image is 01-compositordrawing's.
  - Not settled here: the person's keyboard layout as a setting
    (04-personkeyboard, `keyboard.layouts`, values from the project's
    `keyboards`), and the cursor-shape protocol the coordinator added to
    M22.228 on 2026-12-24, with tablet-v2's bindings for
    `get_tablet_tool_v2`: 02-iconpackimage's, whose pack holds the
    pointer's cursors of every shape (the coordinator's ruling of
    2026-12-29 10:50).
