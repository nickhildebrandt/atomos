# authority

## Summary

atomos's own polkit, on every image ([decision
0297](../decisions/0297-one-protected-dialog-for-every-secret-and-approval.md)
point 4; roadmap M4.125). logind asks polkit before it switches a seat's
console for a caller without `CAP_SYS_ADMIN`, systemd before it starts a unit
for one, and every mechanism that guards an action of its own asks the same
name on the system bus, `org.freedesktop.PolicyKit1`. Every image has an answer
there: `atomos-authority`, never polkitd. It comes in two parts:

- **The authority, declared whole by the module** (decision 0275, roadmap
  M3.207; it plans no step of its own, and the engine's executor realises
  what it declares): its account (`atomos-authority`), its unit
  `atomos-authority.service`, declared through the unit module's
  constructor with its enforced `AppArmor` profile beside it
  (`/etc/apparmor.d/atomos-authority`), loaded by the one loader of every
  enforced profile, `atomos-apparmor-profiles.service`, which its unit wants
  and is ordered after ([hardening](hardening.md)), the system bus's policy
  of its name (`/usr/share/dbus-1/system.d/atomos-authority.conf`: its
  account alone owns
  the name, everybody may call it) and the file that has the bus start it for
  the name's first call
  (`/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service`,
  through systemd, as its account).
- **Its table:** the image's actions' files
  (`/usr/share/polkit-1/actions/*.policy`), its packages' rules files
  (`/usr/share/polkit-1/rules.d`, `/etc/polkit-1/rules.d`), its `/etc/passwd`
  and `/etc/group`, the project's administrators who hold `full` and have an
  account on the machine, and the persons of its desktop, compiled by the
  authority's model into one JSON file, `/usr/lib/atomos-authority/table.json`,
  which the program reads at its start. The build compiles it, not this
  module: in the stage that makes [the image's caches](../build/image-caches.md),
  over the finished tree, as it makes the journal's catalogue, where the
  image holds the authority's program. **The build fails** where the model
  refuses: an actions' file that does not read, an action no row classifies
  that a person could be granted, a rule that would grant root to anybody but
  the administrators.

What it answers is the authority's: no agents and, until the protected dialog
exists, no question to a person -- a check that would ask one is refused at
once, saying so; the console switch for the active session and the login
daemon alone (decision 0293, rule 2); every check one access record in the
journal.

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
the table is the image's actions and the project's administrators, and a
machine whose mechanisms find nobody to ask is not one this project builds.

## Prerequisites

[`account`](account.md), [`systemd-unit`](systemd-unit.md) and
[`system-file`](system-file.md), whose constructors it declares through. The table needs no
step of its own: the build compiles it once every package is in.

## Declared ports

None: the authority answers on the system bus, a Unix socket, and reaches no
network (`RestrictAddressFamilies=AF_UNIX`).

## Hardening

A unit of atomos's own under the unit module's baseline, its own account with
no capability, and one directive lifted (`Exception::Authority`; a declared
unit carries no comment, so the reason is said there, beside its walls):
`ProtectProc`, because it decides a check for the process its caller and its
subject are and reads the `stat`, `status` and
`cgroup` of a process of any user's, which `ProtectProc=invisible` hides;
`ProcSubset=pid` stays. Its memory holds a call of the bus's largest size and
the calls waiting on the bus's word of who made them, at most 256, 16 of one
connection's, each for as long as a client waits (`MemoryMax=96M`,
`TasksMax=2`); restarted after a growing wait, never given up on. Its exposure
is 0.9, held under 1.2 (`hardening:confined/atomos-authority.service`).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `authority:answers` | L3 | `busctl --system get-property org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority org.freedesktop.PolicyKit1.Authority BackendName`, within three seconds, says `atomos-authority` | polkit's name is answered on the running machine, and by atomos's authority. Broken by a drop-in for the run that lets the unit start only as another unit's dependency (`RefuseManualStart=yes`), and the unit stopped: systemd refuses the bus's start at once, and nobody answers. A runtime mask would not do, as `/run/systemd/system` is outranked by the unit's own file in `/etc/systemd/system` |

Made about every image, from no field ("from authority (default)").

**Mechanism (L1).** `crates/atomos-modules/tests/authority.rs`: the bare
image's unit, account, policy, activation file and table; the table compiled
from an image's actions' files (every `.policy` file, nothing else of the
directory), an administrator with no account here left out, and an actions'
file that does not read failing the build; a file of a mechanism the image
lacks left out, each way a mechanism answers kept, and a kept owner without
an account failing the build; and, as an oracle,
`systemd-analyze security --offline` of the unit under its ceiling.

**On a machine (QEMU).** The desktop machine's scenario
(`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`):
the person's own Control+Alt+F2 switches the console, authorised by the
authority and recorded so -- and refused, the screen untouched, with the
authority's start refused (the claim's breaker; logind answers the
compositor with systemd's `OnlyByDependency`); a process of her session, once it is behind
the other console, refused the switch back; her login over SSH refused it too;
and root, checking for her processes as a mechanism may, told yes for her
session's leader and no for a process of hers in a system unit, of no session.
What the switch reaches on this base is the second console's login prompt
(logind's `autovt@tty2`); D-20261226-1715 takes a text login off every console.
The desktop machine's unsaved-work scenario
(`a_desktop_app_s_unsaved_work_holds_the_session_s_end`): logind holds the
session manager's `block` of shutdown in the Text Editor's name, authorised
by the authority. The compositor's `delay` of sleep is not claimed: no program
takes it on this base (`Logind::inhibit_sleep` has no caller yet).

## Pitfalls

**An action nobody classified fails the build.** Every action a person who
is no administrator reaches by its defaults or a rule is classified
root-granting or ordinary (`atomos-authority-model`'s `rights`), or the table
step stops the image's build naming it. A new package's action stops the
build so until someone classifies it, by the coordinator's measure of
2026-12-27: what gives root, another person's data or the machine's
configuration is an administrator's alone. logind's actions, as every image
has them:

- **The active local session's:** `power-off`, `reboot`, `suspend`,
  `hibernate`, as the machine's own keys are the person's at it, and the
  session's inhibitors -- of shutdown, sleep and idle, and the hardware keys
  and the lid, which the session's own services take. The session manager
  (in the person's account slice) and the compositor (in the session's
  scope) stand in the session; an app stands in none (decision 0293). A
  session behind the active one, a remote one, or none has none of them.
- **An administrator's, by proof:** the four `*-multiple-sessions`, which end
  other people's sessions, `set-self-linger`, and the four `set-reboot-*`,
  which choose the machine's next boot.

NetworkManager's actions are all an administrator's (it answers root alone,
`auth-polkit=root-only`), as are udisks's (decision 0203), colord's, and
upower's charging limit.

**An actions' file of a mechanism the image lacks is left out.** A package
lays files of mechanisms the image may not hold: systemd's own package lays
`org.freedesktop.timesync1.policy`, while systemd-timesyncd, whose name it
is, is on no image -- and its owner, `systemd-timesync`, is no account here,
which would fail the build. The table is compiled without a file where no
activation file, unit (`BusName=`) or Varlink socket of the image
answers under its name -- matched in any case, or as the beginning of the
mechanism's, as `org.freedesktop.color` for `org.freedesktop.ColorManager`;
a doubt keeps the file. A kept file whose owner is no account still fails the
build. systemd-networkd's rules file, which would grant its account the
machine's host name and time zone, is left out of the table as well:
networkd runs on no image, and its polkit files leave every image
(D-20261226-1707). Both files stay where their packages laid them; block
unusedfiles, which leaves the package files no machine runs out of the image,
takes them over. NetworkManager's own rules file is left out by the networkmanager
module, where `auth-polkit=root-only` makes it dead.

**A package that brings polkitd** would be a second owner of the name. The
bus's policy lets the authority's account alone own it, so polkitd would not
start.

**An administrator without an account on the machine** has no process there
to authorise: the table leaves them out.

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [bus](bus.md) — the system bus it answers on
- [systemd-unit](systemd-unit.md) — `Exception::Authority`
- [what every image has](../build/what-every-image-has.md)
