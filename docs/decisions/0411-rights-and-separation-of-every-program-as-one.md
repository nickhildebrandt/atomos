# 0411 -- Rights and separation of every program, as one: one description, three moments, every grant proven

**Date:** 2026-12-27 · **Status:** amended 2026-12-30 by 0451 (the
owner's D-20261229-2247: SELinux in place of AppArmor; its refusal taken
back); amended 2026-12-31 by 0464 (B7's "oomd's treatment" read as the
kernel's weight by state); accepted 2026-12-27 by the coordinator,
delegated (D-20261227-1526-6: "the coordinator sees to it himself"); the
design of the study `confinementwhole` (2026-12-27), written by the block
`confinementrecord` on 2026-12-28 · **Answers:** D-20261227-1526-6 ·
**Amends:** [0323](0323-one-description-per-program-on-systemd.md) (items 2
to 4: one description for every kind of program; the rules a program lays
on itself handed to it by its unit; the manual's rights listing among the
compiler's outputs) · **Amended by:**
[0451](0451-selinux-is-atomos-s-mandatory-access-control.md), 2026-12-30
(the Alternatives' refusal of SELinux taken back; M1's and M2's AppArmor
profile a program's SELinux domain; Rule 10 read as the person's own
domain);
[0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md),
2026-12-31 (item 2's B7: "oomd's treatment" read as the kernel's weight
by state, 0464 items 4 and 6) · **Builds on:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md),
[0216](0216-a-peer-s-identity-by-its-pidfd.md),
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md),
[0293](0293-the-graphics-device-s-five-rules.md),
[0297](0297-one-protected-dialog-for-every-secret-and-approval.md) (its
questions 3 and 7, answered by the owner on 2026-12-27 and written there),
[0325](0325-no-file-of-an-image-raises-a-privilege.md), 0396 (appaccounts'
draft of a user ID of its own per app and person, to be landed by
01-appnumbers) · **Paragraphs:** §12 ("One description,
three moments, every grant proven"), §12b, §15 · roadmap M4.258, M4.143,
M4.151 · research `confinementwhole` (2026-12-27)

> **Amended 2026-12-30** by
> [0451](0451-selinux-is-atomos-s-mandatory-access-control.md) (the
> owner, 2026-12-29 22:47, D-20261229-2247; written by the block
> selinuxrecord):
>
> - **The Alternatives' "SELinux in place of AppArmor: refused"** is taken
>   back. The owner chose SELinux, enforcing on every image, for a reason
>   this record did not weigh: pods and virtual machines on one node are
>   separated by categories, and ports by type, which AppArmor on 7.3
>   cannot do. Its own concern, profiles that drift, stays cured as it
>   said: the domain is compiled from the description alone, and a trace
>   only checks it.
> - **Item 3's M1** applies a program's SELinux domain at exec where it
>   says "AppArmor's profile once roadmap M4.9 lays it", and **a foreign
>   program's M2** is its SELinux domain compiled from its description
>   (M4.151) -- AppArmor's profile until the release in which SELinux
>   enforces, then no more. Wherever else this record names AppArmor's
>   profile or its refusals (B2's wall beneath the view, Rule 6's outputs,
>   the one reader of every enforcer's refusals, the Alternatives' trace,
>   the Consequences' M4.9 and M4.151), read the program's SELinux domain
>   and its denials from that release on.
> - **Rule 10's** "protected around, never confined" holds in this sense:
>   the person's tools run in the person's own declared domain, `person_t`,
>   which holds every right of the person's uid and Q-575's list (but for
>   what sel-1 withholds while it stands open, 0451 item 3) and no
>   policy or kernel power. No unconfined domain exists in atomos's policy.

## Context

The owner, 2026-12-27 15:26 (D-20261227-1526-6, as the register records
it): rights and separation of every program are set everywhere and
consistently -- network, hardware, separation, sandboxing, all of it, for
every piece of software that runs -- with security as high as it goes,
never in the person's way, nothing lost in function or speed; the
coordinator sees to it himself. In the same answers: the converter's
confined part uses the graphics card (D-20261227-1526-40); run0 stays, and
who is an administrator follows simple groups, from Identity or without it
from the YAML (D-20261227-1526-31); root over SSH without a question only
with an administrator's certificate and never from the same machine
(D-20261227-1526-32). On 2026-12-28 03:05 he answered the study's one
question, F1: a new administrator is valid only once an existing one has
signed (D-20261228-0305-4).

The study `confinementwhole` read every unit, session part, app, helper,
foreign daemon, build-time program, early-boot program, workload and test
program on develop and the pins of 2026-12-27, and the large systems'
practice from their own sources. It found the parts designed but no one
rule:

- the system services are walled by systemd from one description (0323),
  the desktop's helpers confine themselves (0139), and the apps are planned
  in a long chain (roadmap M22.3, 0396), while the ten apps run today
  unconfined as the person;
- foreign daemons are described in four forms, which give the same fact
  different walls;
- two services of atomos's own confine themselves (the bus broker and the
  Network Manager's engines, each with rules written in its own code), and
  the parsers of hostile bytes among the services none;
- a service that reaches the network may reach any address, and few units
  have a memory or task bound;
- a confined worker cannot reach the graphics card at all, and the render
  node granted to units is the first by number, the wrong card on a machine
  with two;
- only AppArmor's refusals are read, and AppArmor is on no image yet; a
  seccomp refusal of a unit's filter is silent.

Of the large systems only Fuchsia keeps one description per component;
everyone else spreads a program's rights over three or four hand-written
places, which drift. Policy derived from traces covers only what ran.
Android holds every policy to invariants at build and fails its test
suite on a denial; ChromeOS holds every running process to its expected
confinement. A confined decoder keeps full speed on the graphics card when
it is handed the render node and lays its walls after its driver is loaded
(Chromium, Android). atomos ships its own systemd and its own images and
has one typed description already, so it can do all of these at once.

## Decision

1. **One description for every program of every kind**, its
   `ProgramManifest` (0323), or where its program is no unit's -- a
   build-time program, a workload -- the one form its compiler reads: a
   system service of atomos's own; systemd's
   own units where atomos says anything of them (credentials, floors,
   masks); a part of the person's session; an app, its profile and its
   rights sections of the description; a helper, named by its parent's; a
   foreign daemon that stays; a project's own service; a build-time program,
   as the build sandbox's grant of its outputs, time and processor; a
   workload, as the module's pod description; the person's tools
   (`User::Person`); early boot; and the test programs.
   **Rule 1 (one source).** Every wall, the manual's rights listing, every
   claim's expected value and every exposure ceiling is compiled from the
   description; anything else that says it is a second description and is
   refused.
2. **Seven bounds and the powers**, each said once in its owner's words:
   B1 identity (whom the kernel sees), B2 files (the view, and beneath it
   Landlock or AppArmor), B3 system calls (the list, and the arguments where
   a call is dangerous only by them; no page both writable and executable),
   B4 devices (by role, or a descriptor handed by the one who may open it),
   B5 network (families, namespace, the addresses it reaches, the ports it
   binds), B6 names (the bus and Varlink names it owns and whom it calls),
   B7 resources (memory, tasks, processor, oomd's treatment, unswapped and
   undumped memory); and the powers, capabilities and what stands for them
   (`Capability`, `ClockAccess`, `Mounting`, the closed list `Exception`). A
   person's sensitive resources -- camera, microphone, screen, location,
   notifications, running in the background, the local network, a USB
   device, a file outside an app's own -- are **no bound of a program**:
   they are requests to a mediator, asked once and remembered (0274, 0297).
   A description names only what a program may ask for; the person grants.

   *Amended 2026-12-31* by [decision
   0464](0464-when-memory-runs-out-the-system-and-running-work-are-kept.md)
   items 4 and 6: systemd-oomd is never built, so B7's "oomd's treatment"
   is read as the kernel's weight by the program's state (`oom_score_adj`),
   which the memory steward writes; a description says no treatment by
   oomd.
3. **Three moments over the kernel's floor.**
   - **M0, the kernel's floor**, for every process from boot: lockdown; Yama
     as the configuration's contents say (Q-577); IPE where nothing outside
     the verified image executes (Q-578); no unprivileged BPF; no io_uring,
     refused by the kernel's own switch on the kernel an image lays
     (D-20261227-1555-9; the block 02-iouringoff, under way, on roadmap
     M4.76; the base line's own kernel builds without it); no file that
     raises a privilege (0325).
   - **M1, the manager at exec**: systemd, from the unit the build wrote
     from the description -- B1, B2's view, B3's list, B4, B5's families,
     namespace and bound ports (and `IPAddressDeny=any` where it reaches no
     address; the addresses it reaches are the firewall's, item 8), B7, the
     powers, and AppArmor's profile once roadmap M4.9 lays it. Nothing
     starts outside a unit.
   - **M2, the program on itself before its work**: every program of
     atomos's own -- the services included, as the helpers already do (0139)
     and the apps will (roadmap M22.3) -- through `atomos-confinement`
     alone: a Landlock domain (its places, its TCP ports, the scopes of
     abstract Unix sockets and signals, and where the kernel the image lays
     offers them, its UDP ports and the pathname Unix sockets it connects
     to), no page both writable and executable where its unit does not
     already say so, seccomp with argument rules, `no_new_privs` with the
     process undumpable, capabilities shed to a kept set. Its rules are
     compiled at build from its description, as data beside its unit, and
     the unit hands them to it by `LoadCredential=` from the verified
     `/usr`: nothing of a description runs on the machine (0323 item 2), and
     the unit and the rules, written by one compilation, cannot disagree. A
     kernel below the Landlock ABI `atomos-confinement` requires is refused,
     never confined by less. Beneath it, what a third party wrote is parsed
     in a confined helper of the program's own (0139 as amended 2027-01-01).
   - **M3, the mediators per request**: the broker, the authority, the
     portal with the permission store, PipeWire's access agent, the
     document store, the firewall per cgroup and the operations service
     judge B6 and every sensitive resource by the caller's kernel identity
     (`atomos-peer`, 0216; the app's own user ID, 0396).

   **A foreign program** cannot take M2: it does not link
   `atomos-confinement`, and a wrapper before exec would be the launcher
   0323 refuses. Its M2 is AppArmor's profile compiled from its description
   (roadmap M4.151); Landlock comes the day the shipped systemd has a
   directive for it, and the profile stays beside it.
4. **Closed by default; each grant named, reasoned, exercised and
   bitten.**
   - **Rule 2 (closed default).** Every field of a new description is at
     its closed end (`ProgramManifest::new`).
   - **Rule 3 (named and reasoned).** Every grant is a typed value with its
     reason in the source; there is no mode and no profile that opens
     several things at once.
   - **Rule 4 (exercised).** Every grant names the claim or test that
     exercises it, and the build refuses one that names none. The reference
     proves a reference, not use: a grant of risk -- a capability, a device,
     a writable path, an address family, a peer, an exception -- is proven
     necessary once per release on one image of each kind by a breaker that
     takes that one grant away and expects the program's own claim to fail.
   - **Rule 5 (bitten).** Every kind of wall the compiler writes is bitten
     by a breaker on a running machine.
   - **Rule 6 (narrower stays narrower).** A narrower description never
     yields a wider output: the unit, the Landlock domain, the AppArmor
     profile, the broker's policy.
5. **Proof on the running machine**, in QEMU and on the test laptop:
   - **every process belongs to a declared program**, by typed classes
     derived once, never a pattern list: a unit the build wrote from a
     description, systemd's own units by the set its recipe installs, a
     transient unit whose creator is judged (run0's by the authority's
     record, the person's own by the person's slice), a delegated subtree
     by the delegating unit's description, kernel threads, and a session
     scope of a declared login;
   - **its running walls are its compiled walls**, read back through the
     one systemd client and compared by meaning;
   - **its whole work runs under them**: the workflows of roadmap M4.79,
     the apps' scenes, each service's own claims;
   - **nothing was refused that no breaker provoked**: one reader of every
     enforcer's refusals -- systemd's refused executions, Landlock's and
     seccomp's audit records (seccomp's made visible by systemd's
     `SYSTEMD_LOG_SECCOMP`), AppArmor's, and the broker's, the portal's and
     the authority's through `atomos-access`'s one record -- fails the run,
     naming the program, the enforcer, the wall and the description's line.
     A seccomp refusal is a record whose errno is the unit's
     `SystemCallErrorNumber=` or a kill, never the `ENOSYS` systemd's
     filters answer by design so that a library falls back (`clone3` under
     `RestrictNamespaces=`). Whether the flag is set on delivered images,
     beside test images, is decided by the rate its block measures under
     the attack units; that one detail is left to a measurement;
   - **every wall is bitten** (Rule 5).

   **In the manual**, every program's page carries "What it may do",
   generated from its description: each grant with its reason, the
   resources it may ask the person for, and what it may never do.
6. **Hardware by role or by descriptor; speed proven.**
   - **Rule 7 (hardware by role or by descriptor).** A confined process
     reaches the hardware it needs by a device grant by role in its unit,
     or by a descriptor handed by the one who may open it -- never by a
     wider view. The render node granted is the display card's, chosen by
     0293's rule from the card's own attributes and given a stable link by
     the image's udev rules, written at build; a confined worker on the card
     receives the render node as a descriptor, makes its contexts, then lays
     its walls, and its seccomp list admits `ioctl` on that descriptor by
     the DRM ioctl type alone, since each driver's commands differ. Video
     codecs go through VA-API on that descriptor; cameras only through
     PipeWire and the portal (0223); input devices are the compositor's.
   - **Rule 8 (speed proven).** Every confined hot path holds, on the test
     laptop, a budget for the same work inside its walls and outside them;
     in QEMU the claim keeps order and liveness only.
7. **Never in the person's way.**
   - **Rule 9 (a mediator, not a hole).** Where a program needs a person's
     resource, the person is asked once through the one dialog (0297) and
     the grant is remembered (0274); the walls are not widened for it.
   - **Rule 10 (the person's tools are the person).** The terminal and its
     tabs, Files, the System Monitor and System Settings run as the person,
     and a program started from a terminal may do all the person may
     (Q-575): protected around, never confined.
   - **Rule 11 (the person ends their own).** The person ends any of their
     apps without a password -- by the desktop, the System Monitor or
     `systemctl stop` of its unit; since each app has a user ID of its own
     (0396), `kill` from a terminal no longer reaches one.
   - **Rule 12 (a wall explains itself).** A refusal a person can meet says
     what was refused and the way forward (roadmap M4.79); a refusal no
     person should meet is a test failure (item 5).
8. **Network by peers, resources bounded, root only for root.**
   - A program that reaches the network declares whom it reaches: its
     peers, the networks it serves, or the internet without the local
     networks; laid by one mechanism, the firewall's rule per cgroup, whose
     owner keeps the local networks' set as the addresses change and whose
     named peers are filled in the machine's own resolver's answer path. A
     unit that reaches no address keeps `IPAddressDeny=any`.
   - Every long-running unit has a task bound and a memory bound that
     throttles before anything kills (`MemoryHigh=`), sized from the
     configuration and the hardware facts (Q-505); `MemoryMax=` only where
     the bound is a security property (a parser of hostile input). Every
     unit that holds a key or a credential has its memory unswapped and no
     core dumped.
   - A unit that runs as root only because it owns a file or a device gets
     an account or a group that owns it, set once when it is made (by the
     rule of D-20261226-1659, said there of personal folders); root stays
     only where user ID 0 itself is the need, and the unit's case says which
     (§12b).

## Alternatives

- **A launcher of atomos's own that confines before exec**: refused by
  0323.
- **SELinux in place of AppArmor**: refused on 2026-12-27 (roadmap M24.13,
  0300, Q-576), and taken back on 2026-12-30 (below). The failure it would
  cure, hand-written profiles that drift, is cured here by compiling the
  profile. **Amended 2026-12-30**
  ([0451](0451-selinux-is-atomos-s-mandatory-access-control.md),
  D-20261229-2247): taken back; SELinux is atomos's mandatory access
  control, its domains compiled from the descriptions.
- **Policy from traces alone**: traces cover only what ran; they check the
  description, never write it. Roadmap M4.9's AppArmor profiles "generated
  from the unit description and a QEMU trace" read so: a trace checks the
  profile compiled from the description, and a read the trace shows that
  the description lacks goes into the description (Rule 1), never into the
  profile alone.
- **BPF-LSM programs of atomos's own** (per-ioctl rules for foreign users
  of the card): they need C or a BPF toolchain, while whether atomos writes
  C of its own is open with the owner (the standards register's
  STD-RUST-02); not now.
- **io_uring for the ingress alone**, by the kernel's switch with a group:
  hands the riskiest kernel interface to the most exposed program; refused
  (D-20261227-1555-9).
- **Only the unit's walls for services, no M2**: systemd cannot say
  Landlock, the scopes of abstract sockets and signals, argument rules or
  the ports a program connects to; M2 for every program of atomos's own
  costs 76 to 93 microseconds at the median for all five layers of a helper
  (confinereview1's measurement).

## Consequences

- The study's fifteen blocks carry it, each named by the rule it builds in
  CONTRIBUTING §12, "One description, three moments, every grant proven":
  03-denialsall, 04-rightsclaims, 05-grantsproven, 04-confinedgpu,
  05-networkreach, 05-ownlayers, 04-daemonmanifests, 05-unitbounds,
  05-buildwalls, 05-initparsers, 06-harnessbounds, 06-rightspage,
  06-confinedspeed and 43-sshrights, beside this record's block; and the
  chains already planned: roadmap M4.143's lanes by domain, M22.3 and 0396
  for the apps, M4.9 and M4.151 for AppArmor, M22.37 for the broker's
  policy, M22.157 for the apps' network, and 05-unitexposure for root by
  user ID alone and the exposure ceilings.
- A refusal nobody provoked fails a test on every image from 03-denialsall
  on, so a wall that breaks a function cannot go unseen.
- The manual says of every program what it may do and why.
- 0297's questions 3 and 7 are answered by the owner and written there
  (dated 2026-12-28): run0 stays systemd's own, and root-granting actions
  over SSH go without a prompt only with an administrator's certificate and
  never from the machine itself. The administrators' groups (Q-364) follow
  from the owner's D-20261227-1526-31, and a new administrator is valid only
  once an existing one has signed (D-20261228-0305-4); the later word stands
  over D-20261225-0852's one administrator without the control plane (the
  coordinator's ruling, 2026-12-28).
- The weakest link is time: the apps' chain is long, the owner's
  D-20261227-1526-32 waits for the session registrar of 42-pamexit2 and so
  for systemd 263, and the units passed as debts of
  `atomos_config::expectations::UNPROFILED` end on 2027-03-22.
- Section numbers of the study's report (its §4.6, §4.9) are not this
  record's: its §4.6 is item 5 here, its §4.9 item 8.

## Note of 2026-12-31: rule 3 by a map until 05-grantsproven

The listing of item 5 (roadmap M4.320, the block rightspage) reasons a
grant of a closed vocabulary -- a capability, a device, a network reach, a
case of root's, an exception -- by its vocabulary, where the value is
written. A grant no vocabulary has a word for -- a path a program writes,
a path of `/run` it is shown, a group it is in -- it reasons by the
manifest's `reasons`, a map by the path or the group's name: the listing
refuses such a grant without its reason, and a reason that names no such
grant, and the unit writer lays no unit then (the coordinator's ruling of
2026-12-31 on the review of rightspage). That is rule 3's reason in the
source, not yet its typed value: the typed grant, each with its reason in
its value, is 05-grantsproven's, which takes the map's place.
