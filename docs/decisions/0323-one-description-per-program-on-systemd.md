# 0323 -- One description per program, on systemd: the build makes the unit and every wall from it

**Date:** 2026-12-23 · **Status:** amended 2026-12-27 by 0411,
2026-12-28 by 0409 (item 4: a command lays its engine's profile on
itself) and 2026-12-30 by 0451; accepted 2026-12-23: items 1 to 3 by the
owner (voice, 07:20, D-20261223-0720; the record written by
`programmanifest`); item 4 **derived** by this record from his words, not
said by him (the coordinator tells him, 18:21); item 5 the rule of
archreview-r28 R28-15, relayed by the coordinator ·
**Answers:** the owner's 05:24 (D-20261223-0524: the confinement of every
kind of program is one subject) · **Amended by:**
[0411](0411-rights-and-separation-of-every-program-as-one.md), 2026-12-27
(items 2 to 4: every kind of program; the rules handed by the unit; the
rights listing); [0409](0409-what-a-window-can-do-a-command-can-do.md),
2026-12-28 (item 4: a command lays its engine's profile on itself);
[0451](0451-selinux-is-atomos-s-mandatory-access-control.md), 2026-12-30
(items 3 and 4: the mandatory access control SELinux's domain, compiled
from the description) · **Paragraphs:** §5, §12, §12b, §5a ·
roadmap M4.143 · research `initstudy` (2026-12-23, §9, §13 S1; its
I-confinement §3)

> **Amended 2026-12-28** by [decision 0409](0409-what-a-window-can-do-a-command-can-do.md)
> (the owner, 2026-12-27 15:26, D-20261227-1526-25: an app's function has
> its command on the same library). Item 4 reads too: one profile per
> engine of atomos's own in Rust -- its Landlock paths, its traced
> system-call list, its limits -- written once by this record's compiler,
> is laid by the engine's helper on itself where an app or a service starts
> it, and by a command on itself before it reads the first byte another
> wrote; an engine under a §3 exception stays in its helper, which the
> command starts. The commands domain's table of rights is that profile,
> never a second table.

> **Amended 2026-12-27** by
> [0411](0411-rights-and-separation-of-every-program-as-one.md) (the
> owner's D-20261227-1526-6, delegated to the coordinator; written
> 2026-12-28 by the block confinementrecord):
>
> - **Item 2** holds for every kind of program 0411's item 1 lists -- a
>   part of the person's session, an app, a helper, a foreign daemon that
>   stays, a project's own service, a build-time program, a workload, the
>   person's tools, early boot and the test programs, beside the system
>   services; a build-time program and a workload, whose programs are no
>   unit's, in the one form their compiler reads (the build sandbox's grant,
>   the pod description) -- and still nothing of a description runs on the
>   machine.
> - **Item 4's** "rules the same compiler writes" are compiled at build as
>   data beside the program's unit, and the unit hands them to the program
>   by `LoadCredential=` from the verified `/usr` (0411 item 3, M2); the
>   program lays them through `atomos-confinement` before its work. Every
>   program of atomos's own lays them, its services included, not only
>   those whose helpers confine themselves.
> - **Item 3's** later outputs gain the manual's listing of what each
>   program may do, with each grant's reason (0411 item 5).

> **Amended 2026-12-30** by
> [0451](0451-selinux-is-atomos-s-mandatory-access-control.md) (the
> owner's D-20261229-2247; written by the block selinuxrecord):
>
> - **Item 3's** "AppArmor profiles attached by path (M4.9)" and **item
>   4's** "once M4.9 lands, AppArmor" read: the program's SELinux domain,
>   compiled by the same compiler from the same manifest -- its types and
>   their `file_contexts` lines, its entry by `nnp_transition`, its ports
>   to bind and to connect -- named after its unit and entered by it at
>   exec (`SELinuxContext=`, its entry point the program's file type), as
>   the amendment of 2026-12-29 below attaches the profile; AppArmor's profile until the release in which SELinux
>   enforces (09-selinuxenforce), then no more.
> - **Item 4's** foreign program: its file wall is its SELinux domain
>   (M4.151) beside the unit's own, and it still has no Landlock until
>   systemd offers a directive for it.

## Context

The owner asked whether atomos should replace systemd by an init of its own
in Rust, for integration above all. The study (`initstudy`, 2026-12-23)
found the integration gap real -- eleven ways a program is started, seven
ways it is identified, four parties that confine it, no AppArmor profile --
and that almost all of it can be closed above systemd. The one rule both
variants shared was: **every program has one description, and every
enforcer's policy is compiled from it** (I-confinement §3.1). On the morning
of 2026-12-23 the owner decided (07:20):

> atomos stays with systemd, done very properly: the newest stable version,
> compiled by us, unneeded parts deselected by official switches only, no
> patches and no makeshift. No own init and no prototype. One description
> per program from which the build makes unit and walls; no launcher of our
> own beside systemd.

What a program is was said in up to six places (CRV CR-23): the unit
builder's `Service`, the drop-ins over packaged daemons, the person's
units, the desktop's helpers, hand-written unit files in crates' data, and
the claims, which repeated the units' paths, devices and families in lists of
their own. The seccomp filter that holds a socket to a unit's families
was written three times (F-I3), and a service whose helpers confine
themselves (decision 0139) was refused the calls they do it with (F-I1).

## Decision

1. **systemd stays** the manager, logind, journald and udevd: built from
   upstream's newest stable release by atomos's own recipe, with official
   switches only (carried by `systemd263`/`systemdrecipe`). No init of
   atomos's own, no prototype of one, and no launcher of atomos's own beside
   systemd.
2. **One description per program**, its manifest -- `ProgramManifest` in
   the leaf `atomos-program-manifest`: who it runs as, how it starts and ends, what
   it writes, reads and may not reach, its devices, network, capabilities,
   system calls and the helpers that confine themselves, its resources and
   credentials. It is Rust the build holds; **nothing of it runs on the
   machine**, and there is no second list of processes. A unit holds its
   program's manifest and beside it only what a unit alone says -- where
   it stands among the other units (ordered, wanted, required, bound,
   mounted for) and what activates it (its socket, a condition, the start
   limit): `Service { program, .. }`, the program handed in once by
   `Service::declared` and never changed after; there is no second copy
   of a program's facts on the unit.
3. **One compiler** writes from it, at build, what holds the program to
   it: first the unit's walls (`Walls`, made from the manifest alone; the
   unit writer of `atomos-modules` puts them in every unit, which systemd
   applies at exec). A directive the shipped systemd does not know is
   refused as the unit is written: systemd would read past it with a
   warning, and the wall would be missing with no error. Which directives
   it knows is data -- its own `systemd --dump-configuration-items` beside
   its `systemctl --version` line, recorded until 01-systemdrecipe's build
   says both. Its later
   outputs -- the claims' lines, AppArmor profiles attached by path (M4.9),
   Landlock rules, the app profile, the exposure ceiling, the root list --
   are written by the same compiler from the same manifest, each by the
   block that brings it with its first reader.
   **Amended 2026-12-29** (the coordinator's ruling of 2026-12-29 09:55
   on the review of block apparmor1, roadmap M4.9): a system service's
   AppArmor profile is named after its unit and attached by it
   (`AppArmorProfile=`, without `-`), not by path -- one program runs under
   several manifests (`atomos-time` under five, `atomos-update` under some
   fifteen, `/bin/sh` under many), and an attachment by path would carry one
   unit's profile into every other and onto a person who runs the program
   by hand. Attached without `-`, no service of class S ever runs
   unconfined: a unit whose profile is not loaded does not start. That no
   machine becomes unreachable by it, three things hold before the first
   unit is attached: (i) the profiles belong to the image's own kernel, both
   laid in one image, and a claim on every image says every profile a unit
   names is loaded; (ii) a machine on trial after an update whose service
   does not start falls back to the version before -- shown once in QEMU,
   an unloaded profile of a class-S unit on the trial version, the machine
   back and reachable; (iii) a breaker unloads a profile, its unit stops,
   and the message names the profile.
   **Amended 2026-12-30** (the coordinator's ruling of 2026-12-30 11:33 on
   simpler-r31 E2, block oneprofileloader, roadmap M4.9): the enforced
   profiles of a machine are loaded by one unit, `atomos-apparmor-profiles`,
   in one run of the image's parser over every one of them, before any
   unit they confine starts -- one parser's start, one unit and one root
   process holding `CAP_MAC_ADMIN` at each start, whatever their number --
   in place of a loader for each profile; each enforced unit wants it and
   is ordered after it, and a profile the parser refuses leaves its own
   unit refused and every other loaded ([measurement
   0558](../measurements/0558-one-loader-for-every-enforced-apparmor-profile.md)).
   A policy compiled at the build and only loaded at the start is not
   built: it would run the parser at the build, an eighth program
   CONTRIBUTING section 15.18 does not admit, for a mechanism SELinux
   replaces (the coordinator, 2026-12-30, simpler-r33 M7).
   **Amended 2026-12-30** (the coordinator's ruling of 2026-12-30 12:40
   on the review of block sessioncompose): a profile's rules come from its
   manifest and from what a trace of the service at boot recorded; a
   service its socket or its timer starts runs at no boot, and its trace
   holds none of its reads. What a program reads to reach a server of the
   world by its name and to trust it by the machine's store is therefore
   the compiler's, decided once: a manifest that names the machine's trust
   store (`Trust::SystemStore`, what `atomos_https::Client::new` asks with)
   gets the C library's resolver's files -- `nsswitch.conf`, `host.conf`,
   `hosts`, `gai.conf`, `resolv.conf` and the file a machine that joins
   networks links it to -- the trust store as atomos finds it
   (`/etc/ssl/certs` and the certificates its names link to), OpenSSL's
   configuration and the project's declared exceptions, each read only,
   under one rule; a manifest that does not name it gets none of them,
   which a unit test holds. A test guest is to ask such a service, its
   profile enforced, for an answer from a stand-in that refuses the
   connection, so that the resolver and the store are opened under the
   profile and the kernel records no denial: the desktop test's forecast
   scene, which comes with the Weather and its service into the images
   (roadmap M22.61, amended 2027-01-01). The guest's trust store takes no test
   authority; the real world's run (`qemu/real_world.rs`) stays an outside
   look at the rule, never its source. The same rule, **derived** by block
   sessioncompose from the ruling (not said by the coordinator; its guest
   run found the service refused `/etc/passwd` at its start, which no
   boot's trace holds): a manifest that says the program reads the
   machine's accounts itself (`accounts`, by decision 0290's one reader)
   gets `/etc/passwd`, read only, under one rule; one that does not, not
   at all.
4. **Who applies what** (derived by this record, not the owner's word).
   systemd applies what a unit can say, at exec:
   identity, cgroup and resources, namespaces and the file system's view,
   capabilities and `no_new_privs`, the system-call filter, devices, the
   network and address families, and, once M4.9 lands, AppArmor. What
   systemd has no directive for -- Landlock (none up to v264, PR #39174
   open) and argument-checked seccomp -- a program of atomos's own lays on
   itself right after exec, through `atomos-confinement` (decision 0139),
   from rules the same compiler writes; a unit whose program or helpers do
   that is granted systemd's `@sandbox` by construction
   (`Helpers::Confined`), which an image's claim holds on the running
   machine (`hardening:confined_helpers/*`). **A foreign program** -- Kea,
   Unbound, sshd, NetworkManager -- cannot link `atomos-confinement`,
   and a wrapper that confined it before exec would be the launcher the
   owner refused: it has **no Landlock until systemd offers a directive for
   it** (PR #39174), and its file wall is AppArmor's profile (M4.9) beside
   the unit's own (`ProtectSystem=strict`, `ReadWritePaths=`,
   `InaccessiblePaths=`). Roadmap M4.151 carries that.
5. **The facts a unit and its claims share are the manifest's.** A path, a
   socket, a device's link or a family list that both the unit and a claim
   name is a fact of the manifest's crate, which `atomos-config` reads,
   never a constant of the claims that `atomos-modules` imports.

## Alternatives

- **Unchanged:** every place that says what a program is goes on saying it
  its own way; refused, because the places drift (the oracle's copy of the
  families, the claims' copies of the units' lines).
- **An init of atomos's own** (the study's (c), 300 to 950 work-days), or a
  prototype of one on the router image first: refused by the owner.
- **A launcher of atomos's own for apps and helpers** above systemd (the
  study's S3): refused by the owner; it would have reopened decisions 0238
  and R22.35 and added root code that takes requests from the session.
- **The manifest as a file read on the machine** (YAML, TOML): refused; a
  reader on the machine is a parser more and a second source beside the
  unit. The manifest is compiled at build into what systemd and the
  program already read.

## Consequences

- systemd's C stays in the trusted base; atomos holds what it applies to
  claims and breakers on a running machine.
- A unit's walls are compiled once, for every unit, from its manifest
  alone, and a narrower manifest never gives a wider unit: held by a
  property over the whole written unit -- every grant taken back, a
  narrower network, user, exception, group access, writable paths and
  limits -- that reads each wall by its order, not its text.
- The programs move to their manifests by domain, each a block of its own
  (roadmap M4.143 names them); until a program is declared by its
  manifest, its unit builder's `Service` stands for it, written in the
  same vocabulary and compiled by the same compiler.

## Where a recipe's output meets the manifest

A program of atomos's own is named by its manifest as an entry of the one
table of atomos's programs (`atomos_programs`, decision 0264), which alone
says where it lies: `ProgramManifest::own`, a typed reference, the same form
the build reads a program by (the coordinator's ruling, 2026-12-24: the table
is the one source of where a program lies, and no third form of it arises).
The unit's command line begins with the entry's path; the manifest carries
no path of its own for it. A foreign program -- a package's, or a command of
the system's -- is still named by its path in `start`. Where a recipe's
outputs meet the manifest beyond that -- checked at build against what the
recipe built -- belongs with **01-recipeeffective**, not here (archreview-r37
R37-16, P-3).

## The keyring's own account

archreview-r29's first-slice candidate (6) -- atomos-keyring as root with no
capability, the vault's opened file owned by an account of its own -- is not
taken in here: the keyring is declared by its manifest as it runs today
(root's `Vault` case). Its own account is the first item of the vault's
slice, `manifestvault` (roadmap M4.143), with decision 0033's keyring
(archreview-r36 R36-8 (1)).

## atomos-init at the end (a reading; the owner may veto it)

This record reads the owner's 07:20 ("no own init") with his 04:28 (one way
to heal a boot) as follows; it is a reading, not his word
(archreview-r36 R36-8 (2)). **atomos-init is no init:** it is the
initramfs's program that runs before systemd, supervises nothing, starts
no service, and hands the machine to systemd by `exec`; after that nothing
of it runs. At the end it keeps only what has to happen before systemd can
start from the verified system and that no unit can say: the image's own
kernel command line held (decision 0102); the system's slot read through
dm-verity, mounted read-only with a tmpfs over it; the machine's identity
put in place from the ESP it booted from; the stop on a failure, or the
start again on trial (decision 0067); and the hand-over. Each other duty it
carries today leaves it for a unit of systemd's or atomos's own, by the
block that carries it (28-pid1scope, 28-pid1cmdline, 28-pid1hostesp,
47-udevreader); the repair of the ESP is interim until 60-espcommit's
transactional writer, and 64-bootheal's is the one way to heal a boot.
Open departures, amended 2026-12-30 (archreview-r142 R142-6 (d), the
coordinator's ruling; the SSH-identity pair, roadmap M4.276): the pair
added duties to atomos-init a unit could carry, each with its carrier.
05-setupdeviceact2 carries two of them: PID 1 deciding by the
installation's mark whether a key is made at this start, and taking the
mark away beside a sealed key. 28-hostkeyprogram carries the rest: PID 1
reading the record beside the sealed key and leaving it in `/run`, and
the sealing and `host-key-opened`, which units run as the atomos-init
program. None of these is done.

**Veto line:** should the owner read atomos-init's end otherwise, he says
so, and this section is replaced by his words. Until then no block adds to
atomos-init a duty a unit could carry.
