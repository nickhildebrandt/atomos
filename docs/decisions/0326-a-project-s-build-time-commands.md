# 0326 -- A project's build-time commands: argument lists, a closed set of grants and no network, their bytes landing only where they may

**Date:** 2026-12-23 · **Status:** accepted 2026-12-23: the technical
design of the commands is the coordinator's, delegated by the owner
(2026-12-22, 20:12), as the research `foreignsoftware` (2026-12-22) and
its independent security review settled it, narrowed by the owner's
answers of 2026-12-23 (06:41 and 06:53); no network for a command is the
owner's (2026-12-23, 08:03), on a condition still to be proven
([below](#the-network)) · **Amends:**
[0275](0275-resources-every-change-a-typed-declaration.md) point 8 and its
F2 (no `network` grant) · **Paragraphs:** §3, §11b, §11c, §12, §13, §15,
§15.7 · roadmap M3.195 (this record); built by M15.93, M15.95 and M3.147;
the states of M3.191-M3.194, M15.92-M15.100 and M9.73 in the roadmap ·
builds on 0010, 0016, 0022, 0051, 0056, 0139, 0154, 0275 · **Amended
2026-12-26:** point 21, an in-tree `link:` or `file:` entry is the
project's own (the coordinator, ruling on ecosystemrecipes) · **Amended
2026-12-29:** points 13 and 14, the closed list grown, a whiteout outside
the claim refused, recipes' outputs with M24.3, `build-host-leaked` its
own identifier (the coordinator's rulings of 2026-12-29, 09:55 and 11:15,
on the review of commandlifting, its findings 2 (a), 5 (a), 7 (b) and 9)
· **Amended 2026-12-30:** points 3 and 12 and the network, no build runs
in a VM (the owner's D-20261230-0015 and D-20261230-0055-4, decision 0056
as amended 2026-12-30)

## Context

[Decision 0275](0275-resources-every-change-a-typed-declaration.md) keeps
one opaque resource beside the typed ones: a project's own command, a
program and its argument list run at build time in the image's build
sandbox, confined by default, every further right granted one by one
(point 8; the owner's F2, 2026-12-22, 20:12). The research
`foreignsoftware` designed that command together with a way to bring any
vendor's product into an image: vendor repositories and packages,
archives, ecosystem recipes, Flatpak, a vendor's installer recorded once
with network at lock time and replayed offline, people's kernel modules,
data beside the image. It took 34 design decisions (D-1 to D-34, its
section 9) and an independent security review with 22 findings (S-1 to
S-22, its section 12).

The owner answered on 2026-12-23. atomos never runs a foreign
installation program (06:41). atomos does not officially support foreign
programs in the system itself: development environments are the
recommended way, and for services containers and virtual machines;
whoever installs something else -- clones atomos, or brings a program
that carries everything it needs -- does so unhindered and looks after
it alone, and the documentation says exactly that (06:53). No foreign
kernel modules, and NVIDIA only with the open source driver (06:53,
confirming Q-072). *Amended 2026-12-30* (the owner's decision
D-20261227-1051, 2026-12-27): NVIDIA graphics are not supported in 1.0;
Intel and AMD get very good support with their open drivers. The clause
on foreign kernel modules stands. A project's own commands get no
network at build time, on the condition that this causes no problems and
a person can realise everything that way (08:03).

What remains of the study is the design of the command itself, which
atomos needs either way: a project's own commands and atomos's own
recipes run code atomos did not write. This record states those rules,
each in a line with its reason, and closes every other decision of the
study with the answer that ends it. Its rows are built by the command
sandbox (M15.93), the lifting of a command's layer (M15.95) and the
command resource with its exception of §15 (M3.147, carried by
47-commandresources and not yet on the roadmap).

## Decision

1. **Argument lists (D-3).** A command is `run:`, a program in the tree
   and its arguments, or `script:`, a file of the project run by the
   interpreter its `#!` line names, by absolute path in the tree; atomos
   never splits a string and has no field for a shell line. *Why:* §15.7
   and decision 0016; a script file is a program with arguments, as a
   maintainer script is.
2. **The sandbox, not the field, is the boundary (S-18).** An argument
   list can still reach a shell -- `run: [make]`, `run: [npm, run,
   build]`, a script whose `#!` line names `/bin/sh` -- so what holds is
   the confinement of points 3 and 9 to 15, whatever the command executes.
   The fields refuse the plain forms at their line: `run` names no program
   of one closed list of interpreters kept in one place (M3.147) -- the
   shells, `env`, `busybox` and the language interpreters, so an
   interpreter is reached only through `script:` --, and a `#!` line using
   `env -S` or an interpreter's inline-code flag (`-c`, `-e`) is refused.
   The hard rule against shell scripts (the owner, 2026-12-23, 07:45)
   binds what atomos ships; a `script:` runs at build time in the sandbox
   and is not shipped by it. *Why:* a rule that claimed the field could
   not express a shell would be false; the plain forms are refused so
   that the written exception (point 8) says what it allows.
3. **Grants are a closed set, none by default (D-4).** A secret as a file
   (point 9), named files of the project, writing the tree, and time and
   memory above the kind's limit (0051); nothing else exists -- no
   `devices` (S-8: `kvm` and `fuse` give back what the sandbox withholds,
   and the build machine's hardware is not the target's), no `network`
   ([below](#the-network)), and a private service manager only if M15.94
   is ever built. What is not granted is absent from the namespace, never
   refused by a check. *Why:* §11b, "not exposed beats refused".
   *Amended 2026-12-30* (the owner's D-20261230-0055-4;
   [0056](0056-the-build-sandbox-a-central-facility.md) as amended
   2026-12-30; the coordinator's ruling of 2026-12-30 14:45): no build
   starts a VM, so roadmap M15.94's microVM is dropped and a private
   service manager is no grant at all.
4. **One finding per grant beyond the kind's default (D-4, D-32, 0154)**,
   `command-with-grants` on the command's line, naming every grant; an
   acknowledgement holds the digest of exactly the grants it acknowledged,
   so a widened set is asked again (S-9). *Why:* the risk analysis says
   what a command may do, and a quiet widening would inherit a consent
   given for less.
5. **atomos proposes grants, never takes them (D-4).** Where the sandbox
   observes what a command lacked without tracing it -- a limit of time,
   memory, disk, inodes, processes or file size reached -- the refusal
   names the line that would grant more; the person writes it. *Why:*
   tools that grant by observation are bounded by what was exercised
   (aa-logprof, audit2allow).
6. **One `Grants` type** (archreview-r18 R18-19): the vocabulary's
   (M3.136, research `primitivesplan`), shared by every action that runs a
   program; no second grant type. *Why:* one meaning of a right, judged
   and acknowledged one way.
7. **Places are derived from kinds, never written (D-9):** computed, the
   image's build sandbox, the build facility, or outside the build (the
   supervisor's fetches, a publication's effects); a command's is the
   image's build sandbox, never the running machine, never the boot.
   *Why:* one rule, nothing to get wrong (0022's argument against fields
   for order); the owner's "never on the running machine" (2026-12-22).
8. **A person's command is an exception of §15 of its own (D-12)** to §3's
   ban on external commands, written with M3.147: only the image's build
   sandbox, only at build time, argument lists only, the grants of point
   3, no network, and the landing rules of points 13 and 14. 0056's "a
   configuration never supplies the commands" keeps binding the build
   facility, whose recipes are atomos's. *Why:* §15 lists every exception;
   without the scoping the two texts would contradict each other on paper.
9. **No credential enters a command (D-13, S-3).** A download that needs a
   credential is a typed download atomos fetches itself, scoped to the
   project, and hands to the command as a file. The `secrets` grant is a
   file a tool of the project must read at build time, such as its
   licence file -- never a credential and never a private key (point 14)
   --, under `/run/secrets`, never in the environment; afterwards the
   layer is searched for its bytes (raw, base64 and hexadecimal), and a
   hit fails the command. *Why:* a secret that reaches the tree reaches
   every machine of the project.
10. **A secret taints (D-13, S-12).** A command granted a secret has its
    output, and everything keyed on it, kept in the project's own cache,
    never a shared tier; its log and its record are redacted by the same
    byte rules. *Why:* the byte search cannot see derived material
    (hashes, ciphertext, compressed members).
11. **`no_new_privs` always (D-13a).** Every program action runs with it,
    and no grant lifts it; a setuid file a command lays is data in the
    tree, never a privilege inside the build. *Why:* the sandbox as built
    holds it, and the security review found it sound only unchanged.
12. **The kernel's surface narrowed and the action bounded (S-1, S-16).**
    Every program action running code atomos did not write -- a command, a
    recipe's tools, a package's scripts -- runs under a seccomp deny
    filter, Landlock confined to the tree, `/tmp` and `/run`, and limits
    on disk, inodes, processes and file size beside time and memory
    (M15.93). *Why:* such code otherwise gets the kernel's whole
    system-call surface (io_uring, keyctl, `AF_ALG`); a build runs in a VM
    without a network card (W-1, M15.42), so an escape reaches that VM.
    *Amended 2026-12-30* (the owner's D-20261230-0015 and D-20261230-0055-4;
    [0056](0056-the-build-sandbox-a-central-facility.md) as amended 2026-12-30): no build runs in a VM; a
    build runs in the one sealed build environment on the host's kernel,
    without a network: an escape from the sandbox reaches the build's own
    user, who holds no key and reaches neither a network nor the signing
    service (REQ-BUILD-780), and an escape through the kernel reaches the
    host itself, with no VM between -- which is why every program action
    runs under these bounds.
13. **Where a command's bytes may land (D-11, S-4), an allow list:** in
    the objects the command claims, and in typed kinds atomos renders
    again through the same schema and policy as a person's declaration (a
    lifted unit becomes a unit atomos writes with its baseline, a sysctl
    a key the sysctl policy judges). A closed list of activation points
    and trust anchors, kept in one place -- systemd generators, top-level
    `service.d` drop-ins, `tmpfiles.d`, udev's `RUN`, modprobe's
    `install`, D-Bus activation, `core_pattern`, `ld.so.preload`,
    `ld.so.conf.d`, PAM, NSS, sudoers, polkit, the CA trust stores,
    `dpkg.cfg.d`, `apt.conf.d` -- is refused naming the path,
    acknowledgeable per path only where no typed form can exist. The
    classifier reads every byte a command or a recipe laid. *Why:* an
    activation point or a trust anchor laid as a plain file runs or
    trusts outside every review.
    - *Amended 2026-12-29* by the coordinator's ruling on finding 2 of the
      review of commandlifting, option (a) (rulings of 2026-12-29, 09:55
      and 11:15; the wall made stricter, so the coordinator's to amend):
      the list grows by the service manager's own configuration and its
      drop-ins (`system.conf`, `user.conf`, `system.conf.d/`,
      `user.conf.d/`, whose `DefaultEnvironment=`, `ManagerEnvironment=`
      and their like reach every service), the kernel parameters
      `kernel.modprobe`, `kernel.poweroff_cmd` and `kernel.hotplug` beside
      `core_pattern`, and `binfmt.d` -- each makes root or every service
      run a program a command laid. It refuses more and allows nothing
      new; a refusal says how a project declares what it meant.
    - *Amended 2026-12-29* by the coordinator's ruling on finding 5,
      option (a) (same rulings): a whiteout outside the action's claim is
      refused, as bytes laid there are, naming the path and the command.
    - *Deferred 2026-12-29* by the coordinator's ruling on finding 7,
      option (b) (same rulings): the classifier reads a command's layer
      (M15.95); a recipe's outputs are classified with M24.3, where the
      open question is filed: how a recipe -- atomos's own, systemd's
      generators for one -- acknowledges such a path it must lay.
14. **Lifting (D-11a).** What a command changed is read from the overlay's
    upper layer (0010, Q-117) and lifted into observed resources:
    accounts, units, enablement and the kinds of 0275; enablement taken
    back (Q-398); cron and SysV scripts a finding; setuid and setgid
    files, capabilities, world-writable paths and PAM, NSS, sudoers and
    polkit drop-ins one finding per root cause; private keys, keystores,
    SSH host keys, a granted secret's bytes and a path naming the build
    host's kernel release hard errors by kind (`generated-secret`;
    *noted 2026-12-29*, the coordinator's ruling on finding 9 of the
    review of commandlifting (rulings of 2026-12-29, 09:55 and 11:15: the
    split stays): the build host's path has its own identifier,
    `build-host-leaked`, as a kernel release is no secret and 0154 asks
    one finding per root cause);
    whiteouts claims (Q-519); logs, caches, `machine-id` and time-stamped
    bytecode dropped or normalised; a change to the package database or an
    apt source a claim on what the package step owns, so a contradiction
    -- a command never installs a package. *Why:* the study's lab found
    these twenty footprints; a key made at build time is every machine's
    key; one writer per object (§11c).
15. **A command's pid namespace ends with it (D-17)**; a process it left
    running is the finding `command-left-a-process`. *Why:* agents and
    `gpg-agent` stay behind and would run on in the build.
16. **Results stay in the project's cache (D-21)** until stage 3 has
    built them again and found them the same, as 0056's refinement says
    for every result a build made. *Why:* a faulty command of one project
    never answers another's.
17. **A fixed environment (D-22, S-21):** `SOURCE_DATE_EPOCH` the
    archive's state's (Q-277), `TZ=UTC`, `LANG` and `LC_ALL` `C.UTF-8`,
    `umask` 022 (Debian's, as the sandbox sets it), and the ecosystems'
    switches that keep install scripts off (point 21); nothing inherited.
    Bytecode a command lays is kept only in its checked-hash form, which
    follows its source; time-stamped bytecode is dropped (point 14).
    *Why:* the lab's differences were dates and bytecode; §13.
18. **A command's bytes are root's (D-34, S-15)**, or an account's the
    accounts' owner allocated; a file of the layer owned by any other
    identifier is refused. *Why:* the lab's files came out owned by
    `1001:1001`, an identifier no account of the image has, which the
    first account made later would own.
19. **A Debian security raise wins (S-22).** A command that no longer
    builds after a raise of Debian's packages is said loudly for its
    project, and holds back no other project and no other machine.
    *Why:* a project's own step must never keep a fix from the rest.
20. **One tracer** (archreview-r18 R18-19). No build runs a tracer
    (0022), and with the lock-time probe gone (D-7, [not
    taken](#not-taken)) no command is traced; should a later decision
    want a command's calls observed, the tracer is atomos-confinement's,
    which notes a call and lets it run (decision 0139), never a second
    one. *Why:* one mechanism, not two.
21. **A project's dependencies from its ecosystem's own lock (D-23,
    D-33, S-14).** What a command builds with -- an npm project's
    packages, a Rust program's crates, a Python program's packages, a Go
    program's modules -- comes from the ecosystem's own lock with its
    hashes (`package-lock.json`, `uv.lock`, `Cargo.lock`, `go.sum` with
    `go.mod`): one pinned download per entry, fetched by atomos through
    the one cache, the person listing nothing by hand; no lock, no build.

    - **What a lock entry may name:** HTTPS from the ecosystem's registry,
      or from a host the project declares; a SHA-512 (npm) or SHA-256
      hash. Refused, naming the entry: `file:`, `link:` and other path
      entries, version control, plain HTTP, an undeclared host, a weaker
      hash (npm's `sha1-`, a Cargo git entry without its checksum), and
      option lines in a requirements file (`--extra-index-url`,
      `--trusted-host`, `-r`, `-e`). *Why:* atomos's fetcher runs outside
      the build, and a path it followed would put the builder's own files
      into the cache and the image; an entry without a strong hash has
      nothing to pin. *Amended 2026-12-26* (the coordinator's ruling on
      the block ecosystemrecipes): a `link:` or `file:` entry whose path
      stays inside the project's tree is the project's own -- bytes of
      its tree, which no fetch follows -- and is not refused; one whose
      path leaves the tree is.
    - **Install scripts are off by default**, through the fixed
      environment (point 17): npm's scripts ignored, pip and uv from
      wheels only. A lock entry with an install script, or a source
      distribution, is one finding, allowed per package by name; it then
      runs inside the project command's own sandbox, without network, and
      its bytes pass the classifier of points 13, 14 and 18. A crate's
      `build.rs` and procedural macros are code of a dependency the
      project chose, and run as part of compiling in that same sandbox,
      without a finding of their own: every Rust build runs them. Go has
      no install scripts. *Why:* a dependency the project chose, run by
      its own confined command, is no installation program atomos runs
      (06:41); refusing every such package would break the owner's
      condition of 08:03 that a person can realise everything this way
      (node-gyp's native modules, a source distribution), and that
      condition decides here. This reading of 06:41 goes to the owner in
      the coordinator's written report.

    *Why the lock:* it is the pin list the ecosystem already has, and it
    is what makes the owner's condition of 08:03 true
    ([below](#the-network)). M15.92 builds it, and M3.147 waits for it.

## The network

A build has no network (W-1: each build in a VM without a network card,
M15.42), and neither does a command: its namespace has loopback alone.
*Amended 2026-12-30* (the owner's D-20261230-0055-4 and D-20261230-0015;
[0056](0056-the-build-sandbox-a-central-facility.md) as amended 2026-12-30): a build runs in the one sealed
build environment without a network, never in a VM; the command's own
namespace with loopback alone stands.
Everything a command needs arrives as a pinned download through the
project's lock and the one content-addressed cache (Q-307), fetched by
atomos outside the build and checked on every read, fail-closed (D-5's
second half; point 21). `network` is therefore not a grant.

This is the owner's (2026-12-23, 08:03), and it narrows 0275's F2, "every
right -- the network and others -- granted one by one" (2026-12-22,
20:12). Its condition: it causes no problems, and a person can realise
everything that way. M3.147 proves it before it is handed over, with real
projects, each without packages listed by hand: a web page built with npm
from hundreds of packages, a Rust program with its crates, a Python
program with its packages, a file fetched from a web address, and a
vendor's firmware file. If a case cannot be done well, the owner decides
whether the network becomes a right granted one by one; this record then
changes in point 3 and in this section. The fetch broker of the study
(D-28) is not built.

## The security review

The review's rows that bear on a command are taken above: S-1 and S-16
(point 12), S-3 (point 9), S-4 (point 13), S-8 (point 3), S-9 (point 4),
S-12 (points 9 and 10), S-15 (point 18), S-18 (point 2), S-20 (point
20), S-21 (point 17), S-22 (point 19), and S-14 whole (point 21).
Its rows on what is not taken fall with it: S-2 and S-19 (the broker,
D-28), S-5 (data beside the image, D-31; its unit rules for a project's
own services are 47-foreignservices'), S-6 and S-13 (vendor packages,
D-29), S-7 (people's kernel modules, F1), S-10, S-11 and S-17 (vendor
trust anchors and recorded downloads, D-16, D-32).

## Not taken

Each with the answer that ends it.

- **Ended by "atomos never runs a foreign installation program"** (the
  owner, 2026-12-23, 06:41) -- at lock time or ever: D-1 (§12c's scope
  amended for vendors' ways: CONTRIBUTING §12c "Where software comes from"
  and the schema's "no upstream installer script" keep binding
  everything); D-2's installer rung; D-5's recording; D-7 (the lock-time
  probe and its tracer); D-8 (the completeness re-run of a recording);
  D-19 (adoption proposals from a recording); D-27's lock-time clause ("no
  apt anywhere" stands, the owner, 2026-12-13); D-28 (the fetch broker);
  D-32's binding of a recorded download to its entry and replay (S-11).
- **Ended by "atomos does not officially support foreign programs in the
  system itself"** (the owner, 2026-12-23, 06:53): D-2's other rungs
  (vendors' bytes by the most typed form); D-6 (the catalogue of refused
  foreign forms); D-10 and D-31 (large data beside the image); D-14
  (`environment` for a vendor's maintainer scripts); D-15 (a repository's
  package list); D-16 (vendor trust anchors) with D-32's anchor and raise
  clauses (S-10, S-17); D-18 (`licence` on every software entry); D-20
  (vendors' self-updaters); D-23 and D-33 for vendors' ecosystem software
  (point 21 keeps them for a project's own dependencies); D-24 (Flatpak);
  D-25 (configuration before a vendor package installs); D-29 (vendor
  packages beside Debian's); D-26 and D-30 for foreign software. Kept
  apart from this record: D-26 (a service's own state, declared) and
  D-30's unit rules (a service runs code only from the image) for a
  project's own services, under the owner's F2 of 22:23, which
  47-foreignservices builds and records (M3.193 and its own row).
- **Ended by "no foreign kernel modules"** (the owner, 2026-12-23, 06:53;
  confirming Q-072): F1 and S-7, people's kernel modules built and signed
  in the build facility.
- **Ended by "no mechanism of atomos's own"** for licences (the owner,
  2026-12-22, 22:36): accepting a vendor's licence is that program's own
  setting, written like any other configuration; no acceptance key and no
  build check; atomos never accepts for anybody, and `proprietary`
  ([0118](0118-one-consent-for-everything-proprietary.md)) stays as it is.
- **The owner's F4** (2026-12-22, 22:35: updates of foreign software found
  daily, proposed, loud on vulnerabilities, a person confirming): its
  carrier, the daily check over vendor sources and recorded downloads
  (M15.100), is not built, since no vendor source or recorded download
  exists any more (06:53).

## The owner's words

- 2026-12-22, 20:12 (follow-ups.md:2502), foreign software and commands
  at build time: in force for a project's own commands -- build time only,
  never on the running machine, confined by default, rights granted one by
  one -- narrowed by 2026-12-23 06:41, 06:53 and 08:03 (no foreign
  installation program, no official support for foreign programs in the
  system itself, [no network](#the-network)).
- 2026-12-22, 22:20 (follow-ups.md:2688), F1, foreign kernel modules:
  postponed then, answered by 2026-12-23 06:53 (follow-ups.md:3388): no
  foreign kernel modules; NVIDIA only with nouveau; Q-072 confirmed.
- 2026-12-22, 22:23 (follow-ups.md:2693), F2, a project's own services:
  exactly the rights they need, full root only as an acknowledged finding
  with its reason; in force, carried by 47-foreignservices (M3.193 and the
  row it claims).
- 2026-12-22, 22:35 (follow-ups.md:2720), F4: without a carrier, as
  [not taken](#not-taken) says.
- 2026-12-22, 22:36 (follow-ups.md:2722), F3: no acceptance mechanism of
  atomos's own; in force, noted in 0118 and in the manual's [what is not
  free](../../manual/src/concepts/what-is-not-free.md).
- 2026-12-22, 22:37 (follow-ups.md:2723), security fixes of what atomos
  builds and ships: they are atomos, delivered as an ordinary atomos
  update, with no delegated signing role and no second key; in force for
  what atomos's own recipes build from another project's source, and no
  vendor raise of the study's survives beside it.
- 2026-12-23, 06:41 (follow-ups.md:3354) and 06:53 (follow-ups.md:3388,
  3389): as above; their own records are written by 00-noplugins -- an
  amendment of 0275, decision 0311 and Q-649, not yet on develop -- and
  the manual's statement of 06:53 is 00-noplugins' and 00-devenvsrevise'.
- 2026-12-23, 08:03 (follow-ups.md:3475), no network for a project's own
  commands, on its condition: [the network](#the-network); carried by
  M15.93 and M3.147.

## Alternatives

- **A `network` grant served by a recording broker** (the study's D-5 and
  D-28): a fetcher on atomos-https with a throwaway CA, recording at lock
  time and replaying fail-closed. Sound, and measured (2,108 of 2,108
  replays), but built for a vendor's installer, which atomos never runs;
  for a project's own command the ecosystem's lock says the same without a
  broker (point 21), as the owner's condition of 08:03 is to prove.
- **A command observed and granted by what it tried** (aa-logprof's,
  audit2allow's way): bounded by what was exercised, and a grant nobody
  wrote.
- **A command as 0056's recipe**: a recipe's commands are atomos's, fixed
  in the code; a project's command is the person's, and an exception of
  its own says so.

## Consequences

- M15.93 builds the sandbox without the broker, the recording and the
  tracer (4.5 of its 8 days remain); M15.95 builds points 13, 14 and 18;
  M3.147 (47-commandresources, not yet on the roadmap) writes the
  exception of point 8 into §15 with the command resource and its closed
  list of interpreters (point 2), and proves the condition of 08:03;
  point 21 is M15.92's (07-ecosystemrecipes), narrowed to a project's own
  dependencies, and M3.147 waits for it.
- CONTRIBUTING §12c "Where software comes from" is unchanged.
- The roadmap keeps every row the study claimed, the rows not taken with
  0 days and this record's reason.
- Reversing it: a `network` grant would need the broker of D-28, built on
  atomos-https and the one cache, and a recording action at lock time;
  nothing of points 1 to 21 but point 3 would change.
