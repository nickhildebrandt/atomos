# 0302 -- What a machine says of itself: one question per tool, one model

**Date:** 2026-12-23 · **Status:** proposed: it records the owner's
decisions of 2026-12-23 (voice and chat, 03:22 to 08:52, listed below),
and the mechanism is the proposal of the study statusview; its point 14
amended 2026-12-28 by 0409 (read as the status tools' rule); amended
2026-12-30 (the coordinator's D-20261230-0533, two programs, and
D-20261229-2331, the command line's tree, with D-20261229-2312-7 and
D-20261229-2312-8, each told to the owner, who may object): the program
clause of `atomos status`, its help's one source, and the table's rows for
the networks and the fleet; points 7 and 14 and the acts at a machine
amended 2027-01-02 by 0410 (the machine's keyboard layout and time zone
selected at the machine) · **Amended by:**
[0409](0409-what-a-window-can-do-a-command-can-do.md) (point 14),
[0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(2027-01-02, point 12: points 7 and 14, and the acts at a machine) ·
**Cites:**
[0299](0299-atomos-core-commands-atomos-s-own-command-line-commands-in-rust.md), the commands list of the study corecommands (`lshardware`,
`lsnetwork`, `atomos logs`, the Resource Monitor CLI; written by its own
block, not yet in this tree) · **Amends:**
[0217](0217-atomos-system-settings-and-its-page-to-service-map.md)
(About's Hardware part), [0099](0099-hardware-requirements-per-image.md)
(`doctor` folded), [Q-475](../QUESTIONS.md) (a reading of its sentence on
`atomos status`), [0285](0285-the-command-line-standard.md) and the
command-line standard's CLI-002 ([docs/cli/standard.md](../cli/standard.md):
its top-level table changes with the grammar), and roadmap M3.19,
M3.21, M3.113, M3.127, M7.16, M7.18, M17.14, M17.17, M17.31, M17.40 · **Beside it:** the block diagnoseout removes decision 0096's
diagnostics principal and amends 0096 (D-20261223-0745) ·
**Paragraphs:** §3, §6a, §6b, §7 · **Amended 2026-12-30:** `build` is to hold no KVM check, and `/dev/kvm` is to be said as `atomos test`'s need, under testing, not met until roadmap M17.53 (the owner's D-20261230-0015; decision 0056 as amended 2026-12-30)

> **Amended 2026-12-28** (the owner, D-20261228-0305-7): there is no command `lshardware`; every hardware fact read reliably is shown in the Grafana dashboards, the Resource Monitor and its terminal form, from the one central library, and where this record names `lshardware` that terminal form is meant.

## Context

A person at an atomos machine asks a few questions again and again: is it
all right, and what is to be done; what is in it; what is it doing; what
happened over weeks. Before this record the answers were spread out:

- `atomos doctor`, on the administrator's computer and the installer's
  medium;
- the SSH principal `atomos-diagnostics` with its own program
  (`/usr/lib/atomos/diagnose`, decision 0096), which the roadmap already
  marked replaced by M17.17's attested report;
- `atomos-update report`;
- About's two rows from os-release (decision 0217);
- the System Monitor's own `/proc` readers;
- the planned socket of `atomos-node` (M17.14, M17.40), with no protocol
  and no tiers;
- the planned `atomos pool status` (M19.23);
- the hardware listing commands taken from Debian.

No image carried the `atomos` command (docs/cli.md). No claim was checked
on a shipped machine, and 258 of the claims were commands run by the test
daemon. The runtime catalogue (M7.18) had no carrier. The owner decided the
end state in one night; this record states it once.

The owner's words, in order; each is overtaken only where a later one says
so, and the decision below is the end state:

1. 03:22 (D-20261223-0322): one overview, `atomos status`, in categories,
   less for a person and more for root, and the same in Settings under
   System > About.
2. 03:24 (D-20261223-0324): the overview split -- `atomos status` for
   atomos's own matters, one compact hardware command, Settings likewise,
   and a monitor far richer than GNOME's.
3. 03:25 (D-20261223-0325): top and htop are not shipped; one console
   counterpart of the monitor, which can end processes.
4. 03:27 (D-20261223-0327) and 03:28 (D-20261223-0328): bottom adopted as
   that counterpart, equal to the desktop's monitor in features and named
   like it; one hardware and resource library feeds every surface.
5. 03:33 (D-20261223-0333): the names Resource Monitor and Resource
   Monitor CLI; input and output per process in both; the metrics services
   share the library.
6. 03:35 (D-20261223-0335) and 03:40 (D-20261223-0340): one hardware
   command, `lshardware`; `lsnetwork`, `atomos logs` and a diagnostics
   bundle -- the record 0299's.
7. 03:43 (D-20261223-0343): the doctor is a part of `atomos status`; the
   zfs and zpool commands stay on the image; the pools are a category of
   status. Changing the system is possible only through atomos's own
   command line. *(Amended 2027-01-02 by [0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
   point 12, the owner's D-20261227-2253-14 and D-20261228-0305-9: of the
   system at a machine, its keyboard layout and time zone are changed
   there, by an administrator, with `atomos preference set`, the one
   command for them; systemd's `timedatectl set-timezone` and `localectl
   set-keymap` refuse, D-20261231-0818-2.)*
8. 03:46 (D-20261223-0346): a disk is replaced by atomos's own command,
   usable at the machine. Its procedure is the study diskreplace's, put to
   the owner for his signature (his order of 05:21).
9. 04:15 (D-20261223-0415): the console word is `resmon`; the desktop app
   keeps its full name; top and htop point to `resmon`.
10. 04:17 (D-20261223-0417-3): `resmon` keeps every view and function of
    bottom; its colour schemes, free layout and configuration file are left
    out.
11. 04:21 to 04:23 (D-20261223-0421, -0422, -0423): the zfs and zpool
    commands stay on the image, as Btrfs's do; there is no `lsstorage`:
    the pools and their boot side are in `atomos status`, the disks in
    `lshardware`, the details in `zpool status`. Replacing a disk with its
    boot side runs through atomos. A lasting departure of a machine from
    its project is grave: detected, analysed and warned of, as part of
    fleet management; a disk replaced by hand without its boot side is one.
    (0422 replaced 0421's words on the two commands, and 0423 its words on
    a storage command.)
12. 04:23 (D-20261223-0423-2): atomos always detects and warns when the
    actual state departs from the planned one, and never repairs such a
    departure by itself. Completing a boot side a person left out is a
    command that a person starts.
13. 04:23 (D-20261223-0423-3): departures from the plan are one function
    for one machine and for a fleet. The machine finds them itself; a fleet
    reads them in Grafana, a single machine through the atomos tools
    (`atomos status`). One source, two places to read it.
14. 04:44 (D-20261223-0444): atomos's own tools get their own command
    lines, read-only, as systemd's and Kubernetes' do; nothing on a
    machine is changed by them. *(Amended 2026-12-28 by [decision
    0409](0409-what-a-window-can-do-a-command-can-do.md), the owner's
    D-20261227-1526-25: this is the status tools' rule, the standard's
    family B3. A command for an app's function acts, with the window's
    authority and no more, as the signed-in person (D-20261227-1627); a
    change to what a project declares stays the workstation `atomos`'s
    signed act.)* *(Amended 2027-01-02 by
    [0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
    point 12, D-20261223-0444 with it, for the machine's keyboard layout
    and time zone alone (the owner, 2026-12-27 22:53 and 2026-12-28
    03:05, D-20261227-2253-14 and D-20261228-0305-9): `atomos preference
    set` and `reset` change the machine's keyboard layout and time zone
    at the machine, by an administrator, within what the image offers
    and the project leaves unlocked, and keep the change in the machine
    record.)*
15. The named exceptions to point 12: 04:23 itself, 04:28
    (D-20261223-0428), 05:21 (D-20261223-0521), 06:59 (D-20261223-0659-5)
    and 07:00 (D-20261223-0700); the table below.
16. 08:09 (D-20261223-0809, the answer to Q-535): until 1.0 no format of
    atomos's own carries a format number; the `--json` envelope has no
    version member.
17. 08:52 (D-20261223-0852-2): every program is compiled once and
    delivered identically in every image; no build differs by image, device
    or role.

## Decision

### One question, one tool

| Question | Desktop | Console | Over weeks, many machines |
| --- | --- | --- | --- |
| How is this machine now, what is wrong, what is to be done? | Settings > System > About, its atomos part | `atomos status` | Grafana's fleet view (display only, Q-359); alerts from the Management Plane (Q-514); by command, `atomos status` for the project or a site, from the source Grafana reads and without an evaluation of its own (D-20261229-2312-7, amended 2026-12-30) |
| What hardware is in it; would that image fit? | About, its Hardware part | `lshardware`, `lshardware requirements` (0299) | the hardware inventory and its history (M17.3) |
| The networks in detail | Settings > Network | `atomos network list`, `atomos network show`, read only (D-20261229-2312-8, amended 2026-12-30: no program `lsnetwork`) | the network panels |
| What is it doing, over seconds and minutes? | the Resource Monitor | the Resource Monitor CLI, typed `resmon`; `top` and `htop` point to it | -- |
| The logs | -- | `atomos logs` (0299) | the logs |

Which commands an image ships and which it does not is the record 0299's.
The zfs and zpool commands stay on the image (D-20261223-0422). `doctor`
is no command any more; `atomos doctor` is refused as a removed key of
the configuration is, naming the decision that took it
([docs/schema/rules.md](../schema/rules.md)), and never translated
([decision 0082](0082-no-compatibility-before-1-0.md)).

### `atomos status`

- **Every image carries the root `atomos`** (**amended 2026-12-30**,
  D-20261230-0533, the coordinator's, told to the owner): `status`,
  `logs`, `trace`, `preference`, `network`, the person's acts,
  `completion`, `update`, `self` and the dispatcher, without OpenSSL and
  jemalloc. The Project and Fleet areas, `login` and `status`'s `-m` and
  `-p` are one program of their own, carried by configuration -- an
  administrator's computer, the archive on a foreign system, a development
  environment -- and reached through the root, so that a person types one
  command (CONTRIBUTING §15.21). Each program is compiled once and laid
  identically wherever it is laid (D-20261223-0852-2). The one source of
  `--help`, the completions and the web pages is the commands' model,
  listed by what each place carries (CLI-178). This widens
  D-20261230-0244-2, which took `build` and `test` alone off the
  machines' `atomos`; before, this clause read "one program with one
  grammar, built once and delivered identically everywhere". What it may
  do where it runs follows from that machine's configuration and keys,
  never from what was compiled in: a verb that needs a project directory
  or an administrator's key says so and refuses where there is none.
  - **On a machine** the root offers the same list -- `status`, `logs`,
    `trace`, `preference`, `network`, `completion`, `update`, `self` --
    and of acts only those at the machine the owner names: the disk
    replacement (D-20261223-0346), which waits for its signed procedure;
    an administrator's update from a file (D-20261229-2358-4); an
    administrator's selection of the machine's keyboard layout and time
    zone, `atomos preference set` and `reset` on them (D-20261227-2253-14
    and D-20261228-0305-9; 0410 point 12, amended 2027-01-02); and a
    person's acts through the services the person's windows use
    (D-20261227-1526-25, D-20261227-1627). Everything else it offers there
    is read-only (D-20261223-0444).
  - **On the administrator's computer** `status` answers for that
    computer, including a category `build` with the doctor's build-host
    checks (KVM, M15.43; the sandbox probe, M15.54; the cache; room), and
    for a machine of the project with `-m/--machine <name>`, over M17.17's
    attested report. *Amended 2026-12-30* (the owner's D-20261230-0015;
    [0056](0056-the-build-sandbox-a-central-facility.md) as amended
    2026-12-30): no build needs KVM, so `build` is to hold no KVM check and
    `/dev/kvm` is to be reported as `atomos test`'s need, under testing
    (REQ-CLI-142; not met until roadmap M17.53, which moves the row from
    `build` to testing).
  - The first page always names which machine answered, and from where.
- **Its forms:**
  - `atomos status`: the first page;
  - `atomos status <category>` and `atomos status <item>`, by stable ids
    that are also the JSON keys;
  - `--check`: every check evaluated now, root's; a person gets the last
    evaluation with its age;
  - `--watch` (on a terminal), `--find <words>` (folded as the central
    search folds, [decision 0205](0205-the-central-search-s-names-index.md)),
    `--json` (Q-501's envelope, no version member before 1.0,
    D-20261223-0809);
  - `--output <file>`: the diagnostics bundle, written through
    `atomos-archive`, without secrets, core dumps or process arguments, and
    with serial numbers and the machine ID only on `--serials`.
- **CLI-002**, the command-line standard's closed top-level list, gains
  `status` and loses `doctor`. The list's table in
  [docs/cli/standard.md](../cli/standard.md) is held to the grammar by a
  test, so it changes with the code: `status` with M17.46, `doctor`'s
  removal with M17.53 ([decision 0285](0285-the-command-line-standard.md)
  kept `doctor` a verb only until this record).
- **The categories:** machine, image, update, project, health, services,
  network, time, security, storage (the pools and their boot side; the
  planned `atomos pool status` is merged here), backup, applications,
  people, hardware (one line, pointing to `lshardware`), messages.
- **The first page** gives one line per category. What is wrong comes
  first, the worst first; a healthy line gives facts, never an "OK". It
  fits 24 lines at 80 columns.
- **A problem's item says what to do**, from its runtime catalogue entry
  (M7.18). That was the doctor's part; the remedy now appears where the
  problem is seen.
- **"All well." exactly where every item was read and judged fine or
  notice.** A source that cannot be read, or is older than its "as of"
  bound, is `unknown` by construction, said with why. What the machine
  cannot know is said as absent, with where to look; it is never shown as
  fine.
- **Exit codes**, in this order, the first that applies wins:
  - 4, a fault: what the machine should hold does not hold. A fault the
    command reads itself, without the agent, is a fault all the same;
  - 1, `atomos-node` is not running or did not answer;
  - 3, no verdict: something could not be read, for a cause other than
    the agent's absence;
  - 0 otherwise: a warning is said, not failed.

  Without the agent the command says once that the agent is not running
  and since when, shows what it reads itself through the same library, and
  never says "All well.". The items that are unknown only because the agent
  is absent -- its judgements, the records only its group reads -- are not
  counted as unknowns of their own; an item unknown for another cause still
  is. So a script tells "the agent is down" (1) from "a source is
  unreadable" (3).
- **Five verdicts:** fine, notice, warning, fault, unknown -- the metric
  `atomos_check_state` 0 to 4, and the same words in `lshardware`. Build
  findings the image carries keep
  [decision 0154](0154-one-taxonomy-of-findings.md)'s kinds; status shows
  each scale in its place, never a third.
  **Amended 2026-12-27** (block verdictwords, roadmap M7.102; the
  coordinator's ruling C9-b on the clarity review's round 9, root V): the
  numbers are those built, fine 0, notice 1, warning 2, unknown 3, fault 4
  -- an unknown ranks above a warning, as the research of the dashboards
  (§3.3) has it, so that the list above, read as a numbering, put the two
  last the wrong way round. Each step is said by one table beside the
  verdict (`atomos_catalogue::status::Verdict::presentation`): its word,
  on every panel and in every row; its heading as a page's headline alone
  (a finding's page, Settings' top line, the home page; the coordinator,
  2026-12-27 21:05), the research's words "Normal operation",
  "Recommendations", "Attention required", "Not assessable" and, for a
  fault, "Fault: act now"; its count ("2 warnings"); its colour,
  green, blue, amber, grey and red; and its mark, the ASCII character a
  line of text begins with (` `, `i`, `!`, `?`, `x`). The priority a
  finding of it is said at in the journal is the one column still missing:
  the priority's type is in `atomos-journal`, which the table's crate may
  not reach (decision 0200), and it becomes a column with the block that
  moves the type into `atomos-error` (M7.106). Every surface reads them there -- `atomos status`, the
  generated dashboards, Settings, the seat, the plane's messages -- and
  none writes a verdict as a literal (CONTRIBUTING §6b). "Critical" is a
  step of a finding's severity (Q-617) alone, and a severity beside a
  verdict is labelled ("severity: high"); a finding whose entry declares a
  severity and no verdict takes fault where it is critical, warning where
  high, notice where medium or low (`atomos_catalogue::Severity::verdict`).
  What Q-476 asked, that one sees at once whether all is well, there are
  only hints, or something is to be done, is kept by the scale and its
  colours.

### Who sees what

- **Two tiers on a machine** (D-20261223-0322: less for a person, more for
  root):
  - **Anyone** sees every verdict, the machine's public facts and their
    own session;
  - **Root** sees every value: `run0 atomos status` at the machine, or a
    project administrator holding `diagnostics`
    ([decision 0096](0096-the-administrators-rights.md)) reading M17.17's
    attested report over atomos's own mutual TLS (Q-462, Q-473).
  - There is no local administrators' tier: a desktop account is never a
    project administrator (Q-392).
- **Serial numbers** appear in status, in About's Copy and in the bundle
  only on `--serials`. `lshardware --serials` shows them at the tier the
  kernel gives (0299).
- **Never shown, to anyone:** a secret, a device's position (Q-630),
  another person's activity, and per-client DNS detail -- which names a
  client asked for. The root view is M17.17's report body, so nothing of
  these leaves the machine through it either.
- **`atomos-node` is the one evaluator.**
  - It runs the library's readers and the runtime catalogue's judgements
    once, on the device, and keeps the current model and the open-alert
    list; it keeps no history (Q-473).
  - It serves them read-only as the Varlink interface `de.ts13.atomos.Status`
    (`Get`, `Subscribe`, `Check`) on `/run/atomos-node/de.ts13.atomos.Status`, mode 0666.
    The caller's tier comes from `SO_PEERCRED` and `atomos-peer`
    ([decision 0216](0216-a-peer-s-identity-by-its-pidfd.md)) by a compiled
    table, as [decision 0136](0136-varlink-synchronous-for-the-network-manager-s-model.md)
    does for the Network Manager. `Check` is root's.
  - Each user's connections to it are bounded, as decision 0202 bounds the
    power service's: a socket open to every account must not let one
    account exhaust the evaluator's descriptors and leave the machine's
    verdicts, and the fleet's `atomos_check_state`, stale. A connection
    past the bound is refused and said; the others are served. Amended
    2026-12-29: a connection that holds no stream and asks nothing for
    30 s is ended, and where every slot of all but root is held, the
    longest quiet connection of the user holding the most gives way
    before a newcomer is refused -- a person's subordinate uid range,
    which rootless containers use, makes several users cheap, so that
    slots held and never used would otherwise shut everyone else out.
  - This is the socket of M17.14 and M17.40. It is a local socket, not a
    network listener. Its root view is M17.17's report body: one format.
- **Root-only facts** are copied by oneshots that hold a capability only
  while they run (M7.19, M17.3) into records the agent's group reads; the
  parsing is the agent's, so nothing parses hostile bytes as root. The
  pools come from `PoolState` as the ZFS library publishes it, k3s and
  PostgreSQL from their own status exports: the agent holds no token and
  no client (Q-497).
- **No client gains rights.** The command and Settings are readers of the
  socket: no setuid program, no polkit action, no new privileged interface
  (M17.40). The SSH principal `atomos-diagnostics` and
  `/usr/lib/atomos/diagnose` are removed by the block diagnoseout
  (D-20261223-0745), which amends decision 0096 and the roadmap's row on
  SSH forced-command principals; this record relies on that and does not
  repeat it.
- **A person's network facts through the agent** are the networks' names,
  link, the machine's own addresses, the way out, whether the internet is
  reachable and whether DNS answers. 0136's own caller table is unchanged:
  the agent relays.

### Departures from the plan: detected and warned of

- **Status shows wanted against is.** The image's claims are answered on
  every shipped machine by a hardened runner: a root oneshot with no
  network, typed claim kinds only and no command kind by construction. The
  test daemon keeps the kinds asked from outside, which the machine answers
  as "elsewhere". Every schema field yields a claim or is listed in
  [docs/unassertable-schema-fields.md](../unassertable-schema-fields.md),
  the rule that already exists. Every claim area maps to a category, and
  every claim kind to "answered here" or "elsewhere", by an exhaustive
  match.
- **Running changes** are counted (M17.31) and shown as "deviating until
  restart".
- **The image carries a small project record** of what the machine cannot
  know by itself: its site and room, the warnings the project
  acknowledged, the recovery key's use.
- **Grave departures are said first:** a disk replaced by hand without its
  boot side, a pool changed by hand at the console until the project
  acknowledges it, a boot side missing. Status detects, analyses and warns;
  it never repairs (D-20261223-0423-2). Completing a boot side is a command
  a person starts.
- **One function for one machine and a fleet** (D-20261223-0423-3): the
  machine finds its departures itself; the same verdicts leave it as
  `atomos_check_state` for the fleet's Grafana, and `atomos status` reads
  them at the machine.

### What atomos does without a person's act: the closed table

The principle is point 12: a departure of the actual state from the
planned one is detected and warned of, never repaired by atomos by itself.
The rows below are everything atomos does to a machine's storage, ESP or
network on its own to heal, replace or restore. U1 to U7 are the owner's
exceptions; U8 and U9 are built and were never decided, and are put to
him; each of the two stays only until its carrier removes it. Each row
writes a report that `atomos status` shows with its last outcome (M17.55).
A program that writes storage, the ESP or the network on its own (a
self-healing, a spare taken in, a restored plan) names its row in its
program description, or cannot be compiled (M4.143). A new row is the
owner's decision and is added here first.

| Row | The owner's decision | What atomos does | The report it writes | Carrier |
| --- | --- | --- | --- | --- |
| U1 ZFS heals from a second copy | 04:23 (D-20261223-0423-2, its own list) | ZFS rewrites a block whose checksum fails from a redundant copy, on a read and in a scrub | the pool's error and repair counts in `PoolState`, the event in the journal; `atomos status storage` | ZFS itself; reported by M19.50 and M17.51 |
| U2 A hot spare taken into use | 04:23 (a hot spare the project names) and 05:21 (D-20261223-0521: spares configurable in the project, taken into use automatically, reported) | a spare the project names replaces a failed member of its pool, its boot side with it | the journal, `atomos status storage`, the fleet's metric | M19.48 |
| U3 Staged updates and their rollback | 04:23 (D-20261223-0423-2, its own list) | a version an administrator published (decision 0098) or the Management Plane offers is written by the machine's updater into the free slot and the ESP; the machine restarts into it unattended ([decision 0067](0067-atomos-writes-its-own-updates.md) as amended 2026-12-30: no machine has a start PIN, D-20261230-0009); a version that fails its trial is rolled back by the boot count | the ESP's ledger, `atomos status image` and `update`, the attested report | built (M9.1); shown by M17.47 |
| U4 The boot partition heals itself | 04:28 (D-20261223-0428: by one proper method, thoroughly tested, every healing reported) | every ESP of the boot set checked and healed from verified sources, accident told apart from tampering | the journal's kinds, `atomos status storage`'s boot side, the fleet's metric | M7.63, M7.64, M7.67 |
| U5 A virtual machine's disk at its start | 07:00 (D-20261223-0700: "a virtual machine's disk repairs small damage by itself at start and logs it") | read as the file system on a virtual machine's acknowledged volume (M11.19, ext4 on the host's zvol): `fsck -a` at the guest's start through atomos's `fsck` | every change in the journal, shown by `atomos status` afterwards | M24.53 (the brief fsdispatch; the row is not yet in this tree) |
| U6 `fsck -a` typed by a person | 07:00 (D-20261223-0700: "whoever types fsck -a has agreed to it") | the repair the person asked for, on their own media; the machine's own disks are refused (D-20261223-0700-2) | the command's output and the journal | M24.53 (as U5) |
| U7 A restart restores the network's plan | 06:59 (D-20261223-0659-5: "changes by hand to the network need admin rights and are therefore allowed; a restart restores the plan. No constant monitoring in order to restore; whether watching is worth it is evaluated") | at start the Network Manager applies the plan; a change by hand stands until then and is shown as a departure. Built today otherwise: the reconciler (M21.3) restores a foreign change while it runs, which this row does not allow (archreview-r25 R25-16) | the journal, `atomos status network` | M21.3, changed to restart-only by the brief netreconciler1; the evaluation of watching by the brief protectionwatch |
| U8 PID 1 repairs a cut rename on the ESP | none: [decision 0067](0067-atomos-writes-its-own-updates.md)'s, never on the owner's list | before the ESP is mounted, `atomos-init` forgets all but one name of a set a power cut left on one chain, and takes away a staged UKI whose long name a power cut left half-written | today the kernel log at the information level, so the journal; to be a warning that says what it changed, so that `atomos status` shows it (archreview-r35 R35-12) | built (`atomos-init`); until the boot partition's one healing method (04:28; M7.63, no program but the boot set's writer writes an ESP) removes it; put to the owner |
| U9 A pool's creation cut short is cleared | none: the creation of a pool at a machine's first start (Q-370 as amended 2026-12-20), never on the owner's list | at the next start `atomos-pools` clears the labels a crash left on a member before the pool committed -- the four places written with noughts, as `zpool labelclear` writes them -- and creates the pool again; a member that holds a committed pool or anything else is never cleared | a warning that names the member and what was cleared, so that `atomos status storage` shows it (archreview-r35 R35-12) | built (`atomos-pools`); until the brief poolsinsetup moves the creation into atomos Setup; put to the owner |

The carriers' rows M4.143, M7.63, M7.64, M7.67, M19.48, M19.50 and M24.53
are claimed by their blocks and written by them; they are not yet in this
tree's roadmap.

U5's reading is the one of its carrier's brief (fsdispatch); the other
reading, an atomos image's own disks when it runs as a virtual machine, is
not taken (archreview-r28 R28-5 asked the coordinator to name it). U8
and U9 stand here because they are built and act without a person; each
is a departure from point 12 that nobody named, and each is reported to
the owner rather than decided here.

Outside the table, as this record reads point 12 (the coordinator
confirms or corrects the reading):

- **Work the configuration plans** -- a backup, a snapshot, a scrub's
  reading, a certificate's renewal -- is the plan carried out, not a
  departure repaired. U1 and U3 are rows nonetheless, because the owner
  named them as exceptions himself.
- **A service manager's supervision** of a unit the plan runs
  (`Restart=`, `Upholds=`) keeps a planned service running and counts its
  restarts in `atomos status health`. One case undoes a person's act: a
  network's device upholds its ingress unit, so a stop run by hand is
  undone while the interface is there. It is named for the owner's report
  with U8 and U9.

### One source

- **One hardware and resource library** (`atomos-hardware`,
  `atomos-resources`; 0299) feeds status, `lshardware`, About, the agent,
  the Resource Monitor, `resmon` and the inventory.
- **One status model**, `atomos-status`, holds the items, the readings,
  `judge`, the five verdicts, the two tiers and the ids. It carries ids and
  values, never prose: the texts come from the catalogue, in English for
  the command line and translated for Settings. The command, Settings, the
  bundle and the attested report render it.
  **Read 2026-12-27** with
  [decision 0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
  point 6 (the owner, D-20261227-1936-3: the command line is English
  throughout, whatever the person's language; the desktop multilingual):
  this stands as written, English for `atomos status` in a terminal and the
  person's language for Settings, the person's now rather than the
  machine's.
- **One runtime catalogue** ([decision 0042](0042-the-warnings-catalogue.md)'s
  one catalogue, beside the build's findings; M7.18) holds every check's
  threshold, verdicts and what to do. Status has no threshold of its own;
  `atomos-node`'s watches (M7.16) are its checks, not a second set.
- **One table of names and units** (M7.57): node_exporter's names and
  Prometheus's base units where they have the quantity, `atomos_*`
  otherwise, and the glossary's words for people. Device verdicts leave
  the machine as `atomos_check_state`; vmalert gets generated rules only
  for fleet and long-term questions; Grafana does no alerting (Q-359).
- **No stored history** in status or the monitors (Q-473). The monitors
  keep ten minutes in memory while open; weeks are Grafana's.
- **`resmon`** is bottom with every view and function kept, and without
  its colour schemes, free layout and configuration file
  (D-20261223-0417-3). Its views are rows of the one feature table it
  shares with the Resource Monitor.

### Settings > System > About

About has two parts, as upstream GNOME's About became after GNOME 50
("Merge system details into toplevel about page", April 2026):

- **the top**, with "Needs attention" only when something is wrong, worst
  first; **amended 2026-12-27** (the coordinator's ruling C9-b, "Five
  verdicts" above): the top line is the machine's verdict's heading from
  the scale's one table ("Attention required" where the worst is a
  warning, "Fault: act now" where a fault), never a word of its own;
- **"atomos"**: fixed rows with subpages (version and updates, project,
  services, network, time, security, storage and backup, applications,
  people); Network and Time link to the panels that exist;
- **"Hardware"**, with Hardware Details by `lshardware`'s categories;
- **"Copy details"**, in English and without serial numbers.

About shows the Anyone tier: Settings runs as the person and makes no
privileged call; a value that is root's is said as "details for root". The
atomos part reads the status socket, the one service that owns it (0217).
The Hardware part reads the library directly, since no service owns the
hardware's facts; this amends 0217. 0217's open point on who may follow the
networks stays open. No setting is added; the machine's name is read-only,
because the configuration names it.

### A reading of Q-475

"The Management Server ... works without Grafana through `atomos status`"
is read as `atomos status --machine`, over the attested report, plus the
Management Plane's own alerts (Q-514). This is a reading, not a new
decision.

## What checks it

Each carrier row brings its own tests; the record names the ones that hold
its rules by construction:

- `Verdict` comes only from `judge`; an unreadable source is `unknown`;
  every verdict is anyone's, so a person's "All well." is reachable and
  honest. A property test over the generated item table, any number of
  items, every reading kind and both tiers, checks the summary, the page's
  "All well.", the JSON's `all_well`, the exit code, and that no value
  above the caller's tier appears (M17.43).
- The claim area to category and claim kind to place mappings are
  exhaustive matches: a new area or kind does not compile without its
  place (M17.44).
- Every runtime catalogue entry has an item id and a category, a rule of
  `atomos-conformance` (decision 0200).
- Every program that carries a row of the table above (U2, U3, U4, U5,
  U7) names it as a typed value in its program description, or cannot be
  compiled (M4.143). U1 is the file system's own behaviour, U6 a person's
  act; U8 and U9 are outside any program description until their carriers
  remove them.
- Each exit code has its test, and so does each pair of causes at once
  (M17.46): a fault with the agent stopped gives 4; the agent stopped with
  nothing else wrong gives 1, never 3, and never "All well."; the agent
  stopped and a source unreadable for its own cause gives 1; a fault and
  an unreadable source give 4; an unreadable source alone gives 3.
- In QEMU, each category's fault is injected with its breaker, the same
  machine is read as a person and as root, and the agent stopped gives
  exit 1 (the carriers' rows).

## Alternatives

- **One command for everything, hardware included (03:22).** Overtaken at
  03:24 by the split: one question per tool.
- **The doctor beside status (03:40).** Overtaken at 03:43: checking is a
  mode of status, and the remedy appears where the problem is seen.
- **A local administrators' group as a third tier.** Rejected by Q-392: a
  desktop account is never a project administrator. Remote reading is
  M17.17's.
- **Keeping the SSH diagnostics principal.** A second path to the same
  model, already replaced by M17.17 in the roadmap, and removed.
- **Files under `/run` with a mode per tier, read by the client directly.**
  The kernel would hold the tiers, but every source would be split by tier
  into files, and every judgement made twice, by the agent and the client.
- **A setuid or polkit-elevated reader for root's view in Settings.** A
  new privileged interface, which M17.40 rules out.
- **The socket by `SocketGroup=`.** It would shut out the persons M17.40
  names.
- **OpenTelemetry's system metric names.** Still "Development"; Grafana's
  stock dashboards and rules are written for node_exporter's.
- **The monitors taking the agent's history.** A graph would start full,
  but the monitors would depend on the agent, against Q-473. They share
  the library instead.
- **"The highest code wins" for the exit codes** (the study's first
  form). Without the agent the unknowns it causes would always make 3 win
  over 1, so "the agent is down" could never be told apart (the review of
  this record; the coordinator's ruling).
- **Exceptions to point 12 kept in the decisions that make them.** Eight
  places, no list, and one built repair nobody named (archreview-r28
  R28-5); one closed table, held by a type, is what a reviewer and a
  program can check.

## Consequences

- Rows M17.43 to M17.55, M22.254, M22.256 to M22.259 and M7.57 carry the
  work; M7.18 and M17.31 have their carriers (runtimecatalogue,
  runningchanges). M22.255 and M7.58 were withdrawn: 0299's blocks carry
  the rename and `resmon`.
- M3.113's operational findings are shown by status. M3.21's and M3.127's
  requirements are `lshardware requirements`, the doctor's build-host
  checks `atomos status build`. M3.19's envelope is Q-501's, without a
  version member.
- M7.16's watches are the runtime catalogue's checks.
- The disk acts (M19.23) expose `PoolState` and have no `pool status` of
  their own. A remedy names no disk-replacement command until its
  procedure is signed.
- The remote reader (`--machine`) goes with M17.17's carrier.
- `doctor` is refused, naming this record (no alias before 1.0, 0082).
- These texts still name the doctor where they say what is checked or
  shown, and change with the code that changes it:
  - [decision 0154](0154-one-taxonomy-of-findings.md) (operational
    findings shown by the doctor) and the warnings' pages
    ([docs/warnings/README.md](../warnings/README.md) and the
    `below-recommended-*`, `below-image-minimum`,
    `hardware-selection-not-detected`, `secure-boot-not-enforced` and
    `acknowledged-but-not-raised` pages): with M3.113 and M17.55;
  - Q-289, Q-308, Q-318, Q-323 and Q-505, decisions 0102 and 0133,
    [docs/requirements.md](../requirements.md),
    [docs/build/manifest.md](../build/manifest.md),
    [docs/test-kinds.md](../test-kinds.md),
    [docs/modules/updates.md](../modules/updates.md) and the manual's
    requirements page: with M17.53, where the doctor's parts move;
  - docs/cli/standard.md's top-level table and docs/cli/surface.txt: with
    M17.46 and M17.53, held to the grammar.
- docs/cli.md and docs/build/what-every-image-has.md change with the code:
  M17.46 and M17.53.
