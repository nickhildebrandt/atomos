# 0410 -- One configuration interface: every option declared once with who decides it, fixed as a rule, preset or locked in the YAML, no service

**Date:** 2026-12-28 · **Status:** amended 2026-12-30 by its first
carrier, 01-prefsdefinitions (points 1 and 3 as built: the section at
the end), and 2027-01-01 by its part 3, desktopsettings (point 1: the
desktop's declarations, what a person's setting serves and admits it, a
decision as evidence); accepted 2026-12-28 for what the owner
decided: every setting of atomos's programs and of the desktop can be
set in the atomos YAML, as a preset or locked, by one configuration
system, and a person's settings are synchronised by a service of their
own before 1.0, on desktops only (dictated, 2026-12-27 15:26,
D-20261227-1526-26); one central configuration interface for programs,
services, machines and servers, in which a program, or the adapter of a
foreign program, declares each option and whether it may be set or is
fixed by atomos, system options fixed as a rule, with good and safe
defaults (dictated, 2026-12-28 03:05, D-20261228-0305-9); "fixed is the
normal case, the description is central, not the service", and the
choices people make where the project lets them choose counted for the
fleet (chat, 03:20, D-20261228-0320, "as proposed"); a service's
settings in the same one form (the coordinator, 2026-12-29 17:44,
D-20261229-1744). The means are the studies configcore (2026-12-27),
configinterface and localsettings (2026-12-28), merged here; none of it
was built when it was accepted, each part named with its carrier block. Two
departures and one question are put to the owner (the end) ·
**Amends:**
[0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md)
(point 6: the project may preset or lock the lock's delay within its
bound; point 4's picture if the owner answers question 1 yes),
[0398](0398-a-person-s-preferences-one-typed-file-per-program-written-whole-and-watched-no-service.md) (the
library serves services too; the desktop's settings named by rulebook
words, GNOME's names in the portal's table; the person's file holds what
the person set, presets never written into it; its writers; a picture an
object), the
rulebook's S-PRINCIPLE-2 and its three kinds of data
([rules.md](../schema/rules.md#the-principles); the owner's Q-331 and
Q-356, read with Q-354's S-DATA-7) · **Supersedes in part:**
[0367](0367-the-settings-a-program-is-handed.md) (its line form, for the
settings of atomos's programs and services: D-20261229-1744) · **Reads:**
0082 (no compatibility before 1.0), 0100 and Q-518 (no implicit
choices), 0413, the study languagestudy's record, laid with its own
block (the person's language and keyboard as settings of this kind) ·
**Paragraphs:** §5, §5d rule 14, §13a · **Amended by:** the owner,
2026-12-29 22:01 (point 1's `travels`, without a default), and what
01-prefsdefinitions built (points 1 and 3; the section of 2026-12-30)

## Context

The owner, 2026-12-27 15:26: every setting of atomos's programs and of
the desktop can be set in the atomos YAML, as a preset the person may
change or locked; few settings ("atomos ships the best, newest and
safest standard", D-20261227-1526-23); perhaps one central interface for
the desktop, the apps, the services and, by adapters, foreign programs;
versions and migration thought through; a person's settings
synchronised by a service of their own before 1.0, on desktops only; a
drive on S3 apart and later. He asked that the idea be challenged.

On develop 80b8f1d13a8 (the study configcore) there were no presets or
locks; about 36 foreign programs were configured by the build without a
shared writer per format; atomos's own services were handed their
settings in about ten ways and four text formats; the apps' preferences
were in GSettings and dconf, which the settings store of the study
glibexit (0398) replaces by one file per program; language, keyboard and time
zone were the machine's. How others do it -- Windows, macOS, Android,
Fuchsia, Chrome, systemd and UAPI, GNOME, KDE, Debian, Fedora, SUSE,
NixOS, Elektra, Augeas, and the research on configuration errors, schema
evolution and end-to-end synchronisation -- is in
`~/tcc/offload-logs/configcore-report.md` section 1 and its strands.

On 2026-12-28 at 03:05 the owner widened it (D-20261228-0305-9): one
central interface for programs, services, machines and servers; a
program, or the adapter of a foreign program that cannot speak to it,
declares each option and whether it may be set or is fixed by atomos;
"most system things are fixed"; at the machine itself, "only keyboards,
time zones"; the administrator locks in the YAML. At 03:20, on the study
configinterface's proposal: "Fixed is the normal case, central is the
description, not the service. Yes, that is all right" (D-20261228-0320),
with dashboards that show, in numbers and percent, the choices people
make where the project lets them choose, read-only in Grafana. The study
configinterface (`~/tcc/offload-logs/configinterface-report.md`) went
through every adapter and declared setting on develop 8e9f68344f1: about
770 options of the foreign programs' files are constants of atomos and
about 215 come from the YAML.

## Decision

1. **One declaration.** Every option of an atomos program, and every
   option an adapter writes for a foreign program, is declared once,
   typed, beside its program in `atomos-programs`: its name (a rulebook
   word; `<program>.<setting>` everywhere), its type (a picture is an
   object in the program's own directory, never a path), its bounds, a
   one-line summary, and **its deciding level** (`decided_by`), one of
   four, each its own type, so that what a level forbids does not
   compile:
   - **Product**, fixed by atomos: a standard, with its source and a
     reason; a project departs from it only through its module's
     semantic block as an acknowledged weakening (S-ACK-2), never
     through `presets` or `locked`. This is the normal case
     (D-20261228-0320).
   - **Project:** a value the project's module computes from a semantic
     block at build; no change operation.
   - **Machine:** changed at the machine by an administrator, within the
     bound the image carries; a closed list, each member an owner's
     decision: today the keyboard layout and the time zone
     (D-20261228-0305-9, his words of 03:05).
   - **Person:** a person's preference, with its **initial value** --
     where the person starts until they choose -- and that value's
     source.

   Each declaration also says `travels` (default no; never a setting a
   program executes), `private` (no preset or lock, D-20261222-2231),
   when a change applies (live, at the program's next start, at the
   machine's next start), a risk class, and whether its choice may be
   `counted` (point 10). No type holds a secret (0033; 0398 point
   8 (b)). A table test keeps system services to Product,
   Project and Machine settings. The declaration feeds the one schema
   registry (the record 0320, not yet on this base) for the YAML, the
   manual's reference page of the setting -- whose web address a
   refusal names; no command explains (D-20261227-2120-2) -- the bound
   controls, the commands and the synchronisation's list. The types,
   the properties and the resolution are built by 01-prefsdefinitions.

2. **Homes.**
   - **The image's settings file per program:** the project's presets
     and locks of Person and Machine settings and its Project values,
     written by the build's one compiler alone (04-prefsimage), read
     only, under verity.
   - **The person's file per program** in their home
     ([0398](0398-a-person-s-preferences-one-typed-file-per-program-written-whole-and-watched-no-service.md)'s
     file): the values the person set, nothing else, no
     synchronisation metadata.
   - **The machine's selections** in the machine's record, written per
     act by one writer that is activated for the act and gone when idle
     -- no resident service (configinterface §4 rank 3; 03-selectionsrecord,
     04-selectionsservice).
   - **A foreign program's native files** in the image, written by its
     module at build.

   Runtime data and observed state are no settings: a value a program
   rewrites while it runs (leases, keys, counters) is given no deciding
   level. **A person's own data** -- documents and preferences -- is a
   kind beside the three of S-DATA: changed by the person alone, never
   read by the project (D-20261225-0846); the project reaches
   preferences only by presets and locks.

3. **One resolution, in one library.** A Person setting: locked -> the
   project's value; else the person's; else the preset; else its initial
   value. A Machine setting: locked -> the project's value; else, where
   the bound has one entry, that entry; else the machine's selection, if
   within the bound; else the preset. A Project setting: the project's
   value; a Product option: its standard. Every value says its source,
   and a lock its holder, which is never empty; a locked control says so
   and is not changed. A preset is never written into the person's file
   (no tattoo); a value written round the library changes nothing any
   reader gets. A selection or a person's value outside the bound, or
   under a lock, is kept unread and said, never rewritten.

4. **The configuration never changes at run time:** the image is read
   only (verity), and the library has no change operation for Product
   and Project settings, by type. A machine's selections change at run
   time within the bounds the configuration set, and only they.

5. **The YAML.** `presets` and `locked` name Person and Machine settings
   by program and setting, at the top of the project file for every
   image or in an image file for one, never both for one setting
   (S-FILE-2, Q-518); a list setting is therefore written whole in one
   home, never added to per image. What only the project decides is a
   property said in its semantic block. **A foreign program's option
   reaches the YAML only by an atomos word its adapter declares, never
   by its own name**; there is no passthrough of a foreign program's
   options. S-PRINCIPLE-2 is amended so; its wording, the term *initial
   value* and the kind of a person's own data enter the rulebook with
   03-presetsyaml.

6. **Foreign programs.** Their modules are their adapters, at build only,
   through one writer per format. An adapter declares every option it
   writes with its deciding level (D-20261228-0305-9): a Product option
   only where it departs from the program's own default, with its
   reason; a Project option with the atomos field it comes from
   (05-adapterdeclarations, after 05-adapterclaims). A claim of one form
   proves that the program accepted its file (05-adapterclaims). No
   process rewrites a foreign file at run time (D-20261226-1701). A lock
   on a foreign program's option is promised only where the program
   honours a layer the person cannot override; a whole file may instead
   be fixed, declared as such. The operator's own software (`services`,
   `workloads`) is governed by its envelope; what is inside it is not
   declared by atomos.

7. **Evolution.** The image's files and the foreign files need none (one
   build). The project's YAML: 0082, until the owner is asked at 1.0. A
   person's files and the synchronised entries, from 1.0 and as
   recommended for that question (D-20261223-0809 forbids format
   numbers until 1.0): a name bound to its type for good; a rename an
   alias; a changed type or meaning a new name with a declared total
   conversion read lazily; removed names reserved; unknown and ill-typed
   entries kept and unused (decided now, by 0398 point 8 (a)); all
   declared as parts of the one migration framework (M16.1), whose check
   refuses an incompatible change against every released set
   (50-settingsevolution, held for the 1.0 question).

8. **Synchronisation** of a person's settings (24-settingssyncmodel,
   26-settingssync): a service of its own beside the passwords', on
   images with a person's session, needing the control plane and
   Identity's sign-in as theirs does and chosen by the project in
   addition; turned on by the person's own act when they add a device,
   never by the project; a key holder under its own account that opens
   nothing in the home, and a part running as the person confined to the
   declared directories; each setting ordered by its own version vector,
   concurrent changes said, a local change (a restore too) always a new
   change; pictures and files sealed as objects; files that can name a
   command applied only after the person's confirmation on each device;
   the chain engine and the roster of a person's devices shared with the
   passwords' synchronisation, keys, storage and processes apart; the one
   keyless transport. Never synchronised: locks, private settings and
   grants, device facts, runtime data, documents. Bounded, so that it
   never becomes the drive; nothing is decided here for the drive.

9. **A service's settings** take this one form: declared once beside each
   program and read through the one library; the line form of 0367 goes
   for them (D-20261229-1744; 04-servicesettings).

10. **Preference statistics** (D-20261228-0320): where the project lets
    people choose, the fleet's dashboards show, in numbers and percent,
    what they choose -- a choice within the project's bounds is no
    deviation -- so that whoever runs a fleet learns what its users want.
    Only a setting declared `counted` (a Person setting, not private, a
    boolean, a named choice or a number in declared buckets) is counted,
    never where it is locked; the counts are fleet-wide, a value shown
    only above a least number of people, never per machine or per
    person. Grafana reads only; nothing is undone from there, and no
    default is changed by the counts: a person writes the YAML. Whether
    each person is asked before being counted is the owner's question
    (configinterface's question 1); built by 05-preferencestatistics.

11. **Words:** setting, preset, lock, preference, configuration; deciding
    level, initial value, selection (the reports' sections on words);
    each with one sense in the terminology, by their carriers.

## Alternatives

- **A central store or daemon** (the Windows registry, dconf, Elektra,
  the settingsstore study's service): protects nothing a file does not
  before confinement, and adds a round trip and a single point of
  failure; Fuchsia retired its shared store `stash`, and the owner: "not
  the service" (D-20261228-0320). A service on the read path is refused.
- **Three deciding levels with "fixed by the project" as the common
  case:** the common case is fixed by atomos -- a standard with its
  source, not a project's choice -- with another author, test and
  evolution.
- **A program's settings in its semantic block, each value marked preset
  or locked** (Edge's "recommended"): every block grows a second value
  form, and "what is locked on this image" is no longer one place to
  read.
- **A typed passthrough of foreign options** (NixOS RFC 42's free-form
  `settings`): imports every foreign key unchecked, against S-PRINCIPLE-2
  and "few settings".
- **Run-time adapters** rewriting foreign files: D-20261226-1701.
- **"Apply once" presets written into the person's file** (Windows
  GPP): the value forgets where it came from.
- **A general local layer on a machine:** every machine would differ
  untested; the owner's "only keyboards, time zones".
- **Settings pages generated from the declarations:** the desktop's
  pages stay designed.
- **A version number per file after 1.0:** per-name rules let versions
  coexist on a person's devices; the owner decides at 1.0.
- **Last writer by hybrid logical clock alone:** a clock years ahead
  wins for good and concurrent edits vanish unsaid.
- **The synchronisation under a separate account writing in the home:**
  against D-20261225-0846; split instead.
- **Settings inside the passwords' service, or a second roster:** the
  owner wants them apart; keys and processes apart, roster and engine
  one.
- **A default changed by the counts, local differential privacy at a
  fleet's size, counting without the person's answer:** refused with
  point 10.
- **0367's line form kept for services:** a second form for the same
  kind of data (D-20261229-1744).

## Consequences

- Carriers: 01-prefsdefinitions (the library, the declarations of the
  desktop's settings, the resolution, for 0398 as for this record; its
  part 1 built, the section at the end), 03-presetsyaml (the YAML's two blocks
  and the rulebook's wording), 04-prefsimage (the compiler and the
  person's command), 03-yamlchoices, 03-selectionsrecord and
  04-selectionsservice (the Machine settings and their writer; their
  dated amendments of 0282's L5, 0340, 0302 and 0413 for the machine's
  selections come with 03-selectionsrecord), 04-servicesettings,
  05-adapterclaims and 05-adapterdeclarations, 04-settingsmatrix (every
  setting tested in every value and layer), 04-valueevidence (a
  standard or an initial value refused without its source and its
  holding test), 05-preferencestatistics, 24-settingssyncmodel,
  26-settingssync, 27-personalfilessync; 50-settingsevolution held until
  the 1.0 question.
- Projects gain two blocks, `presets` and `locked`; nothing else in the
  configuration changes.

## Departures and questions for the owner

- **Departure 1:** a Person setting the project leaves alone starts at
  its declared initial value. Q-518 and S-CLASS-7 ("absence means
  nothing") are not applied to Person settings, read by the coordinator
  from his newer words "find good defaults" (2026-12-28 03:05) and
  D-20261227-1526-23; the coordinator tells him.
- **Departure 2:** a person's weekly report for the statistics is handed
  to the metrics collector, against 0324's direction (providers answer,
  the collector asks), as the coordinator rules configinterface's C4.
- **Question 1:** may a person choose their own picture (0340 point 4
  left it to him; the chooser M22.138 is not built)? Recommended: yes;
  it then travels with the settings synchronisation.

## Amended 2026-12-30 by 01-prefsdefinitions: points 1 and 3 as built

Part 1 of the carrier 01-prefsdefinitions (roadmap M22.617) built the
declaration, the values, the image's settings file, the person's file
and the resolution. Where it departs from points 1 and 3 above, this
section is in force:

- **`travels` has no default** (the owner, 2026-12-29 22:01). Every
  Person setting declares `Travels::Yes` or `Travels::No(Stays)`, where
  `Stays` names the reason -- a fact of the device, said in a sentence;
  private; or executed --, and a declaration that leaves it out does not
  compile. A private setting stays for `Private` and one a program
  executes for `Executed`, no other reason standing for either
  (`Definition::faults`): a private or executed setting never travels.
- **Eight sources, one closed list, each said by one phrase** (clarity
  round 29): the standard, the initial value, the preset, the only value
  offered (a Machine setting whose bound has one entry), the selection,
  the person's, the project's (a Project setting's value) and a lock,
  said "Set by" its holder. The holder is the organisation where the
  project names one, else the administrators by their names, never empty
  (the coordinator's R89-14). "Set by" was chosen with no ruling on the
  word; "Locked by" and "Fixed by" are the alternatives, and the owner
  keeps "fixed" for Product settings (D-20261228-0320).
- **An offer.** A Person setting may declare that the image offers its
  values (the keyboard's layouts): the image's settings file then names
  the values a person may choose among, an entry of the setting without
  one is refused, and a person's value outside it is kept unread and
  said, as point 3 says of a selection outside its bound.
- **Two crates, not one.** `atomos-preferences-model` -- the
  declarations, the values, both files' formats and the resolution, with
  no input or output -- is linked by `atomos-programs`, which the CI's
  driver links and which atomos-journal links; `atomos-preferences` --
  the person's file on disk: the lock, the replacement, the setting
  aside, the watch -- links atomos-syscall-process and atomos-journal.
  One crate would put atomos-syscall into the driver
  ([0200](0200-the-ci-in-rust.md), amended 2026-12-30 with both crates'
  rows) and close a cycle through atomos-journal.
- **A program's session.** Each program's manifest says in
  `[package.metadata.atomos]` whether it runs in every person's session
  or outside it; `atomos-programs` reads it into its table, and the
  table test refuses a Person setting of a program outside every
  person's session. This is point 1's "a table test keeps system
  services to Product, Project and Machine settings".
- **A level's rules hold at compile time.** A definition's faults -- a
  level or a type it may not have -- stop the build where a `Setting` or
  `Preference` is made of it, which conformance holds to `const` items
  alone.
- **Not built in part 1:** the risk class and `counted` (point 10) are no
  part of the declaration yet; they come with the schema registry
  (record 0320) and the synchronisation.

## Amended 2027-01-01 by desktopsettings: the desktop's declarations

Part 3 of the carrier (roadmap M22.617) declared the desktop's settings.
Where it departs from point 1 and from the section above, this section is
in force:

- **The desktop's settings are declared beside the desktop shell's
  entry** (`atomos_programs::settings::desktop`), whose manifest says it
  runs in every person's session; their file is kept under the shell's
  identifier. Twelve: light or dark, the two backgrounds, the clock's
  format, Do Not Disturb, the notifications on the screen lock, the
  screen lock's delay and the five of the dim and the suspend, each
  named by a rulebook word. The notifications on the screen lock,
  `notifications_on_screen_lock`, are GNOME's: shown, and while it is
  locked only each app's name and their count, never a notification's
  text (GNOME's `details-in-lock-screen` off); a project may preset and
  lock them (the coordinator's ruling of 2027-01-01 17:30). The screen
  lock's delay is `screen_lock_delay`, in seconds, five minutes
  initially, GNOME's, and at most fifteen, PCI DSS 4.0's 8.2.8, which
  its declaration's text names and its bound's test holds; nought,
  GNOME's "never", is taken and read as fifteen minutes by the one
  reader of a stored delay (`LockDelay::nearest`, decision 0340 point
  6), so that no value says "never".
- **A person's setting names what it serves and what admits it** beneath
  GNOME's bound (the desktop's rulebook, R1.8; decisions-r64's finding
  3): `serves`, a way people differ of R1.8's list -- the model's `Way`,
  the list's one home -- or the record that allows it, and `admitted_by`,
  the GNOME key it matches or the record that allows one GNOME lacks.
  Neither has a default. This names GNOME's schema and key in the
  declaration, beside point 1's "GNOME's names in the portal's table":
  the match is the bound's evidence, a fact of its own; the portal's
  table from word to wire name stays the portal's (roadmap M22.618).
- **A decision is evidence** where no norm, upstream or measurement
  gives a value: the backgrounds start with no picture, as the images
  carry none (decision 0340, its amendment of 2026-12-26). The table test
  refuses a decision the repository does not hold, as it refuses a
  measurement.
- **Do Not Disturb** is the person's setting, no field of the
  notification daemon's record: the shell's toggle and the Settings
  change the one value, and a lock refuses the shell's change.
  Preferences that cannot be opened -- a refused preset among them --
  never silence the notifications: the daemon serves on with the initial
  value and says the fault, once each time it changes, not with each
  message (the coordinator's ruling of 2027-01-01 17:30).
