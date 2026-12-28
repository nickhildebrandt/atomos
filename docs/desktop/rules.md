# The atomos Desktop's rulebook

This is the rulebook every crate of the atomos Desktop is written by: its
desktop shell, compositor, services and apps. A new agent should be able to port
one GNOME app from this page and the [porting playbook](porting.md) alone,
with the kit (`atomos-desktop-kit`) and the harness
(`atomos-desktop-testkit`) for an app on GTK, and with the library's
crates and its test world for an app on the library (below).

**Two kinds of app, until the last port** ([decision
0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md);
the owner's order of 2026-12-26 12:11, D-20261226-1736). atomos's own user
interface library, in Rust, replaces GTK 4, libadwaita and GLib in
atomos's programs; the look and the way of working stay libadwaita's and
GNOME's. Each app moves onto it in one train that deletes its GTK code, so
an app is at any time of one kind, never of both. The library is the
desktop's own toolkit as much as the applications' (the owner, 2026-12-26):
"app" in the parts below means every program of the desktop the library
draws -- the applications, the shell's parts and their popups, the
greeter, the lock view, the prompt, notifications and on-screen displays
-- and the compositor's own elements that follow the look are held to
the same look and motion, as the compositor draws them (0393 point 8):

- **An app on the library** keeps every rule of this page, and where a
  rule has a part headed *For apps on the library (decision 0393)*, that
  part is its rule in place of the GTK text beside it. Where a rule names
  a mechanism of GTK, libadwaita, GLib or the kit -- a template, a
  stylesheet, a GResource, a GType's name, an action named by a string,
  GApplication's command line -- and has no such part yet, that mechanism
  is not the library app's: what the rule asks of the app's behaviour
  stands, the library's component or service meets it, and the block that
  builds that component writes its part into the rule (0393 keeps 0104's
  obligations for the library: every control named, golden trees,
  reference pictures, a language other than English in the tests).
- **An app on GTK** keeps the GTK text of each rule until its port lands.
  No new GTK view, widget, dialog or page is built (the coordinator,
  2026-12-26 12:25), and GTK's own defects are not worked around
  meanwhile (0393, "Until the ports land").

The rules that asked for accessibility itself -- R1.5, R11.3's
announcement and R11.6 -- are withdrawn for every app: nothing for blind,
deaf or otherwise disabled people is built, planned or tested (the owner,
2026-12-26, D-20261226-1638; 0393 point 2). What stays is no accessibility
feature: every view operable by keyboard (R11.4), right-to-left text and
every language (§9), reduced motion as its key says (R20.10), and the
name, role and state of every control (R11.1, R11.5), by which tests find
it.

**It extends [CONTRIBUTING.md](../../CONTRIBUTING.md) and never contradicts
it.** Every rule of CONTRIBUTING holds for desktop crates as for any other:
`#![forbid(unsafe_code)]`, no `unwrap` or `expect` outside tests, `thiserror`
errors said whole by `atomos_error::said`, no external command on a build
path, ASCII and British English in code, every line covered by tests that
assert. A rule that adds to CONTRIBUTING says what it extends, in the
form *(extends §n)*, at its head or at the head of its section; a rule that
only restates CONTRIBUTING for the desktop names the section it restates.
The [table at the end](#what-this-page-adds-to-contributing) lists every
extension, and is the list the reviewer holds a change to. The reasons behind the rules are in decisions
[0103](../decisions/0103-the-desktop-s-licence-boundary.md) (licence),
[0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md) (toolkit
and tests, for apps on GTK),
[0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
(the library, for apps on it), [0105](../decisions/0105-the-message-catalogues-are-ours.md)
(catalogues) and [0106](../decisions/0106-the-calculator-counts-with-mpfr.md)
(the Calculator's numbers).

## 1. What the atomos Desktop is

The owner decided this on 2026-12-18:

- **GNOME rewritten in Rust**: the desktop shell, compositor, services and apps,
  as crates of this repository.
- **The same layout, look and feel**: Adwaita's icons, assets, interface
  definitions and translations are taken over.
- **Improve, never just adopt**: security, performance and stability,
  tailored to atomos.
- **GNOME's shell layout, without the app grid** (the owner, 2026-12-20,
  correcting an earlier reading of "the dock replaces the overview"): the
  activities overview stays -- the windows' expose, the search on top
  (Super, then type), the dock shown in the overview and hidden while an
  app is in front, the workspaces -- and Alt+Tab switches between
  applications, each its group of windows. Only the app grid goes: the
  dock holds every app. How the overview and Alt+Tab behave in detail is
  the owner's of 2026-12-23 (R21.7).
- **GTK 4 and libadwaita only**: no GTK 2 or 3, nothing deprecated, no
  plugins or extensions. *Amended 2026-12-26* (the owner's order of
  12:11, D-20261226-1736; decision 0393): atomos's own user interface
  library replaces GTK, libadwaita and GLib in atomos's programs, each app
  at its port; the look and the way of working stay libadwaita's and
  GNOME's, and there are still no plugins or extensions (decision 0311).

The method:

1. Read GNOME's code, its issues and its comments, upstream's newest release
   included.
2. Port it to Rust.
3. Improve it.
4. Keep watching upstream afterwards.

Every bug the reading finds is fixed in the port, and the porting record
says so (§19).

**The context of use** (ISO 9241-11:2018 §5.3, §7 and §8.3; the
coordinator's ruling of 2026-12-30, ctx-1 (a), D-20261230-1224-3).
Usability is judged for specified users, goals and contexts of use, and
design for it starts from them. The desktop's are drawn from the owner's
decisions, each with its source, and are his to confirm; none is stated
as his:

- *A person at a desktop*, at work in an organisation or at home, on the
  hardware 1.0 supports: normal laptops, touchscreens included, business
  laptops and PCs with the usual graphics cards (D-20261227-1240), of
  these Intel's and AMD's graphics with their open drivers, not NVIDIA's
  ([decision 0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md)),
  and no Bluetooth (D-20261227-1045). "At work in an organisation or at
  home" is norms-r16's reading, not his word: his decision on counting
  how apps and settings are used (D-20261229-2343) presupposes
  organisations whose works council agrees to it by a works agreement,
  and names no users itself.
- *An administrator who writes and publishes projects*, in the ruling's
  words; the manual is "for the people who write those projects and run
  those machines" ([its opening page](../../manual/src/index.md)).
- *The person's tasks at the desktop*: each app's three to six main
  tasks, which its porting record lists
  ([the porting playbook](porting.md), step 8.3).
- *No measure* of effectiveness, efficiency or satisfaction (ISO
  9241-11:2018 §6) is taken before 1.0 but the walls a person hits,
  counted in the usability tests (roadmap M4.79, the owner's isolation
  rule of 2026-12-20): each of the three is measured with people doing
  their tasks, and before 1.0 an app's interaction is judged by an
  agents' evaluation (the porting playbook, step 8.3); the owner's own use
  on the test laptop stays what it is.

**A newcomer is shown no first-run tour** (the coordinator's ruling of
2026-12-30, firstrun-1 (1) (a), D-20261230-1224-4): the dock holds every
app and the overview's search entry says "Type to search"
(`crates/atomos-shell/data/ui/overview.ui`), where GNOME's are, and the
manual is on the web (D-20261223-0311) -- a departure from ISO
9241-110:2020 §5.7.2.5's positive first impression and from GNOME, whose
Tour is not taken over, since a person finds what a tour would show
where GNOME has it.

- **R1.1 Names.**
  - The product is the **atomos Desktop**.
  - Apps keep generic names: Calculator, Files, Text Editor.
  - "GNOME" is a trademark of the GNOME Foundation and is never part of a
    product's name. It is named as the origin, in the about dialog and in
    the crate's `ATTRIBUTION.md`.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0103](../decisions/0103-the-desktop-s-licence-boundary.md); CONTRIBUTING §11 "The atomos Desktop's licence boundary"; decided.md "Round 15"; Q-301; M12.1 | in force | interaction.appropriateness-recognisability | minor | inspection: the product's and each app's name, the about dialog and `ATTRIBUTION.md`, by review; test: scenario |
- **R1.2 Licence** *(extends §11; decision 0103).*
  - A crate that ports or derives from GNOME's code, interface definitions,
    assets or translations is GPL-3.0-or-later from its first commit. Its
    source files say so in their SPDX line, and `ATTRIBUTION.md` beside its
    manifest names the upstream project, the version ported, its authors and
    what was taken and left out.
  - What atomos writes without deriving from GNOME stays outside the GPL's
    boundary: the kit and the harness are Apache-2.0, and `atomos-gettext`,
    a shared part, is `MIT OR Apache-2.0` (decision 0103, amended
    2026-12-31).
  - An Apache-2.0 crate may depend on a GPL crate; every program that
    links it is conveyed under the GPL and declares so (CONTRIBUTING §11).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0103](../decisions/0103-the-desktop-s-licence-boundary.md); CONTRIBUTING §11 "The atomos Desktop's licence boundary"; M12.7 | in force | functional.correctness | major | analysis: the `deps` stage's licence rule over what Cargo resolved (no Apache-2.0 member reaches a GPL crate) and the `lint` stage's SPDX headers (atomos-conformance `licence_headers`); inspection: each `ATTRIBUTION.md` by review |
- **R1.3 Every app is always fully translated**: §9.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0105](../decisions/0105-the-message-catalogues-are-ours.md); CONTRIBUTING §1; M12.1; M12.36; M22.293 | in force; not met until M22.293 | localisation | major | test: partition |
- **R1.4 Later work constrains today's design:**
  - per-app isolation that is fast and not Flatpak or Snap;
  - screenshots, screen recording and screen sharing;
  - audio devices, displays and power.

  An app therefore reaches the system through D-Bus interfaces and portals
  that a confinement can mediate (§14), never through files of another
  program's. A machine's position comes from atomos's own location
  service, `atomos-location` (Q-592, Q-630; [decision
  0201](../decisions/0201-the-location-service.md)), from Wi-Fi and the
  public address only -- beaconDB recommended, no GPS, never from the
  project's sites, and never leaving the device for anything central --
  and an app reaches it only through the portal's Location, which a
  confinement mediates as above (§14).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-591; Q-592; Q-630; [0201](../decisions/0201-the-location-service.md); [0227](../decisions/0227-the-portal-front-end-is-atomos-s-own.md), amended 2026-12-23; M22.3; CONTRIBUTING §8 | in force | security | major | inspection: each interface an app reaches, by review (a D-Bus interface or a portal a confinement can mediate, never another program's files) |

- **R1.5 Accessibility** -- *withdrawn 2026-12-26 for every app* (the
  owner, D-20261226-1638, which replaces D-20261224-1434-4; decision 0393
  point 2): nothing for blind, deaf or otherwise disabled people is
  built, planned or tested -- no screen reader, no accessibility bus, no
  high-contrast style, no text-size setting, no conformance test of
  contrast or of enlarged text. It read: "Accessibility, a middle ground (the owner,
  2026-12-18): what GTK 4 and libadwaita provide (accessible roles, names
  and states, keyboard navigation and focus, the high-contrast style,
  large text) is used, tested (§11) and follows the GNOME HIG. No screen
  reader integration or assistive feature of atomos's own is built for
  now." Its reason was that GTK gave these for nothing; on the library
  they would be built, and the owner wants none. Of its list, keyboard
  navigation and focus stay (R11.4), and roles, names and states stay as
  what tests find a control by (R11.1, R11.5). Legibility is the look's,
  not accessibility (the coordinator's ruling of 2026-12-26 on this
  amendment): a colour drawn on its background keeps the contrast a
  person reads it by, as R23.16's ratios hold the label colours, and the
  text size an app offers -- a font, its size, a line's height -- is the
  look's choice of a person, as R1.8 says.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), amended 2026-12-23; Q-644; M22.18; CONTRIBUTING §7 | superseded by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | interaction | major | test: scenario |
- **R1.6 Out everywhere** (the owner, 2026-12-18): digital wellbeing and
  screen time, parental controls and night light. No crate,
  setting, Settings page, D-Bus name or schema key exists for them; a port
  drops upstream's pages for them and its porting record says so (§19).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0217](../decisions/0217-atomos-system-settings-and-its-page-to-service-map.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); M22.19; M22.76; CONTRIBUTING §8 | in force | functional.appropriateness | minor | test: scenario; inspection: each port record's dropped pages, by review |
- **R1.7** The desktop shell and Settings are held to the acceptance criteria of
  §21, and everything that draws to the fluidity rules of §20.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.1; [0225](../decisions/0225-the-fluidity-harness.md), amended 2026-12-22; CONTRIBUTING §7 | in force | interaction | major | test: scenario |
- **R1.8 GNOME's customisability is the upper bound** *(extends §11b,
  which states the rule: Nick, 2026-12-23 02:51, D-20261223-0251-3; of
  the look only the background picture, 07:42, D-20261223-0742).* A
  change that adds a setting -- a key of an app's schema (R8.1), a row
  of Settings -- names the way people differ that it serves and the
  setting of GNOME's it matches, in GNOME's Settings or the GNOME app's
  own preferences; a change without both adds none.
  - The ways people differ are the owner's four (2026-12-23 ~03:08):
    `language`, `keyboard`, `accessibility`, `hardware`. Three words
    more are proposed by settingsbound, not the owner's word, and are put
    to him (roadmap M22.406); until he rules, a key they serve still
    needs GNOME's own key or an accepted record, so nothing goes beyond
    GNOME. Each is a reason GNOME's own apps give their preferences:
    `privacy`, what the machine may learn or keep of the person (their
    location, the documents left open); `work`, what a person's own work
    asks of an app (an editor's indentation, a calculator's precision,
    the units a measure is shown in); and `state`, what an app keeps
    rather than a person chooses -- the page shown, the column sorted
    by, the places a person added -- which is no setting.
    The list in full: `language`, `keyboard`, `accessibility`,
    `hardware`, `privacy`, `work`, `state`.
  - *Amended 2026-12-26* (the owner, D-20261226-1638; decision 0393
    point 2; the coordinator's ruling of the same day): no key serves an
    accessibility feature. A key that rests on `accessibility` is the
    text size of the look -- a font, whether the system's is used, its
    scale, a line's height -- which a person chooses to read by, no
    accessibility feature: the Console's `font-scale`, `custom-font` and
    `use-system-font`, and the Text Editor's `use-system-font`,
    `custom-font` and `line-height`, each read by its app. The Console's
    `audible-bell` and `visual-bell`, how a terminal signals its bell,
    rest on `work`.
  - Every key of an app's schema has its row in
    [`settings.tsv`](settings.tsv): what it serves, a word of the list or
    the record that allows it, and the GNOME key it matches, as
    [`gnome-keys.tsv`](gnome-keys.tsv) pins GNOME's keys at the release
    each port follows; or `none:` and the record that allows a key GNOME
    does not have. That record is an accepted decision (its status
    `accepted` or `amended`, which says it was decided, not who decided
    it), a roadmap row or a settled question; a `state` key may rest on
    a rule of this rulebook whose own paragraph names the key too. That a
    key is `state` rather than a choice is the table's word, which review
    reads. The conformance rule R1.8
    (`atomos-conformance`'s `settings`, in the `lint` stage) holds the
    keys and the rows to one another, both ways, each GNOME key to the
    pin and each record to the tree.
  - *Amended 2026-12-29* (decision 0412 point 10, block
    ownedspellings): a row may serve the word `refused` instead: a key
    of a GNOME schema that no part of atomos reads, writes or defaults,
    named by its schema and key, its last column the record that refuses
    it (an accepted decision, as above). No app's schema declares such a
    key -- R1.8 finds one that does at the schema's line -- and the rule
    over the owned spellings (C-SPELLINGS-1, CONTRIBUTING §7a rule 19)
    finds every place of the product's code or a crate's data that names
    it. GNOME's two switches of the screen lock are the first two rows
    (decision 0340, R22.61).
  - The rows of Settings are not read by the rule yet (roadmap M22.407,
    which starts after settingsscope): a row there matches a row of
    GNOME Settings' panel over the service that owns it, which no pin of
    GNOME's keys can name. The table holds the Settings' own schema.
  - *Added 2027-01-01* (roadmap M22.617): a person's setting declared
    on atomos-preferences-model's `Person` -- the desktop's, and each
    app's as its port moves its keys there -- is its own row: it names
    what it serves (`Serves`: a word of this list, whose one home is the
    model's `Way`, or the record that allows it) and what admits it
    (`Admission`: the GNOME key it matches, pinned as above, or the
    record), and the rule R1.8 reads both from the declaration's source,
    each finding at its line. `settings.tsv` keeps the schemas' rows
    alone, and a row goes as its key leaves its schema.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §11b; M0.223 | in force | functional.appropriateness | minor | inspection: each change that adds a schema key or a Settings row, by review against CONTRIBUTING §11b (decision 0279 §7) |
- **R1.9 The desktop shell's names** (archreview-r26 point 7). The
  desktop's top bar, overview, dock and switcher are **the desktop
  shell**: its program `atomos-desktop-shell`, its identifier
  `de.ts13.atomos.DesktopShell`, its private protocol
  `atomos_desktop_shell_v1`, its units named from the program. "The
  atomos Shell" is the command shell, fish as atomos adopts it, alone: two
  things, two names (CONTRIBUTING's glossary).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M3.82; M22.262 | in force; not met until M3.82 | maintainability.analysability | minor | inspection: the names, by review; test: scenario |

## 2. Targets and bindings

Debian 13 is what every image is made of, and its versions are the ceiling:

| Library | Debian 13 | Crate | Features |
|---|---|---|---|
| GTK | 4.18.6 | `gtk` = `gtk4` 0.11 | `gnome_48` |
| libadwaita | 1.7.6 | `adw` = `libadwaita` 0.9 | `v1_7`, `gtk_v4_18` |
| GLib, GIO | 2.84.4 | `glib`, `gio` 0.22 | `v2_84` |
| GtkSourceView | 5.16 | `sourceview5` 0.11 | `v5_16` |
| GNU gettext (glibc) | 2.41 | `atomos-textdomain` (atomos's own, decision 0120) | -- |

- **R2.1** Every desktop crate takes these from `[workspace.dependencies]`,
  under the names in the table.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md); M12.7 | in force | maintainability | minor | inspection: each desktop crate's manifest against `[workspace.dependencies]`, by review |
- **R2.2** The feature levels are what makes the `deprecated` lint fire.
  gtk-rs marks a deprecated item `#[cfg_attr(feature = "vN", deprecated)]`,
  and clippy's `-D warnings` turns it into an error. So nothing deprecated
  up to GTK 4.18 and libadwaita 1.7 compiles. Interface definitions are
  held to the same standard by review against the table in §5, and by the
  construct test of each template.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | maintainability.modifiability | minor | analysis: clippy's `deprecated` lint under `-D warnings` at the table's feature levels; test: scenario |
- **R2.3** A libadwaita widget newer than 1.7 does not exist here. Where
  upstream or this rulebook needs one, the kit provides a stand-in in the
  newer widget's shape -- its types, properties, methods, signals and
  enumeration nicks as far as that libadwaita has them, under the kit's
  GType names (§17) -- so that moving to the libadwaita that has it swaps
  one for the other. The stand-in's module documentation lists what the
  newer widget has that it does not. The cases:
  - the shortcuts dialog, libadwaita 1.8's `AdwShortcutsDialog` (§7);
  - the sidebar, libadwaita 1.9's `AdwSidebar`, `AdwSidebarSection`,
    `AdwSidebarItem` and `AdwSidebarMode` (`atomos_desktop_kit::sidebar`,
    drawn of 1.7's `GtkListBox` with `.navigation-sidebar` in its sidebar
    mode and of `AdwPreferencesPage` with boxed lists in its page mode).
    Its departures from 1.9: no dragging onto an item (`setup_drop_target`
    and its signals), no icon given as a paintable, none of libadwaita
    1.10's prefix and suffix widgets; an item is final, where libadwaita's
    may be subclassed (R6.3); page mode builds its groups anew when the
    sections change; and an item that is not `enabled` can be neither
    selected, activated nor focused, even where code asks.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.17 | in force | maintainability.modifiability | minor | test: scenario; inspection: the stand-ins' module documentation, by review |

## 3. The workspace and the crates

*(extends §5 and §5d rules 4 and 7.)*

- **R3.1** An app is two crates:

  | Crate | What it is |
  |---|---|
  | `atomos-<app>-model` | The engine: no GTK, no GLib, no C library lookup of a translation. Its numbers, language, state machines and file formats; its messages as identifiers, filled by `atomos_gettext::filled`. |
  | `atomos-<app>` | The program: `src/main.rs`, its windows, actions and settings. |

  The model depends on no GTK, no GLib and no GIO, and of this project
  only on leaves -- crates that depend on nothing of the desktop's and on
  no GTK, GLib or GIO beneath them. The list is the direction table,
  `ci/dependency-direction.tsv`, every edge with its reason, and
  CONTRIBUTING §5 explains it: `atomos-gettext` and `atomos-matching` for
  every model -- the latter the one way every list and search of the
  desktop matches what is typed and orders names (decision 0205) -- and
  for a model whose
  domain needs it, the leaf of that domain, which §5's table names with
  its reason and this rule does not list again, or, for a helper's
  client, the calls beneath `atomos-syscall` and `atomos-syscall-process`,
  the mounts, and `atomos-confinement`. The program depends on its model, on
  `atomos-gettext`, on `atomos-matching`, on `atomos-desktop-kit` --
  which says its version and shows it in the about dialog -- and on
  `atomos-journal`; the Clocks and the Weather on
  `atomos-places`, whose places they keep by identifier; an app whose
  data a system service holds, on `atomos-varlink` too, over which it asks
  that service (the Weather's forecasts, decision 0206: the system layer
  speaks Varlink); no app
  depends on another app.
  An app that reads what it must not trust -- an archive, an image, a
  document -- reads it in a **helper**, a third crate (decision 0139;
  decision 0114 as amended 2026-12-20): `atomos-<app>-<what it does>`,
  the Archive Manager's `atomos-archive-reader`, or one helper several
  apps ask through its client, the decode helper `atomos-picture-loader`
  that makes Files' thumbnails and decodes the Document Scanner's pages
  (decision 0247). The helper is a program of the image's own,
  under `/usr/libexec/atomos`: a program another program starts, never a
  person or a unit, has that one place -- the picture loader
  (`/usr/libexec/atomos/atomos-picture-loader`, decision 0247) and the
  archive reader (`/usr/libexec/atomos/atomos-archive-reader`) -- as the
  Filesystem Hierarchy Standard has `/usr/libexec`'s, while a program a
  unit starts stays under `/usr/lib/atomos`. It has a library beside its
  `main` that its tests run as their probe: it takes its descriptors,
  confines itself by
  `atomos-confinement`'s layers with its limits and its traced list of
  system calls before it reads a byte, and answers its parent in a
  protocol of fixed, bounded messages. It depends on the app's model,
  whose protocol it answers in, on `atomos-confinement`, on
  `atomos-error`, on `atomos-syscall` for its channel, and on the code it
  reads with, and on nothing of the desktop's else. The model holds the
  protocol and the client -- the helper started through the launcher, its
  deadlines, ending it by `SIGKILL`, and every answer checked again before
  it is believed -- and may depend on `atomos-confinement`,
  `atomos-syscall` and `atomos-syscall-process` for it; the program
  reaches the helper only through its model, and its window tests run the
  helper as their own binary linked under its name.
  The direction table, `ci/dependency-direction.tsv`, says it,
  CONTRIBUTING §5 explains it, and the `deps` stage holds it.
  - *For apps on the library (decision 0393):* the model crate is the
    same, and stays whole (R4.1). Where the program depends on
    `atomos-desktop-kit`, it depends instead on each crate of the library
    whose items it uses -- `atomos-application`, `atomos-components`,
    `atomos-view` and those below them -- as there is no facade crate
    (CONTRIBUTING §5d rule 11); each enters the direction table with the
    block that builds it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5; CONTRIBUTING §3 "What the ban is about, and the one module it does not reach"; [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md), amended 2026-12-22; [0114](../decisions/0114-the-archive-manager-reads-archives-in-rust.md), amended by [0300](../decisions/0300-the-exit-from-debian.md); [0235](../decisions/0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md); [0247](../decisions/0247-the-decode-helper.md); [0205](../decisions/0205-the-central-search-s-names-index.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0206](../decisions/0206-the-weather-app-and-its-forecast-service.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-541; Q-609; Q-629; M12.24; M12.26; M22.112; M22.46; M22.57; M22.179 | in force | security.resistance | critical | analysis: the contract stage's direction table (`ci/dependency-direction.tsv`, atomos-conformance `direction`); test: decision-table, fault-injection, syntax |
- **R3.2** A model crate is a library tested like every atomos library:
  unit, property, oracle and fuzz tests, every line covered (§15). Its
  user-visible text is message identifiers, not translations (§9).
  **It publishes what is used** (roadmap M22.297): an item is `pub` only
  where a crate outside the model -- its program, its helper, another
  crate of the desktop -- a fuzz target or the model's own `tests/` names
  it, where a public item's signature carries it, or where a public item's
  documentation names it as part of its contract (a bound a reader holds,
  a word a record keeps); every other item is `pub(crate)` or private, and
  one that only the crate's unit tests reach is `#[cfg(test)]`. An item
  the model's own code uses and only its `tests/` name besides is part of
  the surface those tests specify -- a bound its readers hold, a message
  it returns, an enumeration of a type's values or their written names, a
  record's accessor, an operation of the engine its upstream's tests name
  -- and stays `pub`. An item no code of the model's reaches but a test is
  dead code (CONTRIBUTING §5c): it goes with its tests, unless its
  documentation names the row that brings its program (the Calculator's
  algebra, M12.58); roadmap M22.432 lists those that remain, each to
  remove or wire. Review holds the rule, with no check of its own (the
  owner, 2026-12-22): the compiler shows what a crate names when its
  items are made `pub(crate)`.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; CONTRIBUTING §7; M12.7; M22.297 | in force | maintainability.testability | minor | analysis: the coverage and fuzz stages over each model crate; inspection: each item's visibility, by review |
- **R3.3** *(CONTRIBUTING §5d rule 4.)* The program is `src/main.rs`. A
  `src/lib.rs` beside it exists only for what its `harness = false` tests
  or a fuzz target must link, and its `//!` says which.
  - *For apps on the library (decision 0393):* the program's whole run is
    its `src/lib.rs`'s one `run`, which its window tests link (R15.2), and
    `src/main.rs` calls it in one line -- rule 4's form for a program
    whose tests link its run. The link shape (one program for every app,
    or one each) is measured at the third port and changes no app's
    source.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M12.7 | in force | maintainability.modularity | minor | inspection: each program crate's `src/lib.rs` and its `//!`, by review |
- **R3.4** *(§5d rule 7.)* What a crate compiles in is in its `data/`, never
  under `src/`:

  ```
  crates/atomos-<app>/
    Cargo.toml
    ATTRIBUTION.md
    data/
      ui/<template>.ui            GtkBuilder XML, one per template
      style.css                   the app's stylesheet
      de.ts13.atomos.<App>.gschema.xml
      de.ts13.atomos.<App>.desktop.in
      de.ts13.atomos.<App>.metainfo.xml.in
      icons/hicolor/scalable/apps/de.ts13.atomos.<App>.svg
      icons/hicolor/symbolic/apps/de.ts13.atomos.<App>-symbolic.svg
      resources/                  the app's own in-window icons and sounds,
                                  their list, and the compiled GResource
                                  (R10.3, decision 0109), where it has any
    po/
      atomos-<app>.pot  LINGUAS  untranslated.tsv  <language>.po ...
    src/
      main.rs  lib.rs?  <module>.rs  <widget>/mod.rs ...
    tests/
      <topic>.rs  fixtures/<topic>/  golden/<id>/
  ```

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; [0109](../decisions/0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md); M12.7 | in force | maintainability.modularity | minor | inspection: each app crate's tree against R3.4's layout, by review |

- **R3.5** A widget type is one module: `src/<widget>/mod.rs` holds the
  public wrapper (`glib::wrapper!`) and its methods, and
  `src/<widget>/imp.rs` the private subclass. Its template is
  `data/ui/<widget>.ui`.
  - *For apps on the library (decision 0393):* a component of an app is
    a function of the state it shows, or a struct with a `view` method,
    in one file, `src/<component>.rs` (a module with submodules
    `src/<component>/mod.rs`, CONTRIBUTING §5d rule 9). There is no
    `imp.rs`, no template and no `data/ui/`: the view is Rust (§5).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M12.7 | in force | maintainability.modularity | minor | inspection: each widget's module, `imp.rs` and template, by review |

## 4. Model, ViewModel and View

*(extends §5 and §14. The coordinator decided on 2026-12-18, after the
owner asked for the most modern architecture, that every app is built
Model-View-ViewModel. Amended by the coordinator on 2026-12-26 for apps on
the library, with the design the owner approved for now (D-20261226-1638;
decision 0393 point 6): the Model stays whole, the ViewModel layer
dissolves, and a view is a plain function of the model's state. The
declarative form is what the most modern architecture is in 2026 --
SwiftUI with Observation, Jetpack Compose -- and atomos already wrote it
by hand over GTK for Settings' pages (decision 0217). R4.1 and R4.6 hold
for both kinds of app; R4.2 to R4.5 are GTK's, each with the library's
part; R4.7 is withdrawn.)*

- **R4.1 Model**: the GTK-free model crate (R3.1). Every decision that
  needs no widget lives there: parsing, evaluating, formatting, undo and
  redo, the state of an editor, file formats. It holds no GObject and
  emits no signal, and every decision is unit-tested without a display.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5; M12.7 | in force | maintainability.testability | minor | analysis: the contract stage's direction table (no GTK or GLib in a model); inspection: no GObject or signal in a model, by review |
- **R4.2 ViewModel**: GObject types (§6) that hold a model value and
  expose it to the view:
  - its state as properties, `#[derive(glib::Properties)]` with
    `#[property(get, set = ...)]`, notified exactly when a value changes
    (`explicit_notify` where the setter compares);
  - its collections as a `gio::ListModel` (a `gio::ListStore` of item
    objects, a `gtk::StringList`), never a `Vec` a widget copies;
  - computed view state (a label's text, whether a button may be
    pressed, the shown mode) as a read-only property the ViewModel
    derives, never computed in a widget;
  - its commands as actions (R4.4).

  A ViewModel holds no widget, and is tested without a window wherever it
  needs none.
  - *For apps on the library (decision 0393):* there is no ViewModel.
    The state the views show is the model's plain Rust types and the
    window's own state, owned by the library's runtime (`atomos-view`),
    beside signals where a part changes on its own (a listing a folder
    monitor updates). What a ViewModel computed -- a row's texts, whether
    a command is available, a verdict -- is a plain function of the model
    crate, unit-tested there (R4.1); a list that changes in place is a
    collection, an order and its items, each item read on its own (R4.3's
    rule 10).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5; M12.7; M22.829, amended 2027-01-01 | in force | maintainability.modularity | minor | test: state-transition; inspection: ViewModels by review |
- **R4.3 View**: GtkBuilder templates (§5), bound declaratively:
  - in the template, `<binding name="...">` with `<lookup>` and, for a
    transform, `<closure>`;
  - in code, where the source is made at run time, `bind_property` with
    `sync_create`, `bidirectional` and `transform_to`/`transform_from`;
  - `gtk::Expression` (`PropertyExpression`, `ClosureExpression`,
    `chain_property`) for list items, drop-downs, sorters and filters;
  - lists through `SignalListItemFactory` or `BuilderListItemFactory` over
    the ViewModel's `ListModel`, sorted and filtered by
    `gtk::SortListModel` and `gtk::FilterListModel`;
  - settings through `gio::Settings::bind` to a ViewModel's or a widget's
    property.
  - *For apps on the library (decision 0393):* a view is a plain Rust
    function of the state, and the runtime keeps its output in a retained
    tree that owns layout, focus, text editing, scrolling and animation.
    These hold, by construction wherever a type can carry them:
    1. **State is plain Rust the runtime owns.** No global with interior
       mutability holds it: the runtime is a value, and each window and
       each test world has its own. A check refuses such a global in an
       app's crates and the library's: the lint stage's rule C-GLOBALS-1
       (CONTRIBUTING §5d rule 54; the block uiglobalscheck, roadmap
       M22.631), over every `thread_local!` and `lazy_static!`, every
       `static mut`, and every `static` whose type holds a `Cell`, a
       `RefCell`, a lock, a `OnceCell` or an atomic, with no list that
       admits one: a runtime's identity is an allocation it, its handlers
       and its nodes hold, and a signal's handle carries a stamp drawn from
       it, not a count of the process. Clippy holds no part of
       it: it reads one configuration, the root's. A value a component
       keeps -- whether a row is expanded, a page's scroll -- is a signal
       its scope owns (`ViewContext::keep`): made once, when the scope is
       first shown, never again for new props; kept with its row wherever
       a keyed list moves it; freed with the scope. Kept values are found
       by their place: a view keeps the same values in the same order on
       every run, and the debug check refuses a run that keeps otherwise
       than its checking run of the same state (`Error::Unkept`). Values
       kept under an `if` come after every other keep, and are freed in a
       run that does not keep them; a conditional keep before another
       keep is found by no check -- once the condition turns, the later
       keep takes its place: the earlier value where the type and the
       restorable word match, else it and every keep after it start anew
       from their initialisers -- so review catches it. A handler the
       component makes (`ViewContext::handler`, `ViewContext::handler_for`)
       writes the values it keeps, over the signals alone, never the app's
       state, whose type the component does not know. A handle kept past it
       reads and writes nothing: it is refused (`Error::Freed`), as one of
       another runtime is (`Error::ForeignSignal`), never a panic and never
       another signal's value. A value that outlives the component is the
       app's, and the component is given a binding of it (rule 3). A
       component declares which kept values are restorable
       (`ViewContext::keep_restorable`); the runtime keeps those by the
       scope's path and gives them back to the scope shown there again, and
       the session store writes them (roadmap M22.529).
    2. **A scope reaches state only through the runtime**: its function
       is a non-capturing `fn`; a view of the state's
       `cx.select(|state| value)` (on its `StateContext`) and any scope's
       `cx.select_from(signal, |value| part)` record a value
       (`PartialEq`) and the scope runs again only when that value
       changes, `cx.read(signal)` depends on a whole signal, and no read is
       untracked (a debug build runs every skipped scope again and asserts
       the same output). A component's `ViewContext` reads signals,
       bindings, collections and its props alone.
    3. **A handler gets `&mut` of the state it was declared on**, and the
       runtime's context for its effects. Writes are batched into one
       flush a turn of the loop, parents before children. A read of a
       signal, an item of a collection or the state while a view or an
       effect runs records that computation as its reader, taken anew on
       each run and dropped with its scope; a write wakes exactly its
       readers, each once, and the flush runs them where it runs views. An
       effect -- one a view declares and keeps, or a one-off one a handler
       leaves -- runs after the views; what it writes wakes its readers
       again within the flush, round after round, and a cycle still waking
       after 100 rounds is refused naming the effect (`Error::Cycle`),
       never a hang and never a repair. A control that shows and changes
       one value takes a `Binding<T>`, the one binding: made from a signal
       -- the app's, a model's, or a value a component keeps -- never from
       a closure, read as a tracked read, written with a refusal where its
       lock says so, with the reason a person is shown (`Error::Locked`),
       and compared by its signal; with no binding given, the component
       keeps the value itself (`ViewContext::binding`). A set from outside
       runs no handler: it never comes back as the person's input. A component
       takes its handlers typed by what their events carry alone
       (`Handler<P>`), never a closure over a state: the app's view makes
       each from its typed closure at its own call site
       (`StateContext::handler`), kept at its place in the view across its
       runs and holding the newest closure, and the runtime takes in only
       the handlers its own views made, refusing another's where its node
       is shown (roadmap M22.779). A component makes its own handlers over
       the signals alone -- what it keeps, the bindings and collections it
       is given -- and never over a state (`ViewContext::handler`, through
       a `SignalContext`), kept and taken in alike. A handler made in a
       list follows its row: made for the row's key
       (`StateContext::handler_for`, `ViewContext::handler_for`), it runs
       its own row's newest closure wherever the row moves, and once a run
       makes none for that key, or the row is removed, it runs nothing --
       so it may be kept aside, as a dialog keeps an action to run later
       (roadmap M22.829). One made with `StateContext::handler` belongs to
       its place in the view and holds whatever that place's newest run
       gave.
    4. **Elements and state are `!Send`**: no worker can hold or drop
       them (R12.5).
    5. **Work and timers are handles kept in state; dropping one cancels
       it** (R12.3). A handle a component keeps is a kept value (rule 1),
       dropped, and so cancelled, when its scope is removed; work that must
       outlive the window goes through the app's operations (roadmap
       M22.529, the block uiappoperations).
    6. **A scope is `scope(props, fn)`**, its props compared by a derived
       `PartialEq`; a collection is never in the props: a list's view
       reads the collection's order and gives each row the key of the item
       it reads (rule 10). An unchanged scope is skipped with its whole
       subtree. `scope` makes a
       component's, its `fn` taking a `ViewContext`; a view of the state's
       is made by `cx.scope(props, fn)` on a `StateContext`, its `fn`
       taking one, and the window's root by `Runtime::mount(props, fn)`.
    7. **Identity is positional within a scope and keyed in a list**, and
       the list's API takes the key in its signature.
    8. **An element is one concrete type**, its children type-erased, so
       that a screen compiles as ordinary Rust and an error names one
       line. It names no app's state, nor does a node or a component's
       context (`ViewContext`): a component is one function, compiled
       once in its own crate and tested without an app, and only a view
       of the window's state reads it, through a context of its type
       (`StateContext`). What a component shows and changes reaches it as
       signals, bindings and collections, each typed by its value alone,
       and what it keeps is its scope's (rule 1).
    9. **The difference writes only changed properties** into the
       retained tree, each tagged with what it invalidates -- paint,
       layout or structure.
    10. **Lists are virtualised and keyed**, over a collection: an order
        of its items' keys and the items, each read on its own, so a write
        of one item runs only the rows that read it; a row's selection
        is a property of the row's container, never a prop of its
        content.
    11. **Views never run per frame**: scrolling, a caret, a spinner and
        the one motion's transitions are properties the runtime or the
        compositor animates (§20).
    12. **There is one clock, and it is a parameter**: every timer,
        animation and frame goes through it, and the test world moves it
        (§15).
    13. **What R4.5 calls a call becomes a value**: a dialog is an
        element the view shows or does not, a popover at a row is anchored
        to its key, initial focus and selection are properties of the
        element that has them. Only a one-off act -- move the focus now,
        scroll to this key -- is a call of the context, from a handler.
        Whether a dialog is shown, a navigation stack's pages, an
        expander's state are values of one form (`ViewContext::binding`):
        with no binding given, the component keeps it (rule 1); given one,
        the app holds it, restores it, sets it from outside and sees it in
        a test.

    There is no markup, no language of its own, no build script and no
    procedural macro (CONTRIBUTING §5d rule 46); `row![]` and `column![]`
    are `macro_rules!` over arrays. No message enum is required. The views
    are driven by fine-grained signals, whose bindings write the property
    they feed: weighed against scopes over selected values by counted work
    per input on two throw-away forms before any port, signals were taken
    (0393 point 6, amended 2026-12-30). They are the one surface every app
    writes: the runtime holds signals, kept values, the one binding,
    collections and their tracking since roadmap M22.829; the block that
    builds memos and the bindings that write the retained nodes on them
    (roadmap M22.500) removes the scope surface for authors and restates
    rules 2 and 6 for signals; rules 1, 3 to 5 and 7 to 13 hold for them.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5; M12.7; M22.829, amended 2027-01-01 | in force | maintainability.modularity | minor | inspection: templates and bindings, by review |
- **R4.4 Commands are actions** *(extends §6b)*. A button or a menu item
  names its `action-name` (and `action-target`) in its template; a key is
  the action's accelerator (§7); whether a command is available is the
  action's enabled state (undo, redo). No `clicked` handler calls the
  model.
  - *For apps on the library (decision 0393):* a command is a typed
    action of the app's (`atomos-application`), never a string. The
    element that offers it declares the action, whether it is available
    -- a value the view selected (undo, redo) -- and its handler, which
    gets the state by `&mut` (R4.3's rule 3); a menu item names the
    action, and a key is the action's (§7).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; M12.7 | in force | maintainability.modularity | minor | test: scenario; inspection: no `clicked` handler calls the model, by review |
- **R4.5** A mirror function, code that copies ViewModel state into a
  widget when a property notifies, exists only where no binding can
  express it, one per widget, and carries a `//` comment saying why. The
  reasons accepted, each one the Calculator still needs:
  - the text of a `GtkTextBuffer` or a GtkSourceView buffer together with
    its cursor, selection and tags, which no property carries;
  - an accessible property or state (`update_property`,
    `update_state`: a key's label, `Pressed`, `Invalid`), which GTK keeps
    outside the GObject properties;
  - a call rather than a value: `announce()` (§11), `grab_focus()`,
    scrolling a carousel or a list to an item, building a panel when it is
    first shown (R16.2);
  - one style class among several a widget keeps (`css-classes` is the
    whole list);
  - a write that depends on where a change came from (a mode the command
    line chose is not saved, §8);
  - a value written per window from a source that notifies nobody, such as
    numbers each window formats its own way.

  A handler that is not a mirror is a line or two that calls a method
  returning `Result` (§13).
  - *For apps on the library (decision 0393):* there is no mirror
    function, as there is no ViewModel to copy from. Its cases become:
    - an editable text with its cursor, selection and marks is the
      library's editable text (`atomos-editing`), set by the view and
      observed through its change;
    - a control's state (pressed, checked, invalid) is a property the
      view declares;
    - a call becomes a value (R4.3's rule 13): focus and scrolling to an
      item are a call of the context from a handler, or a property the
      state drives; a panel is built when first shown by construction, as
      a view that is not shown is never run (R16.2); an announcement is
      withdrawn (R11.3);
    - one style among several is a typed variant of `atomos-style`;
    - a write that depends on where a change came from stays in the
      handler, which knows it;
    - a value per window from a source that notifies nobody becomes
      state the window's scope selects.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5; M12.7 | in force | maintainability.analysability | minor | inspection: each mirror function and its `//` reason, by review |
- **R4.6** A model's work is bounded: in time, by a cancel flag the
  program pulls when the person moves on, and by a deadline where the
  caller has one (a search, a test, a file read at start); in memory, by
  limits on input, digits and intermediate sizes; and in depth, by a
  recursion limit. A model never spawns a thread; the ViewModel runs it on
  one (§12).

  - *For apps on the library (decision 0393):* there is no ViewModel to
    run it: a handler hands the model's work to a worker as owned work
    whose value comes back to the state (`cx.compute`, R12.1).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; [0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md), amended by [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md); M12.7 | in force | performance.resource-utilisation | major | test: boundary, property |
- **R4.7 Not Relm4** -- *withdrawn 2026-12-26 by the coordinator, its
  reasons lapsed with GTK* (decision 0393 point 6). It read: "Relm4's
  Elm-style message loop is not GNOME's idiom: it puts a layer of its own
  between GTK and the app, hides properties and templates behind its
  macros, and makes every port a rewrite rather than a line-by-line
  reading of upstream's Vala, whose classes are already GObjects with
  properties, templates and actions. GTK Inspector, GNOME's documentation
  and upstream's own code all speak MVVM's terms." On the library there
  are no GObject properties or templates to hide, and a port is a rewrite
  of its views in any case. Relm4 is still not used: it is built on GTK,
  and R4.3's model needs neither its message loop nor its macros.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | superseded by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | maintainability | minor | inspection: the workspace's dependencies, by review |

## 5. Interface definitions

*(extends §3 and §5d rule 7.)*

*For apps on the library (decision 0393):* this section is GTK's. An app on
the library has no interface definition and no `data/ui/`: its views are
Rust (R4.3), so a misspelt property or a value of the wrong type is the
compiler's error, and R5.6's test has nothing to build. There is no markup,
no view language and no procedural macro (CONTRIBUTING §5d rule 46): R5.1's
reason against Blueprint -- a compiler of its own run on the build machine
-- holds against any such language. R5.4 holds as amended for
decision 0459: a translatable message keeps upstream's exact text, context
and comments, and is named in code by its typed identifier (§9; the
catalogues' format is PO, decision 0459, which answered 0393's F4 *(amended
2026-12-31; before, F4 was open with the owner)*). R5.5's table is GTK's
and libadwaita's; the library keeps nothing deprecated, as before 1.0 a
changed interface is changed at every caller in the same block
(decision 0082).

- **R5.1 GtkBuilder XML, not Blueprint** *(extends §3)*. Blueprint's own documentation
  calls it experimental, and every path to it runs its Python compiler on
  the build machine, the gtk4 crate's `blueprint` feature at macro
  expansion included. That is an external command on a build path (§3).
  An upstream `.blp` is converted once with `blueprint-compiler compile` as
  a developer's step. The XML is what is reviewed, tested and committed.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §3; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | reproducibility | minor | inspection: no `.blp` file and no `blueprint` feature in the tree, by review |
- **R5.2** *(extends §3)* A template is embedded with
  `#[template(file = "../../data/ui/<name>.ui")]` in
  `src/<widget>/imp.rs` (R3.5): the path is `include_bytes!`'s underneath,
  relative to the file that names it, and so tracked by cargo. Templates
  are not in a GResource, and there is no build script (decision 0104);
  the one GResource an app may have holds its own icons and sounds, compiled
  as a developer's step (R10.3, decision 0109).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §3; CONTRIBUTING §5d; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; [0109](../decisions/0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md); M12.7 | in force | reproducibility | minor | inspection: each template's `#[template(file = ...)]` and no build script, by review |
- **R5.3** Every interface of an app opens
  `<interface domain="atomos-<app>">`, so that GtkBuilder translates it in
  the app's own domain, whatever another crate in the process binds.
  - The kit's templates (`atomos-desktop-kit/data/ui/`) name no domain and
    hold no translatable string: the kit has no domain of its own and is
    shown in every app's. A kit widget sets its texts -- a tooltip, an
    accessible name, a button's label -- in code, in the domain of the app
    whose window it is in (`translation::in_app_of`, which finds the
    program through the window's application, `program::of`), and in
    English while it is in no app's window. The kit's messages are in
    every app's template and catalogues (`translation::MESSAGES`, R9.3,
    R9.4).
  - A window made of a template roots its widgets while the template is
    built, before its `application` is set, so a kit widget that looked for
    its app only as it is rooted would find none. Each watches its window's
    `application` and, when it is set, says its texts again and binds the
    app's operations again (the kit's `application::Watch`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.17 | in force | localisation | major | test: scenario; analysis: the test kit's `translations` reading each interface's domain |
- **R5.4** A translatable string keeps upstream's exact text, context and
  comments, so that upstream's translations apply (§9), but where decision
  0459 changes a message on purpose: Camera's `{date}` messages written
  with `%s` (point 1), a plural message that said "one or several" without
  its count split into two messages and "About a year ago" a message of its
  own (point 3), Weather's compass sentences one complete message per point
  (point 4). Camera's `{date}` messages keep their translations, carried
  by the build's messages step (points 1 and 8); the new messages -- the split
  plural messages, "About a year ago" and the compass sentences -- are
  untranslated until translated, in R9.5's order (point 8) *(amended
  2026-12-31)*.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0105](../decisions/0105-the-message-catalogues-are-ours.md), amended 2026-12-31; M12.1; [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md) points 1, 3, 4 and 8 | in force | localisation | major | test: partition |
- **R5.5 Nothing deprecated**, as of GTK 4.18 and libadwaita 1.7:

  | Deprecated | Use |
  |---|---|
  | `GtkDialog`, `GtkMessageDialog` | `adw::Dialog`, `adw::AlertDialog` |
  | `GtkFileChooser*` | `gtk::FileDialog` |
  | `GtkColorChooser*`, `GtkFontChooser*` | `gtk::ColorDialog`, `gtk::FontDialog` and their buttons |
  | `GtkComboBox`, `GtkComboBoxText` | `gtk::DropDown`, `adw::ComboRow` |
  | `GtkTreeView` and its models, `GtkIconView`, `GtkCellRenderer*` | `gtk::ListView`, `ColumnView`, `GridView` over `gio::ListModel` |
  | `GtkEntryCompletion` | a popover with a `ListView`; GtkSourceView's completion |
  | `GtkInfoBar`, `GtkStatusbar` | `adw::Banner`, `adw::Toast` |
  | `GtkShortcutsWindow`, `GtkShortcutLabel`, `set_help_overlay` | the kit's shortcuts dialog (§7) |
  | `GtkStyleContext`, `gtk_render_*` | CSS classes; `Widget::color()` |
  | `gtk_show_uri` | `gtk::UriLauncher` |
  | `Widget::show`, `hide`; `allocated_width`, `height` | `set_visible`; `width()`, `height()` |
  | `CssProvider::load_from_data` | `load_from_string` |
  | `AdwAboutWindow`, `AdwMessageDialog`, `AdwPreferencesWindow` | `adw::AboutDialog` (the kit's), `adw::AlertDialog`, `adw::PreferencesDialog` |
  | `AdwLeaflet`, `AdwFlap`, `AdwSqueezer`, `AdwViewSwitcherTitle` | `adw::NavigationSplitView`, `OverlaySplitView`, `adw::Breakpoint`, `adw::ViewSwitcher` |

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.14 | in force | maintainability.modifiability | minor | analysis: clippy's `deprecated` lint at the table's feature levels; inspection: interface definitions against R5.5's table, by review |

- **R5.6** Every template is constructed by a test (§15), so a template that
  names a missing property, signal or child fails a test.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; CONTRIBUTING §7; M12.7 | in force | maintainability.testability | minor | test: scenario |

## 6. GObject types

*For apps on the library (decision 0393):* this section is GTK's. An app
on the library has no GObject type, and so no subclass, no `imp` struct,
no `glib::wrapper!`, no `#[weak]` closure and no gtk-rs macro: a component
is a function or a struct with a `view` method (R3.5), and a handler gets
the state by `&mut` (R4.3's rule 3), so no reference cycle needs a weak
end. Media an app plays, records or converts is handled in its confined
media worker, never in the app (R22.18). R6.3's three replacements by
composition hold as Rust does them: one final type per role, a trait and
an enum over the types, a typed field.

- **R6.1** A GObject type is subclassed only where GTK or GStreamer must
  see one: a template's class, a custom widget, an item of a
  `gio::ListModel`, a GStreamer element an app needs that GStreamer's
  installed plugins lack (the Camera's `atomoscameradmadrm`, decision 0223
  amended 2026-12-22), registered in the app's process alone, never as a
  plugin of the system. All other state is plain Rust. *Amended
  2026-12-22 (block camerapath; accepted by the coordinator on its
  review):* GStreamer's elements joined the list because an element is a
  GObject type GStreamer itself instantiates and negotiates with -- no
  plain-Rust state can stand in a pipeline -- and Debian 13's
  `gtk4paintablesink` 0.13.5 imports a camera's DMA-BUF only under caps no
  installed element writes for it. Registered in-process, the element
  reaches no other program and needs no plugin path in the sandbox.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended by [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md); M22.167; CONTRIBUTING §6 | in force | maintainability | minor | inspection: each GObject subclass and its reason, by review |
- **R6.2** The idioms:
  - an `imp` struct with `#[glib::object_subclass]`;
  - `glib::wrapper!` with its complete `@extends` and `@implements` lists;
  - `#[derive(gtk::CompositeTemplate)]` with `TemplateChild` fields;
  - `#[derive(glib::Properties)]` with `#[glib::derived_properties]`;
  - signals in a `LazyLock<Vec<Signal>>`.

  A custom type a template names is registered with `ensure_type()` in the
  `class_init` of the template that uses it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | maintainability.analysability | minor | inspection: by review |
- **R6.3** *(extends §3)* `#![forbid(unsafe_code)]` holds in every desktop crate
  but §3's boundary crates (`atomos-graphics`, `atomos-textdomain`,
  `atomos-multiprecision`, `atomos-giac`, and `atomos-media-codec`
  (since 2026-12-26, decision 0399), each with
  `deny`, and one module that lifts it), and gtk-rs's macros compile under it. Three things need `unsafe` and are
  therefore not done; composition takes their place:

  | Needs `unsafe` | Instead |
  |---|---|
  | A Rust base class other types subclass | one final type per role, a shared child object, or a Rust trait |
  | A GObject interface of our own | a Rust trait and an enum over the types |
  | `set_data`, `data`, `steal_data` | a typed field of the `imp` struct |

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §3; CONTRIBUTING §15; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; [0113](../decisions/0113-the-graphics-exception-crate.md), amended 2026-12-22; [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md); [0131](../decisions/0131-multiprecision-adopted-from-rug.md), amended by [0300](../decisions/0300-the-exit-from-debian.md); [0204](../decisions/0204-giac-through-caseval-in-a-helper-process.md); M22.1; M12.56 | in force | security.integrity | major | analysis: the `unsafe` stage's rule of §3 (atomos-conformance `unsafety`: every crate root forbids `unsafe_code`, the boundary crates deny it with one `raw` module that lifts it) |

- **R6.4** A closure that outlives its scope holds a widget by `#[weak]`.
  One that returns a value says what it returns where the upgrade fails,
  with `#[upgrade_or]`, `#[upgrade_or_else]` or `#[upgrade_or_default]`.
  `#[upgrade_or_panic]` is a panic outside a test and is never written.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; M12.7 | in force | reliability.faultlessness | major | inspection: each closure's `#[weak]` and its upgrade's fallback, by review (no check holds `#[upgrade_or_panic]` out) |
- **R6.5 gtk-rs macros are an allow-list** (desktop-quality US-16). Their
  expansions carry `unsafe` that `#![forbid(unsafe_code)]` lets through as
  another crate's, so only the macros `ci/gtk-macros.tsv` names are
  written, each by its path (`glib::clone!`, never an imported `clone!`).
  A new one is a decision: a line there with its reason. The `unsafe`
  stage holds every source to the list (`atomos-conformance`'s rule R6.5); the
  expansions' `unsafe` is counted again at each gtk-rs upgrade.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.1; CONTRIBUTING §10 | in force | security.integrity | major | analysis: the `unsafe` stage's rule R6.5 (atomos-conformance `gtk`, `ci/gtk-macros.tsv`) |
- **R6.6 A property whose setter tells its change names that setter**
  *(extends §6)*. A property flagged `explicit_notify` is told by its
  setter alone -- GObject sends no `notify` for it -- and the setter
  `glib::Properties` derives for a bare `set` tells nothing. Such a
  property is written `set = Self::set_<name>`, a setter of the type's own
  that notifies where the value changes; a property GObject may tell on
  every set is written without the flag. The desktop test kit's
  `properties` check holds it on every app's live objects, as part of
  `conformance`: each such property of an atomos type is changed and set
  back, the window drawing a frame after each step, and each step must be
  told where it changes the value and not where it does not, with nothing
  GLib or GTK warns of. It sets any value of the property's kind within
  its declared range, so a property declares the range its meaning has
  (`minimum`, `maximum`), and a setter takes every value of it. A value is
  made of every kind `glib::Properties` gives a Rust scalar; an object or
  boxed property, and an object the window's widgets and list models do
  not reach, are left to their type's tests. The
  Document Scanner's pages were written `set, explicit_notify`: a page
  turned was never told to its view, which kept its upright width, and
  its reference pictures held that stale layout (block scannerload,
  2026-12-23; measurement 0226).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; M0.254; [0226](../measurements/0226-the-document-scanner-s-pictures-under-load.md) | in force | functional.correctness | major | test: state-transition, boundary |

## 7. Actions and keys

*(extends §6b.)*

- **R7.1** `atomos_desktop_kit::program::application` makes an app's
  `adw::Application` -- the kit's own subclass of it, `AtomosKitApplication`,
  which carries the `Program`, the app's settings and its operations
  (R23.5) -- and its start-up: `Program::run` binds the app's messages and
  runs it, the option `--version` says the program's one line (decision
  0068), and the settings are opened as it is launched, before anything
  of the app's own, with the one error path R13.3 names; every start the
  app serves -- `program::connect_activate`, `connect_open`,
  `connect_command_line` and `connect_local_options` -- is handed them.
  An app writes none of this again. The application has
  `app.quit`, `app.about`, `app.shortcuts`, `app.commands` (R7.5) and
  `app.help`, `app.preferences` where the app has preferences (§23), and
  their keys, the rows of `shortcuts::common` that name an action: those
  the GNOME HIG gives them -- `Ctrl+Q`, `Ctrl+?`, `F1`, `Ctrl+,`, and
  `Ctrl+W` for the program's close action -- and `Shift+Ctrl+P` for the
  command search, which the HIG's list gives to Print Preview, pending
  the owner's word (R7.5). The kit sets them after the app's own table,
  so that no table takes one away. A terminal's keys are written
  otherwise (`Keyboard::Terminal`; the coordinator's decision of
  2026-12-21 on the Console's review, told to the owner in the morning
  list): every key a program in the terminal reads is the program's --
  `Ctrl` with a letter a control character, `Ctrl+W` the shell's word
  erase, `Ctrl+Q` its flow control, `F1` a program's help (`mc`, `htop`)
  -- so quitting and closing take `Shift` as well, `Shift+Ctrl+Q` and
  `Shift+Ctrl+W`, as GNOME Console's and GNOME Terminal's do, and Help
  opens with `Ctrl+F1` (the owner's decision of 2026-12-22 on the
  Console's F1, option B), which leaves `F1` to the program and takes
  from it only `Ctrl+F1`, which few programs read, as the primary menu's
  item does (R23.11). `Ctrl+?` and `Ctrl+,` are no control
  character and keep their keys. An app never defines these
  again, with one exception: where upstream asks before it closes several
  windows (GNOME Calculator's "Close All?"), the app replaces `app.quit`'s
  handler, keeps its key, and quits through `program::quit` once the
  question is answered -- one way of quitting.
  - `Ctrl+W` closes the current tab, and the window with its last tab
    (the HIG's "current tab or window"). `Program::close` names the action
    it activates: `program::CLOSE_WINDOW`, GTK's `window.close`, in an app
    without tabs; a tabbed app's own action, which closes the selected tab
    and the window with its last. GTK's `window.close` is also the title
    bar's close button, so a tabbed app never redefines it, and needs no
    exception.
  - `app.quit` closes every window through its close request, so that a
    window saves what it keeps and may ask first, and the app ends where
    none is left shown. A window that refuses to close keeps it running.
    Work still running once no window is left is cancelled, and the app
    ends when the last of it has ended: closing a window lets work that
    writes run on, quitting does not (R23.5).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; [0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md), amended by [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md); M12.14 | in force | interaction.operability | major | test: scenario, state-transition |
- **R7.2** An action of a window or a widget is installed on its class:
  `install_action`, `install_action_async`, `install_property_action`. An
  `app.*` action beyond the kit's is a `gio::ActionEntry`. Action names are
  kebab-case.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; M12.7 | in force | maintainability.analysability | minor | inspection: by review |
- **R7.3** An app's keys are one table of the kit's
  `shortcuts::Shortcut`: action, keys (the desktop's one key type,
  `atomos_desktop_vocabulary::key::Key`, without a toolkit), where they act, the section and
  the title the shortcuts dialog shows, the last two
  `atomos_gettext::Message`s, the one message type of the desktop, each
  row made by `Shortcut::action` (an accelerator of the application, which
  the kit sets), `Shortcut::bound` (an action a widget's class binds where
  it has the focus, as the Text Editor's page and editing view do) or
  `Shortcut::focused` (a key GTK or the window handles itself); the dialog
  shows the application's keys of the first, and the others as written.
  The kit's `shortcuts::common` rows -- the
  shortcuts, the manual, the main menu, the preferences, closing and
  quitting, in the kit's words, one wording per action -- come first; the
  app's own table, `Program::keys`, follows them and holds only its own
  rows, its general ones in the kit's section `SECTION_GENERAL`.
  A key stands for one action, and an action has one row and one name
  (amended 2026-12-28: the Clocks' four rows of `win.new` and the Text
  Editor's two of Ctrl+F broke it); a key a window gives a meaning by
  what has the focus (Space plays the focused row, or pauses the
  recording) is a row without an action, handled by the window, in as
  many sections as the dialog lists it under. The keys are set from it, and the
  dialog is built from it. A test holds every key the app sets to the
  dialog, and every key to the HIG: a standard key keeps its standard
  meaning, and a key the system reserves (`Alt+Tab`, `Alt+F4`, `Super`) is
  never taken.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; M12.14 | in force | interaction.operability | major | test: decision-table |
- **R7.4** The shortcuts dialog is the kit's (`shortcuts::dialog`):
  `adw::Dialog`, a `PreferencesGroup` per section, a row per shortcut, and
  the keys GTK names in the user's language. An item names its action, and
  the dialog shows the keys the application has at the time, not a copy.
  It has `AdwShortcutsDialog`'s shape, so the move to libadwaita 1.8 swaps
  one for the other.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | interaction.user-assistance | major | test: scenario |
- **R7.5 The command search** (the owner, 2026-12-24 14:34,
  D-20261224-1434-8: every function of an app is found by search; KDE's
  `KCommandBar`, the search of a Mac's Help menu). `Shift+Ctrl+P` in every
  app, of either keyboard -- the command palette's key of Visual Studio
  Code, Sublime Text and Windows Terminal, and with `Shift` no key a
  program in a terminal reads -- runs the kit's `app.commands`
  (`atomos_desktop_kit::commands`), which every app has and whose row is
  one of the kit's common rows (`shortcuts::common`, R7.3). The HIG's list gives the key to Print Preview, which
  no app of atomos offers as a command (the Text Editor's preview is its
  print dialog's); whether the key stands against R7.3's "a standard key
  keeps its standard meaning" is pending the owner's word (question
  cs-1). It is written once, `commands::KEY`, which the common row names,
  so that another answer is one line.
  - A window's commands are read from what it already offers, never from
    a list of the app's own: every item of the menus of its header bars
    (the primary menu with its standard group and the actions on the file
    shown, R23.2; a view's options, R23.4), by the menu's words without
    the access key, at the menu's name -- its button's tooltip -- or its
    submenu's, and none the menu hides while its action is disabled
    (`hidden-when="action-disabled"`) while it is; then every row of the
    key table that names an action, by its title, under its section; then
    every button of its header bars that runs an action, by the words it
    shows or else its tooltip (R11.1). Each action and target once, by the
    first words found: a button's tooltip may say why it cannot run. A row's own menu
    is no command of the window, nor a key without an action (R7.3): what
    it does depends on the focus.
  - It is a popover on the widget that had the focus, hanging from the
    middle of the window at the bottom of its header bar: an entry and the
    list. Each row names its command's action, so GTK finds it from there
    as it finds the key's -- a document's own group as well as the
    window's and the application's -- and draws the row insensitive where
    the action is disabled or not found, live while the search is open.
  - Typing matches every word fuzzily in the titles (`atomos_matching`,
    decision 0205), the best first, the matched parts in bold; nothing
    typed lists every command in the window's order. The focus stays in
    the entry: Up and Down choose among the commands that can run, Enter
    runs the one chosen, a click the one clicked, Escape or `Shift+Ctrl+P`
    again closes; where nothing is found the search says "No Results
    Found". The command chosen, and nothing found, is announced (R11.3).
  - A command runs after the popover has closed and the focus is back where
    it was, activated from there as its key would be.
  - The same commands are found from the shell's search, those of the app
    in front alone (R21.6; decision 0262 as amended on 2026-12-26): what
    the app answers is `atomos_shell_model::commands`'s, ranked by the
    one ranking of the app's own search
    (`atomos_matching::Pattern::fuzzy_ranked`), a command that cannot run
    never listed, `LaunchSearch` opening this search with the words typed.
    Served by the UI library's application layer for every app; until it
    stands no app declares it (the owner, 2026-12-26 12:11: no new GTK or
    GIO code).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; M22.410 | in force | interaction.operability | major | test: scenario, partition, property |

## 8. Settings

*(extends §6 and §5d rule 32.)*

*For apps on the library (decision 0393, point 11):* an app's settings
live in the desktop's settings store (D-20261225-0931), read and written
by the library (`atomos-application`) without GLib; what R8.1 to R8.4 ask
of them stands -- the app's own keys, each described, written when the
person changes it and opened without an abort -- in the store's terms,
which the block that brings the store to apps writes here. A window's
size and state is no setting there at all: the compositor keeps it
(R23.13).

- **R8.1** The schema id is the app id. Its path is the id with slashes:
  `/de/ts13/atomos/<App>/`. It declares `gettext-domain="atomos-<app>"`.
  Every key has a summary and a description. An enumeration is a schema
  `<enum>`, mirrored by a `#[derive(glib::Enum)]` type whose nicks a test
  holds to the schema's.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; CONTRIBUTING §5d; M0.195; M12.7 | in force | maintainability.analysability | minor | test: partition; analysis: `glib-compile-schemas --strict` over the fixture |
- **R8.2** Settings are opened through `atomos_desktop_kit::settings::open`,
  never `gio::Settings::new`, which aborts the process where the schema is
  not installed. A missing schema is an error the app says.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; M12.7 | in force | reliability.fault-tolerance | major | test: fault-injection |
- **R8.3** A setting is written when the user changes it: no `delay()` and
  no `apply()` at shutdown, which lose every change on a crash. A value that
  came from the command line is not saved as the next default.
  - A window's size and maximised state are no setting of the app's: the
    compositor keeps them (R23.13).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; M12.14 | in force | reliability.recoverability | major | test: scenario |
- **R8.4** *(extends §5d rule 32)* Tests open settings from a compiled fixture,
  `tests/fixtures/settings/gschemas.compiled`, which the harness names
  through `GSETTINGS_SCHEMA_DIR`, in GLib's memory backend:
  - An oracle test compiles the schema with `glib-compile-schemas
    --strict` and holds the committed file to the result as its golden
    (§5d rule 32): `atomos_desktop_testkit::compiled::schemas`, which
    `ATOMOS_BLESS=1` makes write the file where it differs. No script
    beside the fixture makes it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M12.7 | in force | maintainability.testability | minor | test: differential |
- **R8.5 A setting bound to a window ends with it.** What binds a
  window's state to a setting ends with the window: a setting changed
  after its window ended reaches nothing of that window. The library's
  settings store holds it for every app, and each app that binds one has
  a test that changes the setting after its window closed.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); M22.528 | in force; not met until M22.528 | reliability.faultlessness | major | test: state-transition, fault-injection |

## 9. Translations

- **R9.1** *(extends §6)* An app's messages are in its own domain,
  `atomos-<app>`, looked up by `atomos_desktop_kit::translation`: `text`,
  `plural`, `in_context`. These are GLib's `g_dgettext`, `g_dngettext` and
  `g_dpgettext2` with the domain named, over the C library's catalogues.
  No crate calls `textdomain()`: GLib's lookup stops translating a domain
  that is the default one and has no catalogue.
  - GTK sets the locale in `gtk_init`. Nothing calls `setlocale`, which is
    unsafe while threads run.
  - The domain is bound once, before the window is made, with
    `translation::bind(domain, Path::new(program::LOCALE_DIRECTORY))`.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md) | in force | localisation | major | test: scenario |
- **R9.2** *(extends §6)* One placeholder syntax and one filler; a
  translated piece is a value only in a standalone slot *(amended
  2026-12-31, decision 0459 points 1, 4, 5 and 8)*. A placeholder is
  `printf`'s, as upstream's are: `%s`, `%d`, `%1$s` where a translation
  reorders them, and a width the `0` flag pads with zeros (`%02u`, GNOME
  System Monitor's durations). It is filled after the lookup by
  `atomos_gettext::filled`, the one filler of the desktop, in the model as
  in the program. A catalogue holds no other placeholder -- no `{name}`,
  no MessageFormat 2 or Fluent syntax -- and a translation that lacks a
  placeholder of its message's English text or adds one, a `{...}`
  among them, fails the build. A translated sentence is never put together
  from translated pieces: a translated piece is a value of a message only
  in a slot the message declares standalone -- an item of a list, a value
  after a label or in apposition -- and its translator's note says so; a
  choice among a closed set that a sentence governs (a compass point after
  "from the") is one complete message per member; a list is joined by the
  one list writer with CLDR's list patterns; and a number, quantity, date
  or time enters a message as a value its one writer wrote in the person's
  region, no catalogue holding a date or time pattern as a message.
  - Upstream's messages keep their placeholders, so that their
    translations apply; a message new in the port uses the same form,
    which every translator of GNOME knows.
  - A message comment tells translators what each placeholder stands for.
  - `filled` works in one pass and never reads a value for placeholders,
    so text a person typed cannot become one.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; M12.7; [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md) points 1, 4, 5 and 8 | in force; not met until M22.821 | localisation | major | test: property, syntax, partition |
- **R9.3** *(extends §6)* Every message the code can show is a constant of
  one module, a model's message identifier from its listing function
  (R3.2), or the kit's (`translation::MESSAGES`). Nothing is extracted by
  parsing source.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; M12.7 | in force | localisation | minor | test: partition; inspection: by review |
- **R9.4** *(extends §7 and §5d rule 32)* `po/atomos-<app>.pot` is the
  template.
  - A test makes it, with the test kit's `translations` (one reader of
    each source and one set of checks for every app), from:
    - the interface definitions' `translatable="yes"` strings, with
      context and comments;
    - the code's, the model's and the kit's messages;
    - the desktop entry, metainfo and schema strings.
  - It holds the template to the committed file, blessed with
    `ATOMOS_BLESS=1`. It is a golden outside `tests/golden/`: the template
    sits beside the catalogues made from it, where every translator's tool
    looks for it.
  - Each `po/<language>.po` holds exactly the template's messages,
    translations taken from upstream's catalogue by context and identifier,
    its plural forms laid on the table by category (the build's messages
    step, decision 0459 point 2) *(amended 2026-12-31)*.
  - The catalogues are read and written by `atomos-gettext` (decision 0105).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; CONTRIBUTING §5d; [0105](../decisions/0105-the-message-catalogues-are-ours.md), amended 2026-12-31; M12.7; [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md) point 2 | in force; not met until M22.820 | localisation | major | test: differential |
- **R9.5 Always fully translated** *(extends §1 and §7)*. The catalogues
  are the one kind of file whose text is not English (§1).
  - The desktop speaks one list of languages, kept once:
    `atomos_gettext::languages`, the owner's 25 (D-20261227-2016)
    -- English, the source, and 24 with a
    catalogue each. Every app ships every one: its `po/LINGUAS`, written by
    the test kit's blessing from the list (R9.4), names exactly the 24 in
    the list's order, and its `po/` holds a catalogue of each and of no
    other language *(amended 2026-12-30, block desktoplanguages; before, each
    app shipped those of upstream's catalogues that translated every
    message)*. A language joins or leaves the list for every app at once,
    by the owner's word. The `lint` stage holds every app's list and
    catalogues to the list (atomos-conformance's rule of R9.5), each list
    read by the one reader of the format,
    `atomos_gettext::languages::listed`.
  - A test fails a language that leaves any message untranslated or
    fuzzy, except those listed in `po/untranslated.tsv`. That list is a
    working state, never a shipped exemption *(amended 2026-12-25, block
    translations; the owner's decision of 2026-12-18)*: it may hold a
    message new in the port, the app's own or the kit's, only between the
    commit that adds it and the next release, each row with its context
    and the release it is translated by. atomos-ci's release refuses to
    sign a commit whose lists hold a row while the app's `LINGUAS` names a
    language (`release::held`), naming each list, its messages and the
    languages. A block that adds a message translates it in every shipped
    language, or names the release it is translated by.
  - A message new in the port is translated, in this order, from the
    upstream app's own catalogue (its main branch, at a recorded commit);
    from another GNOME catalogue that has the identical context and
    identifier, where it uses the words in the same sense (not a condition's
    name for a heading, a unit's category for a reading); and by atomos, following the language team's terms and
    conventions -- one term for one thing within an app, access keys unique
    within their menu, the plural forms of the table's row for the
    language, the placeholders kept -- each checked by an independent
    back-translation.
    Each such translation carries a translator's comment (`# `) naming
    where it came from. atomos's own translations are made with a language
    model and no native speaker has reviewed them: their comment says so,
    and so does the manual's page of the desktop.
  - Every shipped catalogue's plural rule (`Plural-Forms`) is the table's
    row for its language (decision 0459 point 2): one form per CLDR
    category, as the table orders them -- in the order GNOME's team of the
    language writes its forms, the categories gettext has no form for
    after them (`many` of decimals for cs, sk and lt, `other` of decimals
    for pl and uk, `many` of millions for es, fr, it, pt and pt_BR) -- and
    each plural translation gives every form. The table holds CLDR's
    categories exactly, no rule finer or coarser: for every whole number to
    10^6 and every sample of CLDR's `plurals.xml` (CLDR 48, in the
    desktop's test kit as released) the form is that of the number's
    category; CLDR has a rule for every language of the desktop's, and a
    catalogue of one it has none for is a finding. The C library reads the
    rule as written while a GTK program reads the catalogue (else it takes
    the Germanic rule, two forms and `n != 1`, in every language). A
    catalogue whose rule does not read all the same has its counted
    messages said in English by the kit, never in the Germanic rule's
    forms, and the journal says so once for the catalogue, at warning.
    *(Amended 2026-12-31, decision 0459; before, a team's own rule was
    accepted where CLDR's integer samples agreed with it: a rule finer than
    CLDR's, as a form for 1 alone, or with fewer forms, as the millions
    folded into `other`.)*
  - In English and in every shipped language, each item of a menu an app
    shows -- a menu of its interface definitions, a primary menu with the
    kit's standard group, and the items the app adds to one in code --
    whose original has an access key has one, and no two of a menu the
    same, as GTK matches them. An item an app adds to a menu GTK builds, as
    a text view's context menu, has no access key: GTK's catalogues give
    GTK's own items theirs, and no catalogue of the app's can keep clear of
    them. An app's translations test declares the items it adds in code
    to a menu of its interface definitions (`Template::items`) and to a
    menu GTK builds (`Template::gtk_menu`). A menu an app builds wholly in
    code -- the greeter's power menu, the System Monitor's column menu --
    gives its items no access key; the check does not see one.
  - Upstream's identifiers are reused wherever their text fits.
  - A message the kit adds is new in every app at once: the same change
    translates it in every language of every app, or lists it in the
    `untranslated.tsv` of each app whose catalogues do not, until the next
    release; else that app's translations test fails.
  - A commit that takes a language out of the list, and so out of every
    `LINGUAS`, names it in a `Languages-Dropped` trailer for each app, and
    the commit stage fails one that does not (CONTRIBUTING §9).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §1; CONTRIBUTING §7; CONTRIBUTING §9; [0105](../decisions/0105-the-message-catalogues-are-ours.md), amended 2026-12-31; [0459](../decisions/0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md) points 2 and 8; D-20261227-2016 | in force; not met until M22.820 | localisation | major | test: partition; analysis: the `lint` stage's rule of R9.5 and the commit stage's `Languages-Dropped` trailer (atomos-conformance `desktop`, `commits`) |
- **R9.6** *(extends §7)* The harness runs its tests in a messages locale of its own,
  `qaa` (ISO 639-2 reserves it for local use; the C library translates
  nothing in `C.UTF-8`).
  - A test shows an app in a language by compiling that language's
    catalogue with `atomos_desktop_testkit::translations::compiled` and
    binding the domain to it.
  - It binds the domain back afterwards.
  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22 | in force | maintainability.testability | minor | test: scenario |
- **R9.7 Every language drawn** *(extends §1 and §7; the owner,
  2026-12-26 17:02, D-20261226-1702).* Every character of every catalogue
  that ships is drawn with a face of the image, never as a box, by every
  program that draws text: the desktop and the kiosk lay the faces of every
  script the catalogues and the web need, and colour emoji, wherever a
  screen shows a person's text, each a pinned release of its project.
  - The order of the faces by language is written once, as fontconfig
    reads it, and every program reads it: the interface's face first for
    what it holds, wherever a program asks for it or for `sans-serif`, and
    the monospace face wherever monospace is asked for; Han in the forms of the
    text's region; a language one face draws whole -- Urdu, Pashto,
    Sindhi -- in that face; emoji in colour where the text asks for them.
  - The desktop's QEMU test holds it on the booted image, each check with
    its breaker: every catalogue's characters had by a face, each
    language's faces in their order, and a page of every script drawn by
    Chromium in the session.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §1; CONTRIBUTING §7 | in force | localisation | major | test: scenario |
- **R9.8 Pseudo-locale** *(extends §7; decision 0259, roadmap M0.141)*.
  Every app's main window is drawn in a pseudo-locale that lengthens, whose
  catalogue `atomos_gettext::Pseudolocale` makes from the app's template --
  the industry's practice, its tag Android's:
  - `en-XA`: every letter accented, every message put between `U+27E6`
    and `U+27E7` and padded to at least 1.4 times its length, so that a
    window meets a language longer than English before a translator does.
  - What a program reads in a message is kept as written: `printf`'s
    placeholders (R9.2) and the time formats' conversions of the same
    form with their modifiers (`%OB`, `%Ey`), Pango's markup and its
    character references; an access key's underscore stays before its
    letter.
  - The test kit's `pseudolocale::violations` makes the window again in
    it, through what the app's window tests make it with, and says: a
    label ellipsized, or drawn past a widget that clips it -- GTK gives a
    label the room its text needs and clips what does not fit -- ; a
    message of the template shown in English -- looked up in another
    domain, by another identifier or context, or not at all.
  - It is part of the one conformance call (§23); an app that is no
    `Program` of the kit -- the greeter, the polkit agent -- calls it from
    its window tests itself, with its domain. What an app draws itself
    -- a drawing area, a snapshot of its own -- and what GTK and libadwaita
    write in their own domains are not read; nor is a text in no template,
    which a value (a name, a number, a person's file) and a literal never
    marked for translation both are, and no check tells apart yet (roadmap
    M0.427). Only the main window as it first opens is drawn; its other
    views and its dialogs are roadmap M0.432.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), amended 2026-12-23 | in force | localisation | major | test: scenario |

- **R9.9** *(extends §5d rule 55)* A quantity a person reads -- a size, a
  rate, a share, a temperature, a frequency, a resolution, a count of
  items -- is written by `atomos-quantity-notation`'s kind of it through
  `atomos_desktop_kit::numbers::notation()`, never by GLib's
  `g_format_size` (refused by clippy's `disallowed-methods`) nor by a
  `printf` pattern of the app's own: memory binary ("32 GiB"), what is
  stored or sent decimal ("512 GB"), a network's rate in bits; the
  locale's radix and digit groups; the percent pattern, the pattern of a
  number with its unit and the units' symbols from that crate's own
  domain, which the kit binds beside the app's and whose catalogues are
  laid beside the app's. An app's own pattern that writes a share in a
  sentence ("%1$s (%2$s) of %3$s") takes the share written whole, with
  the language's own percent pattern (`Share::written`), never a `%%` of
  its own. A value not known is the em dash (`NOT_KNOWN`), a
  measured nought is nought.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d rule 55; roadmap M22.628 | in force | localisation | major | test: partition, property |

- **R9.10 One text type, one domain type.** A model's message is the one
  `Text` of `atomos-gettext`, and its translation domain the one
  `translation::Domain` there: no model keeps a copy of either, nor a
  lookup helper of its own for its domain.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M0.194 | in force; not met until M0.194 | maintainability.reusability | minor | inspection: each model's messages, by review; analysis: the lint stage's rule of helpers written once |

## 10. Stylesheets and icons

*(extends §5d rule 7.)*

- **R10.1** An app's stylesheet is `data/style.css`, given to the kit as
  `Program::stylesheet` with `include_str!`. The kit puts its own
  stylesheet and the app's on every open display, above libadwaita's and
  below the user's.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | interaction.user-engagement | minor | inspection: by review; test: scenario |
- **R10.2** Adwaita's style classes come first: `boxed-list`, `card`,
  `title-1` to `title-4`, `dim-label`, `error`, `success`, `warning`,
  `accent`, `flat`, `pill`, `suggested-action`, `destructive-action`,
  `numeric`, `monospace`. A class of the app's own is kebab-case and named
  for what it styles.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M12.7 | in force | interaction.user-engagement | minor | inspection: by review |
- **R10.3** Icons come from the Adwaita icon theme, which libadwaita requires
  anyway. The app's own icons are its two app icons, installed by the image
  as `de.ts13.atomos.<App>.svg` and `-symbolic.svg`. An icon of its own
  inside the window, where Adwaita has none, and a sound of its own are in
  the app's one GResource *(decision 0109)*: listed in `data/resources/`,
  compiled once by `glib-compile-resources` as a developer's step, committed,
  embedded with `include_bytes!`, registered with `gio::resources_register`
  and `IconTheme::add_resource_path`, and held to the compiler's output by an
  oracle test, as R8.4's fixture is.


  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; [0109](../decisions/0109-an-app-s-own-icons-and-sounds-are-a-compiled-gresource.md); M12.7 | in force | interaction.user-engagement | minor | test: differential |

## 11. Names, roles and the keyboard

*(extends §7: what a window test asserts.)*

*(Amended 2026-12-26: accessibility is not wanted -- R1.5 is withdrawn,
and with it R11.3's announcement and R11.6 (the owner, D-20261226-1638;
decision 0393 point 2). What this section keeps is no accessibility
feature: every control's name, role and state, by which tests find it
and read it, and the keyboard. On GTK the name is GTK's accessible name,
read by the test kit; on the library it is the semantic tree's, which
never leaves the app's process.)*

- **R11.1** Every control has a name -- the words that say what it is:
  the text on it or beside it, or, for a control without words, words
  given to it -- by which tests find it:
  - its visible text;
  - the label of the row that holds it, through `LabelledBy`;
  - or, for an icon-only control, an accessible `Label` property, in
    the interface definition's `<accessibility>` element or by
    `update_property`. A tooltip alone does not name it.
  - The part of a composite control the focus is on -- a `GtkMenuButton`'s
    toggle, a `GtkColorDialogButton`'s button -- which GTK 4.18 leaves
    unnamed: it is labelled by its control, which is named, through the
    kit's module `atomos_desktop_kit::accessible` (`name_toggle`,
    `name_colour_button`) and no code of the app's own; the kit names
    every primary menu button's toggle itself as a window of the app is
    realized, and one added later is named by `name_toggle`. Only a part
    that shows text of its own, whose control has no accessible label, is
    named by that text.
  - The menu buttons libadwaita 1.7 holds, which the interface definition
    cannot reach, are named by the kit too: an `AdwSplitButton`'s arrow,
    which libadwaita gives a tooltip and no name, by `name_split_button`
    -- by the split button's `dropdown-tooltip`, the arrow's one text in
    the template, called again after the app changes it -- and its toggle
    by the arrow; an `AdwTabOverview`'s primary menu button, which has no
    words at all and is shown where an app gives the overview a menu, and
    its toggle by the window's primary menu button, whose menu it opens, as
    the window is realized.
  - A key hint goes into the `Description` property, not into the name.
  - *For apps on the library (decision 0393):* a control cannot be built
    without its name. Every interactive component's constructor takes
    its label, or for a control without words the name as an argument of
    its own (`button(label)`, `icon_button(icon, name)`); a row's control
    is named by the row it is built in; a composite component names its
    parts itself. A name is a typed message of the app's (§9) or a value
    of its model (a file's name), never a literal string in its code, and
    a tooltip is no name. A key hint is the element's
    description, not its name.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M22.125 | in force | interaction | major | test: scenario |
- **R11.2** A custom widget sets its role in `class_init`, keeps its states
  current (`Checked`, `Expanded`, `Invalid`), is focusable, is activated by
  Enter and Space, and shows a focus ring.

  - *For apps on the library (decision 0393):* a component's role is its
    type's, and its states (checked, expanded, pressed, invalid) and
    value are properties the view declares, read into the semantic tree
    (`atomos-semantics`) when a test asks, so they cannot go stale. Every
    interactive component of `atomos-components` is focusable, activated
    by Enter and Space, and draws its focus ring; an element an app draws
    itself and makes interactive -- a graph a person scrubs -- declares
    its role, name and states as a component does, and keeps the same
    three.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | interaction | major | test: scenario, state-transition |
- **R11.3** An error is never shown by colour alone: the text says what
  failed, and the control's invalid state is set (GTK's `Invalid`, the
  semantic tree's `invalid` on the library), which tests read. *Amended
  2026-12-26* (the owner, D-20261226-1638; decision 0393 point 2): its
  first sentence is withdrawn -- "A result that appears where the focus is
  not is announced with `announce` (GTK 4.14), politely." -- as it served
  a screen reader alone. No app adds an announcement; those GTK apps make
  today leave with their port.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; M12.7 | in force | interaction.user-error-protection | major | test: scenario; inspection: errors shown by text and `Invalid`, by review |
- **R11.4** Everything is reachable by keyboard: rows of lists and popovers,
  completion, panels of toggles.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; M12.7 | in force | interaction.operability | major | test: scenario |
- **R11.5** Tests, through `atomos_desktop_testkit::accessibility`:
  - `unnamed(&window)` is empty for every window and dialog: it finds a
    control without a name, and a composite control's part its control
    does not label;
  - `tree(&window)` is held to a golden for each;
  - the keyboard path is walked with `child_focus`.

  - *For apps on the library (decision 0393):* through the test world
    (R15.2):
    - an element is found by its role and its name, exactly one or the
      query fails and says what it found (`window.find(Role::Button,
      &messages::EQUALS)`); a list's row is found by the identity of the
      model item it shows, never by its position, and there is no test
      id of its own;
    - every window's and dialog's semantic tree is held to a text golden,
      one element a line -- its role, its name, its states and its value,
      nested by indentation -- which holds no class of the toolkit's, so
      that the renderer, the faces and the machine change nothing in it;
    - the keyboard path is walked through the library's focus: Tab
      reaches every actionable element once, in the window's reading
      order, and Shift+Tab walks it back.

    A component of the library cannot be built without its name
    (R11.1), and an element an app draws itself and makes interactive
    (R11.2) is held by the conformance properties every app's views run
    in the test world (roadmap M22.521): the semantic tree holds no
    actionable element without a name.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M22.125 | in force | interaction | major | test: scenario |
- **R11.6 Contrast** -- *withdrawn 2026-12-26 for every app* (the owner,
  D-20261226-1638; decision 0393 point 2: no high-contrast style, no
  text-size setting, no test of contrast or of enlarged text). It read:
  "Text and controls use Adwaita's named colours and classes (§10), which
  meet the HIG's contrast. Every window has a reference picture in the
  high-contrast style (`ADW_DEBUG_HIGH_CONTRAST=1`) and one in the dark
  style (`ADW_DEBUG_COLOR_SCHEME=prefer-dark`), and a window test sets
  GTK's text scaling to 1.5 and asserts nothing is cut off or overlaps."
  The dark style is the look, not accessibility: its reference picture is
  R15.3's now. Colours stay the named ones (§10; `atomos-style` on the
  library). No app adds a high-contrast picture or a text-scale test;
  those of GTK apps leave with their port.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; Q-644; [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), amended 2026-12-23 | superseded by [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | interaction | major | test: scenario |

## 12. Async work and threads

*(extends §14.)*

- **R12.1** *(extends §14.)* A desktop crate runs async code on GLib's main
  context, and on nothing else:
  - `glib::spawn_future_local` for what waits;
  - GIO's `_future` calls for files and D-Bus;
  - `gio::spawn_blocking` for what computes.

  There is no tokio and no executor of our own.
  - *For apps on the library (decision 0393):* the executor is the
    library's own, on `atomos-event-loop` (decision 0149), and the app's
    code runs on nothing else. An app has one thread for its views, and
    every descriptor it waits on -- Wayland, D-Bus, Varlink, timers -- is
    in that loop's one epoll. What waits is a task of the library's local
    executor; what computes leaves as owned work for the library's
    workers and comes back as a value to the state
    (`cx.compute(work, on_done)`). There is no GLib, no tokio and no
    executor of an app's own. The test world drives the same executor,
    in an order drawn from the test's seed (R15.2).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22 | in force | concurrency | minor | analysis: `deny.toml`'s ban of `tokio` in the `deps` stage; inspection: no executor of our own, by review |
- **R12.2** A `gio::spawn_blocking` result is matched three ways: the
  value, the error, and the panic, which becomes an error. It is never
  unwrapped.
  - *For apps on the library (decision 0393):* the value and the error
    work hands back reach its handler (`cx.compute`'s `Result`), never
    lost. A worker's panic is never caught to be shown: a release build
    aborts at it, the one crash path -- the crash handler's
    `process-crashed` entry, the unit's restart, the crash-loop banner --,
    and an app keeps what a person typed by saving as it goes (the
    coordinator's ruling Q9 of coretech-r7, 2026-12-27; R16); a build that
    unwinds panics the loop's thread with it (`atomos_view::time`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22 | in force | reliability.fault-tolerance | major | inspection: each `spawn_blocking` result matched three ways, by review |
- **R12.3** Every task is cancelled when what it serves goes away: on a new
  input, on Clear, on the window's close -- but for work that writes, which
  serves the person's files rather than the window and runs to its end as
  an operation of the app (R23.5). It is cancelled through the
  model's cancel flag, a `gio::Cancellable` or `JoinHandle::abort`. A task
  holds widgets by `#[weak]`.
  - *For apps on the library (decision 0393):* by construction. A task
    or a timer is a handle kept in the state it serves, and dropping the
    handle cancels it, through the model's cancel flag where the model
    computes: a new input replaces the handle, Clear drops it, and a
    window's close drops the window's state and with it all its work.
    Work that writes is an operation of the app (R23.5, decision 0140),
    which outlives the window.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; [0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md), amended by [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md) | in force | integrity | critical | test: state-transition, fault-injection |
- **R12.4** No synchronous file, D-Bus or network call is made on the main
  thread. Nothing but the settings is read before the first frame; an
  app's own files are read after it. *Amended 2026-12-25* (roadmap
  M22.386, [measurement 0347](../measurements/0347-gstreamer-s-start-first-in-main.md)):
  one named case reads a file before it, GStreamer's plugin registry. A
  program that uses GStreamer starts it first in its `main`, before its
  application and its second thread (`atomos_gstreamer::start`): GLib
  writes its one table of value transformations without a lock, and
  GStreamer started on a worker beside GTK wrote it from two threads and
  corrupted the heap ([measurement 0345](../measurements/0345-the-camera-s-two-memory-faults.md)).
  The start costs the first frame 5 to 6 ms with the registry cached and
  3 to 19 ms with the page cache cold, within the 20 and 150 ms the case
  was allowed; where GStreamer rebuilds its registry, 0.29 to 0.34 s
  more (0347), until the image brings the registry built (roadmap
  M22.363).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; M12.7 | in force | performance.time-behaviour | major | inspection: no synchronous file, D-Bus or network call on the main thread, by review |
- **R12.5** *(added 2026-12-22, after Files' search aborted as its window
  closed.)* A worker thread holds no GObject of the app's, strong or weak.
  What it finds reaches the main thread as data, through the kit's
  `worker`: `worker::run` hands each message to the main thread in order,
  and `worker::run_for` does so for an object it holds only weakly,
  upgraded on the main thread for each message, and cancels the work once
  the object is gone (R12.3). The reason: an object an app makes of its
  own is the main thread's, and its last reference dropped on a worker
  runs its `dispose` there, which GLib's thread guard aborts. A
  `glib::SendWeakRef` in a worker is such a reference, as its clone
  upgrades it for a moment. Clippy refuses the type (`clippy.toml`'s
  `disallowed-types`), and one test of the kit names it under an
  `expect`, so that the ban can neither name a type gone nor stop firing
  unnoticed. What goes through `worker` is messages; state shared as
  `Send` data that the main thread reads when it chooses -- a cancel flag,
  a progress counter a timer polls, as the Archive Manager's `Control` --
  holds no object and stays as it is. A worker's panic is said to the
  journal by `worker` with its message, and answered as an error (R12.2).
  - *For apps on the library (decision 0393):* by construction. Elements
    and the state the runtime owns are `!Send`, so the compiler refuses a
    worker that holds or drops either: work leaves as an owned closure
    over plain data and returns a value (R12.1), its progress too, as
    values sent back; a cancel flag shared as `Send` data stays as it is.
    Clippy's ban of `glib::SendWeakRef` is GTK's and goes with the last
    GTK program.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M0.196 | in force | concurrency | major | analysis: clippy's `disallowed-types` refusing `glib::SendWeakRef`, named once under `expect` by the kit's test; test: scenario |
- **R12.6** *(added 2026-12-26, after the Text Editor took 4.5 s, and up
  to 38 s on a loaded machine, to read 10 MiB into a page that a document
  without one reads in 0.12 s: measurement 0418.)* A read into a text a
  view shows -- whatever reads it: GtkSourceView's loader, GIO's reads and
  conversions -- writes into a text no view shows, and the text is moved
  into the shown one once the read has ended, in steps between which the
  window is drawn and answers; until then the view shows what it held
  before, and the read's progress. A read that fails or is cancelled
  leaves the view's text as it was, and a person's edit while a read runs
  is stopped, its end replacing the text. The read's steps and the move's
  are dispatched after the frames and before any view's background
  layout: at a priority between `GDK_PRIORITY_REDRAW` and
  `GTK_TEXT_VIEW_PRIORITY_VALIDATE`. Written into the view as it came in,
  at `G_PRIORITY_LOW`, every 8 KiB step of GtkSourceView's loader waited
  until the view had laid out all that was read before it; before the
  frames a step would hold them, and at the default priority the person's
  input as well.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §14; M12.7 | in force | performance.time-behaviour | major | test: scenario, boundary |
- **R12.7** *(added 2027-01-01, after the Text Editor held its reads to a
  file's size alone -- standard input and a location of no size against
  no bound, a gzip unpacked past any -- and gave a line of any length to
  one paragraph of its view, which measurement 0202 found to cost about
  170 bytes and half a microsecond a keystroke a character: a one-line
  file of 10 MB would ask 1.7 GB: codequality-r21-1.)* A text whose
  longest line is longer than the app's line bound -- one constant of its
  model, its figure and why stated beside it -- opens read-only, its lines
  wrapped for display at that bound, and the page says so with the
  longest line's length; its bytes are kept and saved as read, never as
  wrapped. What a read hands a document is counted as it is read, against
  one bound, whatever the source: a file, standard input or a location
  whose file system tells no size.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.130; [0202](../measurements/0202-the-text-editor-s-large-file-thresholds.md); [0614](../measurements/0614-the-text-editor-s-line-bound.md) | in force | performance.resource-utilisation | major | test: boundary, property, fault-injection |

## 13. Errors

*(extends §6 and §5d rule 39.)*

- **R13.1** Every fallible operation returns `Result<_, Error>` with a
  `thiserror` enum. A handler calls one method that returns it, and the
  error is handled at one boundary per window.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; CONTRIBUTING §5d; M12.7 | in force | maintainability.analysability | minor | inspection: by review |
- **R13.2** At that boundary the error goes to the journal as an entry of a
  message of the journal's catalogue, said whole:
  `atomos_journal::say(priority, &MESSAGE, atomos_error::said(&error))`
  (§5d rules 27 and 39) -- the app's own message for its own kind of
  failure (`atomos_journal::message::<app>`), or the one every app says
  alike (`atomos_journal::message::desktop`: its translations, resources,
  settings, search provider). It is shown to the person as the HIG says:
  - a toast for a failed action they took;
  - a banner for a state that lasts;
  - an alert for a decision they must make.

  The person reads a translated message that says what failed and what to
  do, never an error's debug form.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6; CONTRIBUTING §5d; M12.7 | in force | interaction.user-assistance | major | test: scenario; inspection: messages by review |
- **R13.3** *(extends §6b)* A program says what it says on its command line through
  `gio::ApplicationCommandLine::print_literal` and `printerr_literal` where
  a command line is handed to its primary process, and through the kit's
  `program::print_literal` and `printerr_literal` in the launching process
  before the application registers (`handle-local-options`), where no
  command line object exists yet. The kit's own start-up says the version
  and a schema that is not installed there, for every app, one way. It
  exits with 0 for success and 1 for an error.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §6b; M12.7 | in force | compatibility.interoperability | major | test: scenario, partition |

- **R13.4** *(extends §5d rule 27; decision 0256)* Every program on GTK
  makes the kit's writer of GLib's messages the first statement of its
  `main`:

  ```rust
  atomos_desktop_kit::journal::library::install(atomos_journal::Process);
  ```

  What GTK, libadwaita, GIO and GLib say is then an entry of the program's
  journal, with its priority, its library's place and its domain, held to
  its share like every line of the program's own. A program on GTK is a
  crate whose own `[dependencies]` name `gtk` or `adw`, with a binary's
  root of Cargo's (`src/main.rs`, `src/bin/`); a crate that names GTK
  only for its tests is none. The `lint` stage holds it
  (atomos-conformance's rule of R13.4).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M12.7 | in force | maintainability.analysability | major | analysis: the lint stage's repository rule R13.4 |

## 14. D-Bus

- **R14.1** A desktop process runs a GLib main loop and speaks D-Bus through
  GDBus: gio's `register_object` builder with a `DBusMethodCall` enum and
  `#[derive(glib::Variant)]` arguments for what it serves, `DBusProxy` or
  `call_future` for what it asks.
  - The introspection XML is a `const`.
  - A test parses it and holds each method to its enum variant.
  - Errors are `glib::ErrorDomain` enums.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0041](../decisions/0041-libdbus.md), amended 2026-12-21; [0150](../decisions/0150-atomos-dbus.md), amended by [0228](../decisions/0228-the-d-bus-broker-s-core.md); Q-552; M22.1 | in force | compatibility.interoperability | major | test: syntax |
- **R14.2 In force: decision 0041 as amended by decision 0150.** 0041
  gave atomos's D-Bus to `dbus` over Debian's libdbus, synchronous, for
  the keyring. Its reason was that atomos's daemons have no main loop. A
  desktop process has GLib's, and GDBus is part of GLib; a second D-Bus
  library in the same process would be a second connection and a second
  dispatcher.

  The amendment ([decision 0150](../decisions/0150-atomos-dbus.md)):
  - **GDBus for every process that runs a GLib main loop**: every desktop
    crate;
  - **`atomos-dbus` for every other atomos process**, the keyring first;
    the codec is the one the bus broker reads every message with;
  - **zbus nowhere**.

  The one client of a service -- systemd's manager's,
  `atomos-systemd-client` -- writes and reads its message's body in a
  GLib process too, and GDBus carries it: [decision 0150](../decisions/0150-atomos-dbus.md),
  amended 2026-12-23. No other use of `atomos-dbus` is a GLib
  process's.

  The owner accepted GDBus for GLib processes on 2026-12-18 (the
  desktop-quality research, §1.3 row 9); the D-Bus broker design put
  atomos's own client in libdbus's place for the rest (its section 7).

  *For apps on the library* ([decision 0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
  point 11, which amends 0041 and 0150): an app runs no GLib main loop
  and speaks D-Bus through `atomos-dbus`, dispatched without blocking on
  the app's one loop (R12.1); the library serves
  `org.freedesktop.Application` itself. GDBus stays in apps on GTK until
  their port, and inside foreign GLib programs.
  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0041](../decisions/0041-libdbus.md), amended 2026-12-21; [0150](../decisions/0150-atomos-dbus.md), amended by [0228](../decisions/0228-the-d-bus-broker-s-core.md); [0215](../decisions/0215-the-settings-daemon-without-glib.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-552; Q-590; M22.1 | in force | maintainability.modularity | minor | analysis: `deny.toml`'s ban of `zbus` in the `deps` stage; inspection: by review |

- **R14.3 An app's action on files** ([decision 0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md)).
  An app offers an action on files by its desktop entry alone:
  `Implements=de.ts13.atomos.FileAction1` and the group of that name with
  `Name`, `Action`, `MimeType`, `Count`, an optional themed `Icon` and,
  where it writes the files, `Changes=true` -- nothing else, no command line, one action an app. The
  action is an application action of the app's that takes the files' URIs
  (`as`), run by `ActivateAction`; the entry says `DBusActivatable=true`.
  A declaration that does not read is refused whole and said to the
  journal. Each provider's window tests hold its entry to what Files reads
  and runs (`atomos_shell_interface::file_actions::violations`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md), amended 2026-12-24; [0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md), amended by [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md); M22.154 | in force | security.integrity | major | test: decision-table, syntax |

## 15. Tests

*(extends §7 and §5d rules 31 to 33.)*

Every test kind that applies is written (CONTRIBUTING §7, the owner's
"all test kinds, always").

- **R15.1 Model crates.**
  - Unit tests.
  - Property tests: no input panics or escapes the budget, a value written
    is read back the same, an editor operation keeps the cursor in the text.
  - Upstream's own tests, ported as data: fixture tables under
    `tests/fixtures/<topic>/`, a row each, with the upstream line it came
    from. A row whose expectation differs from upstream's says why.
  - An oracle test against Debian's build of the upstream program
    (`#[ignore = "an oracle: needs <program>, and the mechanism stage runs
    it"]`).
  - A fuzz target for every parser and state machine.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; CONTRIBUTING §5d; M12.7 | in force | maintainability.testability | minor | analysis: the coverage, fuzz and contract stages; inspection: fixture rows and their upstream lines, by review |
- **R15.2 Window tests** *(extends §7 and §5d rule 33; decision 0104).*
  - They run in a `harness = false` target whose `main` hands its tests to
    `atomos_desktop_testkit::harness::Harness`, with `.data(<the crate's
    data/>)`, whose icons the about dialog shows.
  - The tests' process sees the system's data -- themes, the MIME
    database, schemas -- and none of the programs the machine has
    installed, so that no test starts a browser of the machine's; a test
    names the handler it launches in data of its own.
  - The harness starts a headless Weston and a private bus, starts the
    target again on them with the environment written whole, and runs the
    tests on the thread GTK was started on.
  - The private bus activates no service: no portal, file system daemon or
    settings service of the machine's runs beside a test, and a name
    nobody owns is refused at once. What an app asks of the session's
    services -- the session manager's inhibitions, notifications -- a test
    answers with the test kit's fakes (`session::Services`) and reads back.
    A run, passed or failed, leaves
    nothing behind: the display reaps its programs and takes its runtime
    directory away whole, and fails the run where it could not. Only a
    harness killed by a signal leaves its directory.
  - An oracle or a measurement is `Test::ignored(name, reason, body)`, the
    reason in rule 33's words. The `contract` stage reads it from the call
    as it reads `#[ignore = "..."]`.
  - *For apps on the library (decision 0393, point 10):* window tests are
    plain `#[test]` functions in the test world (`atomos-view-testkit`):
    the app's windows run in the test's own process on the library's test
    platform, with no display server, no Weston, no bus and no re-executed
    child, and every test makes its own world, so tests run in parallel as
    any others do.
    - Time is a virtual clock that moves only when the test moves it:
      `run_ready()` runs what can run now, `settle()` runs the world until
      nothing is queued, dirty, asked for, running or due, moving time
      only through motion already running, and `advance(duration)` moves
      the clock and delivers what falls due. `settle()` fails, naming the
      element and its place in the source, where it cannot end -- an
      animation without an end, a frame asked at every frame. Work that
      waits on the world outside the test is awaited on its event within
      its bound (CONTRIBUTING §5d rules 35 and 44), never by a pause.
    - Work the app spawns runs when the test lets it, in an order drawn
      from the test's seed; a failing seed is printed and replayed. A
      piece of work counts as unfinished and a subscription (a directory
      watched, a setting listened to) does not, so a window that listens
      for ever still settles.
    - Input is given as a person gives it -- pointer, touch, keys, dead
      keys and compose sequences -- through the path the session's input
      takes, and each action first checks that its element can take it:
      shown, enabled, not covered, not moving.
    - What an app asks of the session's services is answered by
      in-process fakes that record it, and read back; nothing of the
      machine's is reached (CONTRIBUTING §7, "A test never reaches the
      services of the machine it runs on").
    - An oracle or a measurement is `#[ignore = "..."]` in rule 33's
      words, as every other test's.
    - Counts are budgets, exact in the test world and each a count gate
      of decision 0279 §4: frames asked and timers armed at rest, elements
      laid out and runs shaped for an input, the damaged area; wall-clock
      times stay claims on the test laptop (R20.2, R22.9).
    - The library against the real compositor, over a real Wayland socket
      -- popups and grabs, focus, keys and text input, drag and drop, the
      clipboard, fractional scale, a client that is slow or dies -- is
      tested in the compositor's tests.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; CONTRIBUTING §5d; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | maintainability.testability | minor | analysis: the contract stage reading `Test::ignored` reasons (atomos-conformance `testing::gates`); test: scenario |
- **R15.3 What a window test covers**, for every window and dialog:
  - it is constructed;
  - it keeps §23: the test kit's `conformance::violations` on the main
    window is empty -- its menu, keys, breakpoints, manual page, long
    work's indicator, path bar, smallest size and sidebars there, and its
    drawing in the pseudo-locale (R9.8) -- every main view and mode fits
    and has a reference picture at 360×294, and the test kit's
    `conformance::every_language` holds the main views at 360×294 in every
    language the app ships;
  - its actions are activated and the model's state asserted;
  - its keys are pressed;
  - its reference picture is compared, and a window's in the dark style
    too, by `ADW_DEBUG_COLOR_SCHEME=prefer-dark` (amended 2026-12-26: the
    dark picture moved here from R11.6, withdrawn);
  - its tree of names and roles is held to a golden and `unnamed` is empty
    (R11.5);
  - it is shown in at least one language other than English, with a
    reference picture.

  A program's command line is tested through the built binary
  (`env!("CARGO_BIN_EXE_<name>")`).
  - *For apps on the library (decision 0393):* the same list, in the test
    world (R15.2): a window's dark picture drawn in the style the world
    is given; the semantic tree's golden (R11.5) in place of GTK's tree
    and `unnamed`; §23's checks where the library cannot make the
    wrong thing at all -- the standard menu, the keys, the path bar, long
    work's indicator, the manual's link and the motion are its
    components, which an app cannot leave out or build otherwise -- and
    on the semantic tree for the rest (breakpoints, the smallest size).
    A language other than English is given to the world, and an element
    is found by its message, so one test runs unchanged in every
    language.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.14 | in force | maintainability.testability | minor | analysis: the contract stage failing an app on the kit whose tests do not call `conformance::violations`; inspection: each window's tests, by review |
- **R15.4 Reference pictures.**
  - `picture::presented(&window)` waits until two frames in a row draw the
    same.
  - The harness draws with the four faces of `fonts-dejavu-core` alone
    (`display::FACES`), an italic slanted from the upright face, and no
    hinting: what else a machine has installed never reaches a picture.
  - `picture::rendered(&window)` draws the window with GTK's Cairo renderer.
    A dialog is drawn as part of its window.
  - `picture::compare` holds the result to `tests/golden/<id>/<name>.png`,
    no channel off by more than `picture::TOLERANCE`.
  - Pictures are blessed only with `ATOMOS_BLESS=1`. Every blessed picture
    is looked at before it is committed, and the tests are then run three
    times without blessing to prove they are stable.
  - *For apps on the library (decision 0393, points 7 and 10; design C5):*
    - a picture is taken once the world is settled (R15.2), not when two
      frames agree;
    - it is drawn by the renderer the images ship (`atomos-renderer`), on
      Mesa's llvmpipe through `atomos-graphics`' surfaceless display on
      the build machines -- there is no second renderer for tests, as what is
      tested is what is shipped (D-20261224-1349). That these pictures
      are no processor rendering in what atomos ships is F2's reading,
      open with the owner (0393 point 12; D-20261226-1715-2);
    - it is drawn with the faces the images ship and their slight
      hinting, as a person sees them, not a substitute family;
    - it is compared exactly, byte for byte, with
      `tests/golden/<id>/<name>.png`; a tolerance is a test's own, with
      its reason beside it, never a default. A pin of Mesa or of the
      toolchain that changes the hash of the renderer's fixed corpus of
      scenes blesses again in the pin's own block, every picture looked
      at;
    - a picture is taken where the picture is the point -- every
      component in each state, light and dark, at scales 1 and 2, in the
      gallery (left to right alone: the desktop's 25 languages mirror no
      view, D-20261227-2016); each app's main views and
      modes, 360×294 among them; motion at named frames -- and a
      behaviour is asserted on the semantic tree, not on pixels;
    - blessing, looking at every blessed picture and the three runs
      without blessing stay as above, and a picture that differs is kept
      beside its reference and their difference (CONTRIBUTING §5d rule
      32).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M0.115 | in force | maintainability.testability | minor | inspection: each blessed picture looked at before it is committed, and three unblessed runs, by its author; test: scenario |
- **R15.5** Every line of `src/` is covered by tests that assert. A line
  only a branch nobody can reach would cover is removed by restructuring
  the code, not by folding the branch into the line before. Iterating
  `gdk::DisplayManager::list_displays()` instead of matching on
  `Display::default()` is such a restructuring.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7; M12.7 | in force | maintainability.testability | minor | analysis: the coverage stage |
- **R15.6 One wait** *(extends §5d rule 44).* A window test waits only
  for an event, through the test kit's one wait
  (`atomos_desktop_testkit::wait`; on the library the test world's
  `settle` and `advance`, R15.2): a state, a signal, a property's change,
  a frame, a piece of work's end, or the end of a burst no single event
  tells (a window with nothing new), each armed before the act that
  causes it and taken once, under one liveness bound. No test waits by a
  poll on a timer, a fixed pause or a wait of its own; a fake whose
  thread changes what a test waits for wakes the wait as it does.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §5d; M0.193 | in force; not met until M0.193 | maintainability.testability | minor | test: property, boundary; analysis: the lint stage's pauses and polls (`ci/pauses.tsv`, `ci/polls.tsv`) |

## 16. Performance

*(extends §14 and the owner's "performance always").*

- **R16.1** Each app has two budgets, measured against its GNOME counterpart
  on the same machine and recorded in `docs/measurements/`:
  - from `exec` to the first frame;
  - resident memory after the first frame.

  The port must not be slower or larger than upstream; where it is, the
  measurement says why and what is done about it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.1; M12.7; M22.59 | in force | performance.time-behaviour | major | test: boundary; analysis: each app's start and memory measured against its GNOME counterpart in docs/measurements |
- **R16.2** What makes the first frame fast:
  - templates and stylesheets compiled in;
  - panels and dialogs built when first shown, not at startup;
  - no I/O before the first frame but the settings;
  - list views with factories for long lists.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7; M22.32 | in force | performance.time-behaviour | major | test: boundary; inspection: the four practices, by the coordinator's review of each port |
- **R16.3** The absolute budgets of R22.9 apply as well: warm start
  ≤ 220 ms, cold ≤ 320 ms, PSS with a typical document ≤ 150 MiB. The
  stricter of R16.1 and R22.9 governs; R22.7 holds each by its class
  with its noise model -- the starts, waits on the wall clock,
  measurements; the PSS, a count of bytes, a gate.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.32; M0.142; ESC-2 | in force; not met until M0.142 | performance.time-behaviour | major | test: boundary |
- **R16.4** *(the owner, 2026-12-24, D-20261224-1434-10; roadmap M7.81
  and M22.446; one asker, the coordinator's ruling of 2026-12-26)* When
  the compositor pings a client (`xdg_wm_base.ping`) -- which only its
  liveness does, never on a timer (R22.5), on the events the compositor's
  porting record names in its §8: a press of a key or a button or a frame
  of scrolling sent to it, a configure of a window of it the person laid
  out anew (maximised, restored or tiled by a key or a drag, resized by
  the pointer; never its mapping, a change of focus or its client's own
  request) -- a scroll and a configure at most once a refresh of the
  output since its last answer --, a request to close a window of it, a
  part of the shell's surface due to show -- and the client has not
  answered 250 ms after the ping, the compositor shall
  say `app-did-not-answer` then, once, its answer pending, and again as
  it answers or goes -- unless it was asked to close and asked nothing
  else, which it then did before it was ever marked unanswered --; each
  entry the app's identifier (`unknown` where no window of it gave one:
  a part of the shell that hangs before it shows a window), how long it
  owed the answer from the ping, what it was asked for meanwhile and
  whether a window of it was shown, never a title, a window's contents or
  what was typed; a notice, a warning from one second. The record reads
  the wait liveness keeps and sends no ping of its own; the only time it
  keeps is the one deadline the ping arms, 250 ms on, so that a hang that
  never ends is said all the same. Whatever the client is, atomos's or
  another's. 250 ms is the threshold from which a person sees a hang,
  Apple's; under 100 ms an answer feels instant.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | D-20261224-1434-10; M7.81; M22.446 | in force | maintainability.analysability | major | test: state-transition, boundary, scenario |
- **R16.5** [A] *(the owner, 2026-12-24, D-20261224-1434-10; roadmap
  M7.81)* When an app's main loop has not returned for 250 ms after the
  kit marked work of it -- input reaching a window, a frame's drawing, a
  worker's report --, the kit's watchdog shall say `main-loop-did-not-answer`
  from a thread of its own, at once, with the work's name, the system
  call and the kernel function the main thread waits in, and the kind of
  the file the call is made on and its file system -- never its path or
  name, which are a person's (decision 0160) --; and again as the loop
  returns, with how long it did not answer. The watchdog's thread is
  woken from idle and at a hung wait's end alone, never once a frame,
  and sleeps until the wait open reaches 250 ms, never longer. Until a
  window of the app has drawn its first frame, the app is starting,
  which is measured as its start and not as a hang. The watchdog is the kit's, started with every app and stopped
  first as the app shuts down, so that its quitting is no hang; an app
  adds none of its own. The window tests' bound of 100 ms waits for
  the frame-timing assert (M22.103), measured on hardware: a speed bound
  in QEMU and on the gate machines is liveness alone.
  - *For apps on the library (decision 0393):* the watchdog is the same
    one (`atomos-watchdog`, a crate below the library and the kit, which
    the kit marks through GTK's hooks until its apps leave GTK, and the
    library's `MainLoop::watch` starts); the library's loop marks each
    step of its turn -- the input by its kind, a declared timer's handler,
    a worker's value, a task, the flush and a frame -- (its sources'
    callbacks inside the wait, which only queue what came, run no handler
    and are not marked), and a wait's age is read on the window's one
    clock, which the test world moves.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | D-20261224-1434-10; M7.81 | in force | maintainability.analysability | major | test: state-transition, boundary, scenario |

## 17. Names

*(extends §5d rules 14, 15 and 18.)*

| What | Form | Example |
|---|---|---|
| Application id | `de.ts13.atomos.<App>`, no hyphens (D-Bus) | `de.ts13.atomos.Calculator` |
| Translation domain | `atomos-<app>` | `atomos-calculator` |
| Program | the crate's name | `atomos-calculator` |
| Schema id and path | the app id; `/de/ts13/atomos/<App>/` | |
| Desktop entry, metainfo, icon | the app id | `de.ts13.atomos.Calculator.desktop` |
| GType name | `Atomos<App><Type>` | `AtomosCalculatorWindow` |
| The kit's GType name | `AtomosKit<Type>`; an enumeration that belongs to a type, `AtomosKit<Type><Enum>` | `AtomosKitIndicator`, `AtomosKitSidebarItem`, `AtomosKitPathBarMode` |
| Rust type | the GType name without `Atomos<App>`, or `AtomosKit` and the type an enumeration belongs to | `Window`; `Indicator`, `SidebarItem`, `location::Mode` |
| Action | kebab-case, under `app.`, `win.` or the widget's group | `win.undo`, `app.shortcuts` |
| Style class | kebab-case, Adwaita's first | `keycap`, `math-display` |

A word a foreign API fixes (GTK's `Center`, `License`) is written as the API
writes it, and `ci/foreign-words.tsv` names the API that fixes it (§5d
rules 14 and 15). An entry with a capital matches that spelling alone, so
GTK's `Center` covers every app.

## 18. Security

*(extends §6 and §15.)*

- **R18.1** An app runs as the user, never as root. It needs nothing beyond
  what its function needs, so that a later confinement takes nothing away
  that it uses.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-591; M4.79; M22.3 | in force | security | critical | test: decision-table, fault-injection |
- **R18.2** Input from outside is untrusted and bounded: a pasted text, a
  file, a command-line argument, a D-Bus call. A parser of it is fuzzed.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0114](../decisions/0114-the-archive-manager-reads-archives-in-rust.md), amended by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md); [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md), amended by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md); M12.24; M12.25; M12.26; M22.148 | in force | security.integrity | critical | test: syntax, property, boundary, fault-injection |
- **R18.3** No app opens a network connection unless its function is
  networking. The Calculator's currency conversion, which downloaded rates
  from four providers, is not ported for that reason among others.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0108](../decisions/0108-the-clocks-places-are-libgweather-s.md), amended by [0205](../decisions/0205-the-central-search-s-names-index.md); [0206](../decisions/0206-the-weather-app-and-its-forecast-service.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-601; M22.53; M22.56 | in force | security.confidentiality | major | test: scenario, fault-injection; inspection: an app's declared network, by review |
- **R18.4 The terminal stays fully usable** (the owner, voice, 2026-12-20
  ~18:50; Q-575): the terminal must stay fully usable. The tight
  sandbox -- Landlock, a seccomp allow-list, the descriptor map -- is for
  helpers that read untrusted data, such as the archive reader, never for
  the terminal or an IDE. Programs started from a terminal run in the
  person's own session and may do everything the person may: a debugger
  that attaches (`ptrace`), rootless containers, virtual machines, `ssh`,
  `cargo` and `npm`. The person's own commands are the person's: they are
  protected around, never confined. Roadmap M22.3 gives these tools a
  confinement class of their own and tests the developer workflows; ptrace
  scope is 1 where a desktop session is configured and 2 elsewhere (Q-577, the coordinator's
  decision of 2026-12-20, which follows from this rule).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-575; Q-577; M4.79; M22.3 | in force | interaction.operability | major | test: scenario |
- **R18.5 Which layer confines what** (Q-576: the coordinator's decision
  of 2026-12-20 19:25, delegated by the owner the same evening, refined at
  20:05).
  - **System services and trusted session services** are confined by
    AppArmor, with profiles generated at the build from the module's unit
    description and a QEMU trace, compiled against the image's kernel and
    enforced with breakers; Debian's profiles that only name a program are
    not shipped. With a desktop session the trusted session services -- the
    compositor, the keyring, PipeWire, the portals and the login stack, the
    most valuable targets -- each get a full generated profile.
  - **Apps and helpers** are confined by the atomos sandbox -- namespaces
    and the mount view, Landlock, seccomp, the portal identity -- which
    stays atomos's own, with no bubblewrap; the sandbox and atomos's own
    D-Bus broker read one profile per app (Q-591, the owner, voice,
    2026-12-20 ~19:55). The broker, in Rust, replaces dbus-daemon on the
    system and the session bus, no other broker runs, and it replaces the
    per-app filter proxy the research had planned (Q-590, the owner, voice,
    2026-12-20 ~19:50). Beside it,
    one coarse AppArmor backstop is attached at `exec`, independent of the
    launcher. It refuses only what the sandbox must never let through --
    an `exec` outside the image and the app, `ptrace` of another process,
    `mount`, module loading, raw and packet sockets, writes to system
    paths -- and keeps no file lists, so nothing is decided twice. It
    catches a sandbox that failed open, or an app started outside the
    launcher.
  - **The terminal and the host-access apps** stay outside the backstop
    (R18.4).
  - Chromium's nested user namespaces are allowed only in its own profile
    (Q-579).
  - **Amended 2026-12-30** ([decision
    0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md);
    the owner, D-20261229-2247): from the release in which SELinux
    enforces, the layer that confines the system and trusted session
    services is SELinux, each in its domain compiled from its description,
    and class A's coarse backstop is one SELinux domain for apps that
    refuses the same, with one twin that adds `execmem` alone for an app
    whose profile names a JIT; Chromium's nested user namespaces are its own
    domain's, beside the few named in 0451's item 7. AppArmor's profiles
    hold until that release.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0227](../decisions/0227-the-portal-front-end-is-atomos-s-own.md), amended 2026-12-23; Q-576; Q-579; Q-590; Q-591; M4.9; M22.3; M22.42; [0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md) | in force; not met until M22.3 | security | critical | test: decision-table, fault-injection; analysis: the generated policy -- AppArmor's profiles compiled against the image's kernel, SELinux's domains from the release in which it enforces |
- **R18.6 Trusted prompts, and no secure attention key** (Q-616: the owner,
  voice, 2026-12-20, between about 20:55 and 21:40, answering DQ-15). While a trusted prompt is up,
  every output is dimmed, full-screen clients included, and the top bar is
  shown with a secure badge no client can overlap (SE-32). There is no
  secure attention key: Ctrl+Alt+Del stays unbound, as D-16 and roadmap
  M12.11 have it, and SE-32's secure-attention half is dropped.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0116](../decisions/0116-the-compositor-s-input-through-logind-and-libinput.md), amended 2026-12-22; [0297](../decisions/0297-one-protected-dialog-for-every-secret-and-approval.md); Q-616; M12.11; M22.11; M22.174 | in force; not met until M22.174 | security.authenticity | critical | test: state-transition, fault-injection |
- **R18.7 One sound stack, PipeWire** (Q-593: the owner, voice, 2026-12-20
  ~20:55, ~21:00 and ~21:02). Every capture and every playback of a
  person's programs goes through PipeWire: no program of theirs opens
  `/dev/snd` or a video device directly, an app declares what it captures
  in its profile, and every capture shows its indicator. The compatibility
  offered is PipeWire's own layers alone -- its ALSA plugin, its
  PulseAudio server and its JACK interface, where they make sense -- and a
  program that opens an ALSA hardware device directly is refused, saying
  so. No other sound server ships, and `validate` refuses a project that
  adds one to an image, or warns clearly, as the risk analysis decides,
  naming PipeWire's layer as the way.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md); [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), amended by [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md); [0241](../decisions/0241-the-settings-speak-the-pulseaudio-protocol-and-read-accountsservice.md), amended 2026-12-22; Q-593; M22.75; M22.93; M22.147 | in force; not met until M22.147 | security.confidentiality | critical | test: decision-table, fault-injection; analysis: validate's refusal of a second sound server |
- **R18.8 An app's network** (Q-595: the owner, voice, 2026-12-20 ~21:25
  and ~21:28). An app that declares no network gets none -- a network
  namespace of its own with nothing in it, as a Flatpak without
  `--share=network` (the coordinator's recommendation, recorded with no
  objection from the owner); the Archive Manager and an image viewer
  declare none. An app that declares network reaches the internet and not
  the local networks; reaching a local network is declared per app in its
  profile, as browsers' Private Network Access asks a page to. A missing
  declaration fails clearly, and a QEMU claim per app holds it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0206](../decisions/0206-the-weather-app-and-its-forecast-service.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-595; M22.61; M22.157 | in force; not met until M22.157 | security.confidentiality | critical | test: decision-table, fault-injection |
- **R18.9 Files handed to an app** ([decision 0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md)).
  Only an entry the image installed declares an action on files -- its
  file beneath the image's read-only `/usr`, never in the person's own
  data directory nor in one a process adds to `XDG_DATA_DIRS`, and the desktop
  shell's providers likewise -- and only the app's own action
  runs, in its own unit, started by the bus. A person's choice of the
  action in a menu is the consent to hand the app exactly the files
  chosen, as URIs, nothing beside them; a file is handed only where the
  person may read it, and, for an action that changes files, write it.
  Once an app is confined (M22.3), what it is handed is the document
  store's grant for those files alone (M22.43, R22.14).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md), amended 2026-12-24; M22.43; M22.312 | in force | security.confidentiality | critical | test: decision-table, fault-injection |
- **R18.10 Isolation never stands in the way of use** (the owner's
  isolation rule, 2026-12-20; CONTRIBUTING §12, "Isolation never stands in
  the way of use"). Every applicable systemd restriction, the mandatory
  access control where it makes sense, least privilege -- never at the
  cost of use, and no prompt for an ordinary action; a refusal a person
  meets explains itself and names the way forward. The classes and the
  one owner of each class's confinement are R18.5's, the terminal's
  freedom R18.4's. Every restriction is to name the case of the workflow
  suite (roadmap M4.79) that proves it takes nothing a person uses; today
  the suite proves the sum -- a developer's real programs run as the
  person from a terminal of the session, on one boot, every wall they hit
  counted and none expected; a refusal that counts nothing -- a chain's
  policy, a rule without a counter -- fails its case by its missing output
  alone, with no layer named -- beside the breakers that prove, each by its
  own wall alone, that a program the person did not start, the Secret
  Service and a holder executed in the machine's user namespace stay out of
  reach of the person's debugger, and that `/dev/kvm` is the person's at the
  seat by systemd's own `uaccess` tag; the registry of each restriction's
  case, with its check, is roadmap M4.173.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-575; Q-576; Q-577; M4.79 | in force; not met until M4.173 | interaction.operability | major | test: scenario, fault-injection |

## 19. Upstream, afterwards

*(extends §8: what is recorded, and where.)*

- **R19.1** `ATTRIBUTION.md` records the upstream version ported. A file
  taken over names its origin in its `//!` (a ported module) or in
  `ATTRIBUTION.md` (data).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §11 "The atomos Desktop's licence boundary"; [0103](../decisions/0103-the-desktop-s-licence-boundary.md); M12.7 | in force | maintainability.analysability | major | analysis: the deps stage's rule §11 (a GPL crate without ATTRIBUTION.md); inspection: the version ported and each file's origin, by the coordinator's review |
- **R19.2** Every bug of upstream the port fixes, and every behaviour it
  changes on purpose, is listed in the porting record of the app's commit
  and in its test rows with the reason.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7 | in force | maintainability.analysability | minor | inspection: the porting record and its test rows, by the coordinator's review |
- **R19.3** A new upstream release is read for what it fixes and changes,
  and the port follows where that is an improvement. The version in
  `ATTRIBUTION.md` moves with it. The porting record's interaction review (R23.14) is
  renewed with it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M12.14 | in force | maintainability.modifiability | minor | inspection: the porting record and its interaction review at each upstream release, by the coordinator |

## 20. Fluidity and rendering

*(the owner, 2026-12-18: GNOME's look, feel and animations, fluid
everywhere. The numbers are desktop-quality FL-3, FL-4, FL-13 and FL-17.)*

- **R20.1 GSK on the GPU.** Every app draws through GTK's scene graph and
  the renderer GTK chooses: on Wayland the **Vulkan** renderer (GTK's
  default since 4.16), **ngl** (OpenGL ES 3 or OpenGL 3.3) where Vulkan
  is missing, and **Cairo** only as GTK's last resort.
  - No app, unit, desktop entry or session sets `GSK_RENDERER`,
    `GDK_DISABLE`, `GDK_DEBUG`, `GSK_DEBUG` or `GDK_VULKAN_DISABLE`, and no
    code picks a renderer with `gsk::Renderer::realize`.
  - dmabuf import and `GtkGraphicsOffload` stay on (R22.17).
  - The desktop shell's parts on a machine that draws in software are the one
    exception in the product: `atomos-drawing.service` starts them with
    `GSK_RENDERER=cairo` where the machine has no GPU Mesa draws on, as
    GSK's GL renderer on softpipe costs each part some 190 MiB and seconds
    a frame (measurement 0193; the coordinator's ruling of 2026-12-24).
    On a GPU they start with no renderer variable, as every app does.
  - Window tests are the test kit's exception: the harness sets
    `GSK_RENDERER=cairo`, and `picture::rendered` draws with
    `gsk::CairoRenderer`, so that a reference picture is the same on every
    machine (R15.4). A fluidity test never uses it.
  - Animations under software rendering (llvmpipe) are kept, shorter,
    rather than turned off as GNOME does; variable refresh is used on
    demand, for full-screen video; tearing is honoured only for full-screen
    games; 90 and 165 Hz are supported and recorded, and gated once a
    reference panel exists (DQ-19 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)).
  - *For apps on the library (decision 0393, point 7):* an app draws
    with the library's one renderer (`atomos-renderer`) on OpenGL ES 3
    through `atomos-graphics`, into its own buffers, repainting only the
    damage, on the graphics card alone: there is no processor renderer,
    not as a fallback either (the owner, D-20261226-1714,
    D-20261226-1715-2), and no variable chooses one. Its window tests'
    pictures are R15.4's.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; Q-616; M12.7 | in force | performance.time-behaviour | major | test: scenario; inspection: no renderer variable and no gsk::Renderer::realize outside the test kit, by review |
- **R20.2 Frame-time budgets.** At 60 / 120 / 144 Hz a refresh lasts
  16.7 / 8.3 / 6.9 ms. An app's work for a frame (the frame clock's
  update, layout and snapshot on the CPU, measured from GDK's frame
  timings) takes at most **8 / 4 / 3.5 ms** (p99), half a refresh. The
  compositor's budget is FL-13's: CPU ≤ 2.0 / 1.5 / 1.2 ms and GPU
  ≤ 3.0 / 2.5 / 2.0 ms (p99). The rest of the refresh is margin. The
  numbers are calibrated on the first hardware run, on the test laptop (DQ-8 answered by the owner, 2026-12-18 ~19:10: the test laptop runs the hardware tests).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-586; M12.7; M22.33 | in force; not met until M22.33 | performance.time-behaviour | major | test: boundary |
- **R20.3 No dropped frames.** Every reference animation (FL-4: workspace
  switch, window open, close and minimise, dock launch, notification in
  and out, quick settings, alt-tab, lock and unlock, the calendar popover,
  video, kinetic scroll of a 10,000-row list, window drag and resize,
  touchpad swipes) and each app's own reference interaction (R22.12)
  presents every frame at 60, 120 and 144 Hz: **zero dropped frames**,
  measured by the kernel, 20 valid runs each.
  - The vkms harness gates 60 Hz on every change to the frame path, and
    records 120 Hz until the compositor shows 20 of 20 clean runs, then
    gates it too. vkms is a test-only module built by the build sandbox's
    recipe from Debian's same `linux-source` and signed with the project's
    db certificate, as OpenZFS is, and blocked in product images; the
    images keep Debian's kernel (DQ-7 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)).
  - Hardware gates 60 Hz on the test laptop (DQ-8 answered by the owner, 2026-12-18 ~19:10: the test laptop runs the hardware tests); 120 and 144 Hz
    need an external monitor, a purchase not yet decided.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0225](../decisions/0225-the-fluidity-harness.md), amended 2026-12-21; Q-586; Q-616; M22.31; M22.33; M22.101; M22.103 | in force; not met until M22.101 | performance.time-behaviour | major | test: boundary, scenario |
- **R20.4** A widget changes its look per frame only from
  `add_tick_callback` or an `adw::Animation`, which follows
  `gtk-enable-animations`; never from `timeout_add`. A tick callback does
  no I/O and builds no widget (R22.10). An app that shows nothing changing
  commits no frame (R22.11).
  - *For apps on the library (decision 0393, which amends decision
    0257):* by construction. An app moves only by the library's kinds
    of change (R20.6), each with `atomos-motion`'s duration and curve;
    the library offers no call that takes a duration or a curve, so none
    of an app's own can be written. A view never runs per frame (R4.3's
    rule 11): the runtime animates its retained properties on the one
    clock, from the predicted presentation time, and the caret's blink
    and the fades of overlay scroll bars and popovers run in the
    compositor on the same curves while the app sleeps (0393 point 8). A
    spinner exists only bound to work that runs, by its type, so it ends
    with the work (R22.11). Reduced motion is the library's to follow
    (R20.10). What no construction refuses -- a value an app steps on a
    timer of its own -- review holds (R20.12).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M22.103 | in force | performance.resource-utilisation | major | test: scenario; inspection: no timeout_add that changes a look, by review |
- **R20.5** Animations, springs and durations are libadwaita's
  (`adw::TimedAnimation`, `adw::SpringAnimation`) with the HIG's curves;
  an app writes no easing of its own.
  - *For apps on the library (decision 0393):* they are `atomos-motion`'s
    alone (R20.7), libadwaita's values and curves carried over; R20.4's
    part says how.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; M12.78 | in force | interaction.user-engagement | minor | analysis: the lint of CONTRIBUTING §5d rule 49 and atomos_desktop_testkit::motion::coded |

### The one motion (decision 0257)

*(the owner, 2026-12-22, on the test laptop: "the apps are butter-smooth";
every change of an app's main content is to move, and all of it as from
one mould -- unlike GNOME's apps, made by different people in different
years.)* The kit's `motion` module is the one implementation, and the
test kit's conformance check holds every app to it. *For apps on the
library (decision 0393, which amends 0257):* the library's transitions
are the one implementation, by the same kinds, durations and curves; each
kind is a component or a property of the library, and an app has no other
way to move.

- **R20.6 Kinds of change.** Every change of what a window shows is one of
  these, and moves only as its row says:

  | Change | Motion | Duration and curve | Made by | Made by, on the library (decision 0393) |
  |---|---|---|---|---|
  | **Content**: a view for its peer (a view switcher's page, a sidebar's item, a mode), or a view's state for another (empty, loading, the content, an error, nothing found) | crossfade | 200 ms, libadwaita's `ease` | `adw::ViewStack` given `motion::content` | the library's view stack, of the kind content |
  | **Hierarchy**: a page and its subpage | slide, the new page from the end | libadwaita's spring (damping ratio 1, mass 1, stiffness 1000) | `adw::NavigationView`'s push and pop | the library's navigation view's push and pop |
  | **Steps** in a popover: a list, then the form that adds to it | slide, the size following | 200 ms, GTK's ease-out cubic | `gtk::Stack` given `motion::steps`, as GTK's popover menus slide to a submenu | the library's popover, by its steps |
  | **Disclosure**: a bar or a row's detail shown | slide from its edge, or a crossfade in place | 250 ms, GTK's ease-out cubic | `gtk::Revealer`, its duration never changed | the library's revealer |
  | **Dialog** | libadwaita's | libadwaita's | `adw::Dialog` | the library's dialog, in libadwaita's look and motion |
  | **Tabs**: a tab for another, and the pane that follows the selected tab | at once, as libadwaita has it | none | `adw::TabView`; the following pane's `gtk::Stack` given `motion::instant` | the library's tab view; the following pane at once |
  | **Reload**: the same view with new data (another folder), as the data arrives | fade in from nothing | 200 ms, libadwaita's `ease` | `motion::Reload` | the library's reload |
  | **Fade out**: what goes (a passing label, a flash's white, a capture's flash in the compositor) | fade out from whole | 200 ms, libadwaita's `ease` | `motion::FadeOut`; the compositor by `atomos_motion` | the library's fade-out; the compositor by `atomos_motion` |
  | **Flash**: a surface lit (a console's bell on its header) | lit at once, faded back | 200 ms, CSS's `ease`, which is libadwaita's | the kit's stylesheet, by the class `motion::FLASH` | the library's flash, by `atomos-style`'s value |
  | **Move**: a thing to another place (a view paged, a marker to the item chosen, the overview's windows to their slots, the overview's dock in from below and out below) | move | 200 ms, ease-out cubic | `motion::Move`; the compositor by `atomos_motion` | the library's move; the compositor by `atomos_motion` |
  | **Pulse**: a state that asks to be seen (a paused time) | from whole, dimmed to 55 % and back, until it stops; it ends whole, also where motion is off or the view is hidden | a second each way, libadwaita's `ease` | `motion::Pulse` | the library's pulse |
  | **A control's state** (hovered, pressed, checked) | libadwaita's stylesheet's | libadwaita's | libadwaita; no stylesheet of atomos's sets a transition | each component, by `atomos-style`'s values, libadwaita's carried over |
  | **A control's face** (Start becomes Pause, a status icon), or a size a breakpoint chooses | none | none | `gtk::Stack` given `motion::instant` | none, as a value changes at once |

  - Peer views crossfade, never slide: a slide says where the next view
    lies, and peers -- a sidebar's items, a view switcher's pages -- lie
    nowhere relative to each other. Material 3's "fade through" and
    libadwaita's view stack say the same; a slide is hierarchy's alone.
  - A panel of Settings and its subpanel are hierarchy: choosing another
    panel crossfades, opening a subpanel from its panel pushes.
  - A control's face changes at once: a crossfade of a button's label
    shows both labels over each other for its duration. So does a layout a
    breakpoint chooses as the window is resized: it follows the hand.
  - Choosing a subpanel from a sibling subpanel pushes it over the panel's
    page in one motion; one reached from another panel arrives with the
    crossfade to its panel.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-26; M0.272; M12.78 | in force | interaction.user-engagement | minor | test: scenario; analysis: atomos_desktop_testkit::motion::violations |
- **R20.7 One duration, two curves.** Every transition of atomos's own
  lasts `atomos_motion::MILLISECONDS`, 200 ms -- the default of GTK's
  stack and of libadwaita's view stack, Material 3's `short4` -- and a
  disclosure GTK's revealer's 250 ms; a pulse a second each way. What
  fades takes libadwaita's `ease` (`Curve::Fade`, CSS's `ease`), what
  moves or slides ease-out cubic (`Curve::Move`); a revealer is GTK's
  ease-out cubic whether it slides or fades; hierarchy is libadwaita's
  spring. The values and the curves are the leaf crate `atomos-motion`'s
  alone: the kit's `motion` gives them to libadwaita's animations, and
  the compositor computes its frames by them. No other source names a
  curve or libadwaita's animations, and no stylesheet but the kit's sets
  a transition or an animation (the repository rule C-MOTION-1, CONTRIBUTING's §5d rule 49). No
  app sets a transition's type, duration or curve: no template sets
  `transition-type` (but a revealer's edge), `transition-duration` or
  `enable-transitions`, as a property, by a breakpoint's setter or by a
  binding, and no app's code calls their setters or makes a stack
  (`atomos_desktop_testkit::motion::templates`, `::coded`).
  - *For apps on the library (decision 0393):* the values and curves are
    `atomos-motion`'s alone, and the library's transitions take them
    from it; the library has no parameter for a transition's type,
    duration or curve (R20.4's part), so no app can set one, and no test
    has to look for one.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; CONTRIBUTING §5d; M12.78 | in force | interaction.user-engagement | minor | analysis: atomos_desktop_testkit::motion::templates and ::coded, and the lint of CONTRIBUTING §5d rule 49 |
- **R20.8 Every stack declares its kind.** Every `GtkStack` and
  `AdwViewStack` of an app is made in a template, with an identifier,
  and given its motion by the kit, by name, in the code of the widget
  the template makes, when that widget is constructed
  (`atomos_desktop_testkit::motion::declared`, which holds the stacks of
  rows and dialogs no test shows); none is made in code: Clippy refuses
  the types by their resolved paths wherever code writes them but where
  `ci/owners.tsv` grants them -- the module of a template's widget's
  struct, which holds its stacks and where
  `atomos_desktop_testkit::motion::coded`'s words are what is read, the
  kit's and the test kit's motion, and tests (CONTRIBUTING.md §7a rule
  17). What these checks do not see today is the review's: a stack made
  by `glib::Object::new` in a template's widget's module (in Clocks'
  window, `let pages: adw::ViewStack = glib::Object::new();` handed to
  `set_child` passes Clippy, whose lift is the whole module's since
  gtk4-macros' `CompositeTemplate` names each child's type again beside
  the struct, passes `coded`, which reads no such words, and passes
  `motion::violations`, which takes a stack without an identifier for
  one of GTK's or libadwaita's own), one whose type the compiler infers
  from a function that takes a stack
  (`motion::content(&glib::Object::new())`, a view switcher's
  `set_stack`), and one made from its type's name
  (`glib::Type::from_name`) or from an interface definition written in
  code. Roadmap M12.106 narrows the lift to the struct and its derive. A
  view's content is always an `AdwViewStack`, never a `GtkStack` (whose
  crossfade is linear), and a popover's steps lie in a popover. A stack
  the kit was not given, steps outside a popover, or a navigation view
  whose transitions are off is a violation of the app's conformance
  check (`atomos_desktop_testkit::motion::violations`, on the main
  window, and on the dialogs its tests open). The stacks GTK and
  libadwaita make inside their own widgets are theirs and move as their
  library has them. Whether a stack is a view's content or a control's
  face is the reviewer's to judge; the check cannot.
  - *For apps on the library (decision 0393):* every element that shows
    one of several children is made as one of R20.6's kinds, which its
    type names: a view stack is of the kind content, steps exist only in
    a popover, and a navigation view always moves. A stack without a
    kind cannot be built. Whether a change is a view's content or a
    control's face stays the reviewer's.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; M12.78 | in force | maintainability.analysability | minor | analysis: atomos_desktop_testkit::motion::declared and ::violations; inspection: a stack's kind, by the reviewer |
- **R20.9 Input never waits.** A change takes input from its first frame:
  the view coming in is the one shown, and the view fading out takes none
  -- GTK draws and picks among both while they cross, the later child
  first, so without this a click could reach the view going away. A
  reload's view takes input at every opacity. Focus moves with the view,
  as GTK's and libadwaita's stacks move it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; M12.78 | in force | interaction.user-error-protection | major | test: scenario, state-transition |
- **R20.10 Reduced motion.** Every transition follows the person's "reduce
  animation" setting (`gtk-enable-animations`): off, every change is at
  once, libadwaita's animations and GTK's stack and revealer ending on
  the change's frame. The finer preference that keeps crossfades and
  turns slides into them (`org.freedesktop.appearance` `reduced-motion`,
  which atomos's portal already serves) needs GTK's
  `gtk-interface-reduced-motion`, which GTK 4.18 does not have; until the
  toolkit has it, "reduce" means "off" (decision 0257).
  Decided on 2026-12-22 (D-20261222-2056-13, the evening list's 14.10
  and 14.11, recorded in decision 0257): reduced motion keeps
  crossfades, which move nothing, once atomos's own GTK carries the
  finer preference (M24.22, D-20261223-0206; adopted by M12.105); and
  the person's switch is "Reduce Animation" on the Settings'
  Accessibility page when it is built (M22.18), never a lone switch
  before it. Decision 0257 adds the key: until M12.105 the switch writes
  `org.gnome.desktop.interface` `enable-animations` through the one
  owner decision 0217 asks of every setting, and turns every transition
  off.
  - *For apps on the library (decision 0393):* the library reads both
    from the desktop's settings through the Settings portal (decision
    0227) and follows them in every transition, the compositor's fades
    among them: "off" ends every change on its frame. "Reduce" means "off"
    here too, as 0257 decides and for its reason: one half of the desktop
    must not follow the finer preference while the other does not. The
    block that removes the kits once no app is on GTK (roadmap M22.606)
    makes the library follow it: crossfades kept, slides turned into
    them.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; M12.78 | in force | interaction | major | test: partition |
- **R20.11 Frames.** A transition draws every frame of its duration at
  60 Hz on hardware of the test laptop's class within R20.2's budget. The kit's tests record
  each kind's frames and the app's work for each from GDK's frame clock
  (`atomos_desktop_testkit::motion::recorded`) on the headless display,
  and say them; they gate that the transition is drawn, not its budget,
  which a headless display under a shared build machine's load cannot
  judge. The budget's gate, judged by the kernel on hardware, is
  M22.103's, through M22.31's harness.
  - *For apps on the library (decision 0393):* a test of motion steps the
    test world's clock frame by frame (R15.2) and reads the states, the
    pictures and the work counted for each frame, which are exact there;
    the budget's gate stays the kernel's on hardware.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; M12.78; M22.103 | in force; not met until M22.103 | performance.time-behaviour | major | test: scenario, boundary |
- **R20.12 Nothing else moves content.** A view's content never changes
  by replacing a widget in place (`set_child`, `set_content` on a shown
  container, or a sibling's visibility) where one of R20.6's kinds
  applies: new data in the same view is a reload. The checks cannot see
  such a change; the review holds it. A new kind of change is a new row
  of R20.6, made in the kit with its test; no app invents one.
  - *For apps on the library (decision 0393):* a new kind is made in the
    library with its test, and an app's view that replaces a child in
    place where a kind applies is still the review's to find.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-23; M12.78 | in force | interaction.user-engagement | minor | inspection: each app's view changes, by the coordinator's review |
- **R20.13 Every app's motions measured.** Every app's own motions --
  each view change, popover, list and dialog -- are measured on the test
  laptop with the newest image at its panel's refresh rate against
  R20.11, each slow one's cause proven and mended where it lies, once in
  the kit where the cause is the kit's, and each motion has its bound in
  the performance suite (D-20261223-0742-3).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-26; M12.94 | in force; not met until M12.94 | performance.time-behaviour | major | test: scenario, boundary |

## 21. Acceptance criteria for the desktop shell and Settings

*(the owner, 2026-12-18: these must work well. Each criterion is a test of
the desktop shell's or Settings' block before it lands, in the kind named.)*

- **R21.1 The top bar.**
  - The clock follows the minute on a `timerfd` with
    `TFD_TIMER_CANCEL_ON_SET`, so a change of time or zone shows at once,
    and wakes the session no more often (R22.4, R22.5).
  - A click on it, or `Super+M`, opens the date menu: the month's calendar
    with today and the week numbers the person chose, and the notification
    list beside it, in one popover, within two refreshes of the click
    (FL-22) and without a dropped frame (R20.3). *Amended 2026-12-23
    (Q-648; the owner, 2026-12-20, F4):* `Super+M` replaces `Super+V`
    here; `Super+V`, GNOME's other binding for the date menu, opens the
    clipboard history (roadmap M22.161).
  - Everything in it is reachable by keyboard and named (§11).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0110](../decisions/0110-the-clocks-clock-is-the-kernel-s-timers.md), amended by [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); Q-648; M22.12; M22.31; M22.161 | in force; not met until M22.12 | interaction.operability | major | test: scenario, state-transition, boundary |
- **R21.2 Notifications.**
  - The desktop shell serves `org.freedesktop.Notifications` and GTK's
    `org.gtk.Notifications`, and apps send through `gio::Notification` or
    the Notification portal.
  - A notification shows as a banner, with its actions, and stays in the
    list, grouped by app, until it is dismissed or opened.
  - The queue, the unread count and Do Not Disturb live in a daemon without
    GTK and are on disk ≤ 1 s after a change; a crash of the panel loses
    none of them (ST-4).
  - The body is bounded, its markup reduced to what the specification
    allows, and its images decoded in the sandbox (R18.2).
  - Settings lists every app that sent one, with switches for banners and
    for the app as a whole. **Amended 2026-12-22** (decision 0274): an
    app's notifications are its `notifications` grant, asked at its first
    notification, and the switches are that grant and its banner answer in
    the one permission service's store, not the daemon's own state. The
    lock screen shows a notification's app
    and the count alone, no titles -- the research's recommendation for
    DQ-15, taken in the coordinator's disposition of 2026-12-20 (Q-616) --
    and never the text (R22.36).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-616; M22.11; M22.12; M22.44 | in force; not met until M22.12 | functional.completeness | major | test: scenario, boundary, syntax, fault-injection |
- **R21.3 Do Not Disturb.**
  - One switch, in the quick settings and in Settings, as in the newest
    GNOME (gnome-shell main's `js/ui/status/doNotDisturb.js`). *Amended
    2026-12-28* (D-20261227-1526-21, the owner's answer of 2026-12-27
    15:26 to clarity round 3's cl3-3, chosen with its cost stated: this
    rule changed): the switch was "in the notification list and in
    Settings". The quick settings' tile is a row of R21.9's table.
  - While it is on: no banners and no sounds, every notification goes to
    the list, and a mark in the top bar says so. Critical urgency (a low
    battery) still shows, as in GNOME.
  - It survives a log-out and a restart.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.12 | in force; not met until M22.12 | functional.correctness | major | test: state-transition |
- **R21.4 Power management.**
  - Power profiles through atomos's own power service
    (`de.ts13.atomos.Power`, decision 0202, which replaces SP-19's
    power-profiles-daemon), in Settings, and in the top bar, with why
    performance is held back and who holds a profile (DQ-20 (Q-616, the
    research's recommendation, in the coordinator's disposition of
    2026-12-20); M12.51). On battery at 20 % or less it holds power-saver
    until mains (P-5); the one notification is the settings daemon's low
    battery warning, which says power-saver is on (M22.19), not a second
    one of the desktop shell's.
  - Battery: charge, state and time left in the top bar and Settings from
    atomos's power service (`org.atomos.Power`), read by the settings
    daemon as the session's one reader and shown by the shell's indicator
    from it (decision 0215, point 4, which replaces UPower), the time left
    counted down to the machine's power-off (*amended 2026-12-28*: decision
    0202, roadmap M22.704); warnings at low (20 %) and critical (5 %)
    levels; the critical action is the power service's: on battery it
    powers the machine off at 2 %, whether anyone is logged in or not
    (decision 0202 as amended 2026-12-22, roadmap M22.73); on battery
    whenever a battery discharges, a charger too weak for the load
    plugged in or not (*amended 2026-12-30*: decision 0448, roadmap
    M22.771); the charge limit where the firmware offers one.
  - Idle: the screen dims, blanks and the session suspends after the
    delays Settings shows; a held idle inhibitor (a video, a presentation)
    is honoured, and Settings shows who holds one.
  - Lid closed: suspend; with an external monitor on battery, suspend as
    well; background work started from Console runs at a lower CPU weight
    by itself (DQ-20 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)).
  - Lock before sleep ≤ 200 ms, the flip waited for; the first frame after
    resume is the lock screen, ≤ 1.0 s on the test laptop (R22.48, SP-15,
    SP-17).
  - Power-off after an hour of continuous standby -- any wake by the
    person starts the hour again -- on AC as on battery, with a visible
    hint that the machine powers off after an hour asleep; a held
    `shutdown` block inhibitor defers it without limit, and a critical
    battery still powers off, by the power service's action at 2 %
    (decision 0202 as amended 2026-12-22, roadmap M22.73) (DQ-6 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20); SP-18).
  - A discrete GPU is never kept awake (R22.49).
  - Idle wakeups: desktop user space ≤ 1,000 an hour, the compositor
    ≤ 360, every other desktop process ≤ 60 (SP-11).
  - Battery life against GNOME 48 on the same machine: ≤ 0.9× its power at
    idle, ≤ 1.0× for video, browsing and typing (SP-20), measured on the
    test laptop (DQ-8 answered by the owner, 2026-12-18 ~19:10: the test laptop runs the hardware tests).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0202](../decisions/0202-atomos-s-own-power-service.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0215](../decisions/0215-the-settings-daemon-without-glib.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0448](../decisions/0448-a-machine-whose-battery-discharges-is-on-battery.md); Q-586; Q-616; M12.48; M12.49; M12.50; M12.51; M12.69; M22.19; M22.32; M22.33; M22.73; M22.704; M22.771 | in force; not met until M12.51 | performance.resource-utilisation | major | test: boundary, state-transition, scenario |
- **R21.5 Screenshots and screen recording.**
  - `Print` opens the screenshot interface: area, screen or window,
    screenshot or recording, the pointer shown or not. `Shift+Print` takes
    the screen, `Alt+Print` the window, and `Ctrl+Alt+Shift+R` starts and
    stops a recording, as in GNOME.
  - A screenshot goes to the clipboard and to `Pictures/Screenshots`, and
    a notification opens it.
  - A recording shows the compositor's indicator with its time and a stop
    button for its whole length; it goes to `Videos/Screencasts`. It is
    encoded royalty-free (VP9 or AV1 with Opus in WebM, ME-4). DQ-2 is
    answered by decision 0118 (Q-521; the owner, 2026-12-18 ~19:00, and as
    amended 2026-12-29): every image carries the codecs under patent pools
    its hardware needs, and nobody is asked to accept them.
  - Apps capture only through the Screenshot and ScreenCast portals, each
    with the person's permission; every capture shows its indicator, and
    the lock screen, prompts and other trusted surfaces are never in a
    picture (R22.37).
  - Recording drops no frame of the desktop it records (R20.3).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0118](../decisions/0118-one-consent-for-everything-proprietary.md), amended 2026-12-24; [0219](../decisions/0219-the-compositor-s-privileged-interfaces.md), amended 2026-12-23; Q-521; Q-592; M3.77; M22.13; M22.44; M22.81; M22.83 | in force; not met until M22.13 | functional.completeness | major | test: scenario, partition |
- **R21.6 The apps' providers** ([decision 0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md)).
  - An app contributes to the desktop shell through one interface per kind,
    declared by its desktop entry's `Implements=`: search
    (`org.gnome.Shell.SearchProvider2`), live items
    (`de.ts13.atomos.DesktopShell.LiveItems1`), the date menu's entries
    (`de.ts13.atomos.DesktopShell.DateMenu1`), media (MPRIS 2.2), quick actions
    (the entry's `Actions=`), and the commands of the app in front
    (`de.ts13.atomos.DesktopShell.Commands1`: a `SearchProvider2` at the app's
    path's `commands`, asked of the focused app alone, never started by
    the call; decision 0262 as amended on 2026-12-26). The desktop shell trusts
    the image's entries alone, never one in the person's home.
  - A provider is kept by its name and its path
    (`atomos_shell_model::provided::Provider`): one app's search results
    and its commands are two sections, each asked within its own last
    results (`atomos_shell_model::search`).
  - Nothing is polled: the whole list is pushed with `ItemsChanged`; a
    count is an instant on the boot clock, drawn by the desktop shell, which wakes
    once a second only while one runs (R22.4).
  - A button is an application action, run by `ActivateAction`; the desktop shell
    holds no app's state.
  - Each search provider answers within 1 s or is passed over; a narrower
    text is asked within the last results; a section shows as it comes.
  - Every answer is read within the bounds of
    `atomos-shell-model::provided` or refused whole, and said to the
    journal (R18.2).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0205](../decisions/0205-the-central-search-s-names-index.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md), amended 2026-12-24; Q-609; M22.48; M22.50; M22.52; M22.60; M22.154 | in force; not met until M22.154 | compatibility.interoperability | major | test: syntax, property, boundary, fault-injection |
- **R21.7 The overview and the window switcher** (the owner, 2026-12-23
  07:42, after using the laptop, D-20261223-0742-2; built by the block
  overviewpolish, roadmap M22.152 and M22.153). The rules are the
  compositor's one model's (`atomos-compositor::input::switcher`,
  `desktop::overview`): whatever draws the list -- the desktop shell's switcher
  component, which is told the model's state and reports clicks -- shows
  them and decides none (decision 0232). Built is the model and the
  protocol: the overview's rules show on the next image, the switcher's
  on none until M22.153's component sends the clicks and draws the list
  and 00-sessioncompose lays it -- until then Alt+Tab switches with no
  list (D-20261223-1411).
  - **The overview.** The window under the pointer, or the one the keys
    went to, grows by 5 pixels each side and gets its close button, always
    at its top right corner; no outline is drawn round it. A window asked
    to close from the overview leaves the layout at once and fades out
    where it was drawn, and the others move to their new places, each over
    the one duration (R20.7), without waiting for its client; until the
    pointer moves, the window moved under it is not highlighted and a
    press on a window or beside every window does nothing. A client that
    answers with a dialog -- a question about unsaved work -- has the
    overview left and its dialog focused. A client that has not taken its
    window away by the end of its fade -- it asks inside the window, or
    refuses -- has it back: it comes back into the layout, fading in, the
    others moving to their places, so that what it asks is seen (the
    coordinator's reading of the owner's "unsaved work is asked about",
    2026-12-24; the owner's "the rest moves up at once" holds for the
    clients that go within the fade).
  - **The overview opens whole** (the owner, 2026-12-29 11:10, on the test
    laptop: "Das darf auf gar keinen Fall sein"; M22.738). The overview and
    its elements -- the search, the dock, the workspaces' strip -- come in
    one frame, the first press of Super after a start as every later one.
    The component draws its window whole as it starts -- after the
    session's first picture: the compositor sends its first configure once
    the content is revealed (the coordinator's ruling of 2026-12-29) --,
    before a person can press, and keeps it shown; the compositor hides it
    while the overview is left and answers its frames, so that what
    changes meanwhile -- an app installed, a scale, the dock's running
    apps -- is drawn before it shows. An opening that finds no picture of
    the component waits for its first one, at most the handover's three
    seconds, past which it opens without it and says so -- however far the
    component has come: not started yet, ended and to be started again,
    connected, its window made (ESC-107). Where none came within a whole
    wait, the next openings await none, until one connects again. The cost:
    after a wait in vain, a press between the component's new start and its
    connection opens the overview at once, without search and dock, and the
    keys typed in that gap are not delivered.
  - **The overview's distances are GNOME Shell's** (the owner, 2026-12-30
    00:55, after the laptop's image: the workspace a little too large
    above and below, "the distance there is clearly larger"; roadmap
    M22.758). The search, the workspaces' strip, the workspace shown and the
    dock are laid by one rule, gnome-shell 51.0's `ControlsManagerLayout`
    (`atomos_shell_model::overview`), every distance a share of the height
    below the top bar, never a number for one display: two hundredths of
    it between the parts -- 0.6 of that under the search, 0.4 under the
    strip where it shows, a whole one above the dock --, the dock at most
    16 % of it with the largest of GNOME's icon sizes that fits its share
    of the height and each app its share of the width -- an app's
    progress drawn over its icon, so that the dock is as tall with it --,
    the strip at most 5 % but never lower than its places (roadmap
    M22.758: they keep their size, gnome-shell's scale); the workspace
    takes the rest, as tall as that room and as wide as the work area's
    shape allows, grown from the work area as the overview opens. The search's results lie a whole space under the search and
    above the dock. While they show, the workspace -- its card and its
    windows -- fades out in their place, as gnome-shell fades its
    workspaces display while it searches, and in again when the search is
    emptied; the overview left meanwhile, it fades in over the passage --
    the search, kept until the overview opens again, hides nothing while
    it closes --, so that the person's windows are drawn from the
    closing's second frame on (clarity round 36: they vanished while the
    overview closed after a search).
  - **The top bar is one colour with the overview** (the owner, 2026-12-30
    00:55: "fade from black to the overview's grey, and back"). The bar
    draws no background of its own; the compositor fills its place by the
    overview's progress, the one value the overview is drawn by -- black on
    the desktop, the overview's own #222226 in it, between at every frame
    both ways, so that it follows the fingers and turns where the overview
    turns, and changes with the overview at once under reduced motion. Its
    text keeps its colour, at 15:1 or more against the bar at every step.
    It draws no frame more than the passage does.
  - **Every letter typed after Super is the search's** (the coordinator,
    2026-12-29: of "filesgrid" typed at once only "d" arrived; M22.738):
    in the order typed, those typed before the overview's first frame too
    -- held by the compositor while it awaits the component, and handed on
    once the component has the keyboard --, and the search keeps the
    letters it has when it takes the keyboard's focus, selecting none.
    They are the search's alone: where anything else takes the keyboard
    while the component is awaited -- a question of the protected dialog,
    the lock screen, a popup, the session leaving the front, the overview
    left -- what was held is dropped, wiped, and never reaches it, and
    what is typed into a question then is the question's; no key pressed
    before a surface took the keyboard in the wait is told to it, its
    release neither, a key a client was told of before stays its own, and
    none is left held (the coordinator, 2026-12-29, on a held Return that
    could have answered a question). A choice, said: what was typed for a
    target that lost the keyboard is never handed on, so that letters
    typed for the search after a question came and went, in the same wait,
    are lost with the rest.
  - **A click made on what the overview shows goes to what it shows**
    (the brief firstoverviewclick, 2026-12-29: a guest's click on the dock
    half a second after Super opened nothing; M22.751). The component's
    picture drawn unseen is read as it comes, so that the overview's
    first frame has it to judge a press by; where no frame read it yet, a
    press is held with the keys, in one order, and handed on in the frame
    that reads it to what the component drew under its point -- judged by
    the overview's place at rest, never by a place its moving picture
    only passes, so that a press on the dock as it slides in opens what
    the dock holds there --, its release with it, once; a press where the
    component has nothing reaches no one, never the window behind nor the
    overview's own press, which would leave it. What is held follows the
    keys' rule above: handed only to the component it was made for,
    dropped where anything else takes the keyboard, its window goes or no
    frame read its picture within the three seconds of the wait, never
    handed on to whoever has the keyboard then; what was dropped is said,
    and why, never how much. A search result pressed as another
    provider's answer comes keeps its row, which only moves, and opens
    what was pressed or nothing, never its neighbour; the mark of what
    Return opens goes to the new first result.
  - **Return opens what is marked first, of whatever kind** (the
    coordinator, 2026-12-29: "filesgrid" typed, Return before the answer,
    nothing opened; M22.738): the first app found, else the first result
    of the first provider's section -- a folder of Files, the System
    Settings' Power page --, marked as gnome-shell marks its default
    result; the search's state says which, without a toolkit
    (`atomos_shell_model::search::Search::default_result`), and Return
    opens it by the act a click on it runs. Return belongs to the words
    typed: where no app was found and a provider still owes its answer to
    them, it waits for every answer, at most the providers' deadline for
    the results and again for their descriptions, the overview showing it
    waits where gnome-shell says "Searching…"; words typed after it, or
    the overview left, take it back.
  - **The dock** (the owner, 2026-12-29 20:49; decision 0257 amended,
    M22.748) comes in from below with the windows' move as the overview
    opens and goes out below with it as the overview is left, by the
    passage itself; it goes out below at the first character of a search
    and comes back when the search is emptied. Out of sight it is drawn
    nowhere and takes neither the pointer nor the keyboard's focus.
    Moving, a press on it coming in is its own where it comes to rest,
    and a press on it going out reaches no one. From Super on the
    overview is the person's, the pointer as the keyboard: until its
    passage moves, the dock still wholly out below, no window the desktop
    still shows beneath it takes the pointer; a press on the dock's place
    -- given then, or held for the component and handed on -- is the
    dock's where it comes to rest, and one given then where the component
    has nothing reaches no one, as a held one does, never leaving an
    overview not yet seen (M22.830).
  - **Alt+Tab** shows the applications' icons, an application of several
    windows with a list of them, always of every workspace, with no
    setting. An application chosen stands for its most recently used
    window, which letting go of Alt raises; its list marks that window
    from the moment it shows.
  - **The pointer never chooses by hovering.** A click on an application
    of one window raises it; on one of several it shows its list at once,
    without the delay of its own, and raises nothing; a click on a window
    of the list raises it.
  - **Keys:** Q asks every window of the chosen application to close, each
    asking about its unsaved work as its own close does -- a departure
    from the owner's "through the application's quit action", accepted by
    the coordinator (2026-12-24): the kit's quit closes each window the
    same way, and the bus name its action would be called at is one the
    client claims for itself, no address the compositor can trust. Alt+F6
    (`cycle-group`) and `switch-windows` are not ported. Ctrl+Alt+Tab
    (`switch-panels`) stays GNOME's, for the desktop shell's components; nothing
    binds it yet (`input::bindings`), roadmap M22.318.
  - **The look:** of the overview's and the switcher's look nothing can be
    set; of the whole look, only the background picture (D-20261223-0742).
    The window's controls are part of the look: the close button stands
    alone at the window's top right, whatever a setting says, in a language
    written right to left too (R23.1; roadmap M22.317; the owner's word is
    literal, "the close button always at the top right"). It holds for every
    program that takes its layout from the Settings portal -- every atomos
    app -- and for the compositor's own overview. The compositor draws no
    frame of its own round a window -- no `xdg-decoration`, as Mutter has
    none -- so a window's controls are its program's. One program departs,
    named: Chromium, the browser, as Debian builds it. It runs on GTK 3,
    which reads the person's `button-layout` from GSettings itself rather
    than from the portal, and mirrors its frame in a language written right
    to left. Its carrier is 03-chromiumbuild: the images' own build of
    Chromium with `use_gtk=false`, which reads no GSettings, and whose
    acceptance holds its close button at the top right and no other,
    whatever a GSettings key says (decision 0227, amended 2026-12-26).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md); [0257](../decisions/0257-the-desktop-s-one-motion.md), amended 2026-12-29; M22.152; M22.153; M22.738; M22.748; M22.758; M22.830 | in force; not met until M22.153 | interaction.operability | major | test: state-transition, scenario, property |
- **R21.8 The search ranks from use** (roadmap M22.49, research
  central-search §4.1 and §4.2; the owner's central search of 2026-12-20,
  [decision 0205](../decisions/0205-the-central-search-s-names-index.md)).
  The rules are `atomos_matching::usage`'s: a search of the desktop that
  ranks by what a person used ranks by them, and no other way.
  - **The order.** A match ranks by its latch, then by how closely it
    follows what was typed -- each term begins a word of the text (its
    first word among them), it holds a term inside a word, it holds a
    term's characters spread out -- then by how much and how lately its
    item was used, then by its score. Use orders matches of one closeness,
    as gnome-shell orders by use the apps of one of GIO's groups; it never
    lifts a match above a closer one. A latch may: the person chose it.
  - **Use** weighs one a time and halves every 30 days (Firefox's
    frecency), kept as one number an item, never rewritten as days pass.
  - **Latching** (Alfred's): the text a person typed is bound to the item
    they chose for it, the latest choice replacing an earlier one; it binds
    the text typed on while the item matches it as closely as when it was
    chosen, a longer text's latch before a shorter's. So `c` stays the
    Calculator after the person chose it so, and `ca` the Calendar.
  - **The top does not jump while typed.** For the text typed on, the
    result on top -- what Enter opens -- stays on top while it matches as
    closely as when it was shown, unless a latch made for a text longer
    than the one it was shown for names another. For the same text, every
    result shown keeps its place, and what a slower source adds comes
    below. Another text, a character taken away among them, is ordered
    afresh, and so are the results below the top of a text typed on. Each
    section of a search is ordered so on its own: the results of the
    shell's own sources ranked together, each provider's section by itself
    in the order and the bounds of
    [decision 0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md),
    so that a source answering later moves no other section's top.
  - **The store** is each person's own: at most 1,024 items and 1,024
    latches, the least used and the oldest leaving first; an item is
    forgotten once its weight falls below 2^-10 -- 300 days after a single
    use, later after more -- and a latch 300 days after it was chosen,
    counting for nothing from then though the file still holds it. It is a
    text of its own format, `atomos-search-usage`, read whole or refused (fuzzed,
    `read_search_usage`), kept by the program that ranks -- the shell, in
    `$XDG_STATE_HOME/atomos-shell/search-usage`, readable by the person
    alone and replaced whole (CONTRIBUTING §5d rule 52); a file that cannot
    be read is said to the journal, and the search starts from nothing used.
    Nothing of it leaves the machine.
  - **The budget.** A keystroke into a section of a thousand results --
    each matched, ranked and put in its order -- takes at most half a
    frame at 60 Hz of its thread's own time at the 95th percentile, in
    the unoptimised test build (`atomos-matching`'s `tests/budgets.rs`).
    The names index's scan of a person's home ranks an ASCII name by its
    own path, unchanged ([measurement 0151](../measurements/0151-the-names-index-s-memory-and-speed.md)).
  - Built are the rules and the store (M22.49); the overview's search ranks
    by them, records each choice and keeps the file in M22.50.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0205](../decisions/0205-the-central-search-s-names-index.md); M22.49; M22.50 | in force; not met until M22.50 | functional.correctness | major | test: partition, boundary, property, scenario |
- **R21.9 The quick settings' tiles and buttons** (roadmap M22.719; the
  clarity review's third round, root Q1). The table below is the one list
  of what the quick settings hold -- the system row's buttons, the
  sliders and the toggles -- and of the tiles that wait for their carrier
  or are left out, as decision 0340's table is the one list of the
  Settings' pages. A row's columns: the tile or button; its item of the
  shell's model (`atomos_shell_model::quick_settings::Item`), `-` where
  none is built; its owner, the one service it acts through (decision
  0217); the program that serves it, by its name in atomos's table of
  programs (`atomos-programs`), and the image that lays that program as
  that table derives it -- `every image`, `desktop` the atomos Desktop,
  `by its module` where a module of a machine's configuration lays it,
  `none` while no image a person runs does (a program only a test
  image's preview lays, decision 0338, is `none`); its roadmap rows; its carrier, the block
  that builds or lays what is missing; its state, `built`, `planned` or
  `out` and why; when it shows; and what pressing it does. The shell
  model's test (`quick_settings::tests`) reads the table: every item has
  a row marked built, in the menu's order; every row marked built names
  an item and every other row none; every program and its image are the
  table of programs' own; and every row the rule below concerns says how
  it stands to it.
  - **A tile or button whose service no image lays is not shown** (*the
    coordinator, 2026-12-28*, on clarity round 25's C25-b (5): the
    owner's reason for apps, D-20261227-1526-22 -- an app whose service is
    missing comes into the image only once it works -- reaches a tile, and
    a switch that flips back is the same thing in small; no tile is
    exempt). It is one rule with the Lock's, not offered until the
    compositor locks the screen (M22.109), and with the session's ends,
    none offered that would end nothing: nothing is offered that does
    nothing. A service laid that does not answer is another case, a state
    of the machine: its tile shows what its owner answered, as the power
    menu's entries are greyed with why (M22.377). The model holds it: an
    item's `service` is the program it acts through, and `laid` says
    whether an image lays it, from atomos's table of programs; a toggle is
    shown only where its service is laid, and a slider only once its
    service has said what it shows, which one no image lays never does.
    Every built row whose program no image lays begins its "Shows" with
    `not shown in any image yet`. Were such a tile to be shown greyed with
    its reason instead, this sentence and those rows' "Shows" would
    change, and the arm of `shown` that asks `laid`.
  - **The battery opens the Settings' Power page**, as gnome-shell main's
    battery item opens `gnome-power-panel.desktop` (`status/system.js`).
    The Settings have the half that opens a page: their application
    action `app.show-panel` opens the page its word names (upstream's
    `launch-panel`, decision 0262 point 5), and their port onto the
    library (M22.544) keeps it. The quick settings' port onto the library
    (M22.576) asks it for `power`, and the volume's "Sound Settings" item
    for `sound`; until then the battery and the Settings button both
    start the Settings as their window opens: at the page shown last, at
    the first where none was, an open window at its page.
  - *The coordinator, 2026-12-26* (rulings on clarity round 3, point 3):
    Switch User stays out until the greeter switches sessions, which it
    does not (M22.17), and the seamless start's block is told; its
    carrier comes with that switching.
  - *Proposed 2026-12-28 for the coordinator's ruling* (block
    quicksettingstiles): the power mode, which R21.4 promises in the top
    bar and no block builds in the shell, is built with the quick
    settings' port onto the library (M22.576), its item beside the others
    in `atomos-shell-model`, reading the power service's profiles
    (M12.51). The ruling of 2026-12-26 (point 3) named this block as its
    carrier, which builds no tile ([decision
    0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md):
    no new GTK view until the library).

  | Tile or button | Item | Owner | Program | Laid | Roadmap | Carrier | State | Shows | Act |
  | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
  | Battery | `Item::System` | the settings daemon's `de.ts13.atomos.SettingsDaemon.Power`, read from the power service (decision 0215) | `atomos-settingsd` | none | M22.12, M22.72 | M22.72 lays its service; brief batterytimeshown says its time left | built | not shown in any image yet; where laid, where the daemon says there is a battery: its icon and charge, the power icon in the top bar where there is none | opens the Settings' Power page (above); today the Settings as their window opens |
  | Screenshot | - | the compositor's screenshot interface (decision 0219, R21.5) | `atomos-compositor` | desktop | M22.13 | brief uiportshell6 (the library's plan), with screen recording | planned | not offered until built | opens the screenshot interface (R21.5) |
  | Settings | `Item::System` | the Settings, `de.ts13.atomos.SystemSettings`, started by D-Bus activation (decision 0238) | `atomos-system-settings` | desktop | M22.18 | - | built | where the Settings' entry is installed and activatable | starts the Settings: at the page shown last, at the first where none was |
  | Lock | - | the compositor's lock, on logind's `Lock` | `atomos-compositor` | desktop | M22.109 | brief lockclient1 | planned: withheld until the compositor locks the screen, as a button that looked as if it locked and did not would leave a machine open | not offered until M22.109 | locks the screen |
  | The power menu: Suspend, Restart, Power Off, Log Out | `Item::System` | the session manager, `org.gnome.SessionManager` (M22.94) | `atomos-session-manager` | desktop | M22.94, M22.377 | brief sessionends: an end offered only where the session manager carries it out as asked | built | each as the session manager's `CanSuspend`, `CanReboot` and `CanShutdown` answer, greyed with why where it could not answer (M22.377); none where it serves no end | asks the session manager's `Suspend`, `Reboot`, `Shutdown` or `Logout` |
  | Switch User | - | the greeter, which switches no running session (M22.17) | `atomos-greeter` | desktop | M22.17 | - | out until the greeter switches sessions (the coordinator, 2026-12-26, above) | never offered | - |
  | Output volume | `Item::Output` | the settings daemon's `de.ts13.atomos.SettingsDaemon.Sound` (decision 0215) | `atomos-settingsd` | none | M22.12, M22.19, M22.72 | M22.72 lays its service | built | not shown in any image yet; where laid, while there is a default output | its slider sets the level, its icon mutes, its arrow chooses the device |
  | Input volume | `Item::Input` | the settings daemon's `de.ts13.atomos.SettingsDaemon.Sound` (decision 0215) | `atomos-settingsd` | none | M22.12, M22.19, M22.72 | M22.72 lays its service | built | not shown in any image yet; where laid, while there is a default input and an app records (the daemon's `Recording`) | its slider sets the level, its icon mutes, its arrow chooses the device |
  | Brightness | `Item::Brightness` | the settings daemon's `de.ts13.atomos.SettingsDaemon.Power` (decision 0215) | `atomos-settingsd` | none | M22.12, M22.72 | M22.72 lays its service | built | not shown in any image yet; where laid, where the panel has a backlight | its slider sets the panel's brightness |
  | Location | - | the location service (M12.67) | `atomos-location` | none | M12.67 | M12.67's remainder, no brief yet (brief locationconsent names it) | planned | not offered until built | the toggle M12.67 names |
  | Wired, Wi-Fi and WireGuard | - | the atomos Network Manager's interface for the desktop (M21.31) | `atomos-network-manager` | none | M22.12, M21.31 | brief quicksettings, M22.12's third part | planned | not offered until built | connects and disconnects the person's profiles; Wi-Fi's submenu lists the networks seen |
  | Bluetooth | - | - | - | - | M22.20 | - | out: Bluetooth is left out of atomos 1.0 wholly, for security (the owner, 2026-12-27, D-20261227-1045) | never offered | - |
  | Do Not Disturb | `Item::DoNotDisturb` | the notification daemon's `de.ts13.atomos.Notifications1` | `atomos-notifications` | none | M22.12 | brief uiportshell4 (M22.576), with whose banners the daemon is laid (the coordinator, 2026-12-26) | built | not shown in any image yet; where laid, always, dimmed until the daemon says its state | asks the daemon's `SetDoNotDisturb` |
  | Airplane mode | - | the atomos Network Manager's interface for the desktop (M21.31) | `atomos-network-manager` | none | M22.12, M21.31 | brief quicksettings, M22.12's third part | planned | not offered until built | turns every radio off and on |
  | Power mode | - | the power service's profiles, `de.ts13.atomos.Power` (decision 0202) | `atomos-power` | every image | M12.51 | brief uiportshell4 (M22.576), proposed above | planned | not offered until built | chooses the profile, with why performance is held back and who holds one (R21.4) |
  | Keep awake | `Item::KeepAwake` | the shell's own inhibition, `KeptAwake`, which the session holds and forwards to logind (decision 0209, R23.15) | `atomos-session-manager` | desktop | M12.41 | - | built | always | keeps the screen lit and the machine awake while it is on |
  | Night light | - | - | - | - | - | - | out: R1.6 (the owner, 2026-12-18) | never offered | - |
  | Dark style | - | - | - | - | M22.18 | - | out: read as out of the quick settings, light or dark chosen on the Settings' Appearance page (D-20261224-1421-2); the owner's ruling on that reading is asked (decision 0340, point 7) | never offered | - |

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.12; M22.719 | in force; not met until M22.576 | functional.completeness | major | test: partition, decision-table |
- **R21.10 Keep Awake** (the owner, 2026-12-20 ~22:46, as GNOME's
  Caffeine extension). The quick settings hold one toggle, "Keep Awake",
  beside Do Not Disturb, reached by Tab and turned by Space or Enter.
  While it is on, the desktop shell holds the session's inhibition of
  idle and sleep in the shell's name with the reason `KeptAwake`
  (R23.15), held by no window, and a coffee cup beside Do Not Disturb's
  bell in the top bar says so; turned off, the inhibition is let go. The
  choice lasts no longer than the shell's process: the shell's restart
  and a logout let it go, a session opened anew holds nothing and shows
  no cup, and it never holds a logout off. While the cup shows, neither
  does the screen blank for the person's absence nor does the machine
  sleep: the compositor's idle notification (roadmap M22.71) and
  logind's inhibitor list (roadmap M4.125) both honour the hold. It holds
  dimming, blanking and sleep, never the screen lock: while it is on, the
  session still locks at its lock delay and the lock screen stays lit
  (D-20261231-0516-2, which applies D-20261224-0550-3).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md), amended 2026-12-25; M12.40; M12.41; M22.71; M22.94 | in force; not met until M12.41 | functional.correctness | major | test: state-transition, scenario |

## 22. Quality rules

*(desktop-quality research §15, rules 1 to 59 and the scan service's
rules. R22.n is the research's rule n. **[A]** marks a rule every app
applies; the others bind the compositor, the desktop shell, the login stack and
the services. Every question of the research's §14, DQ-1 to DQ-24, is
answered: by the owner (DQ-1, DQ-2, DQ-8, DQ-10, DQ-15, DQ-22), by the
confinement architecture (DQ-3, DQ-23; Q-575, Q-576), or by the research's
recommendation in the coordinator's disposition of 2026-12-20 (Q-616);
DQ-17 is obsolete with atomos's own broker (Q-590), and DQ-13 waits for the
peripheral-security research (Q-594, open). "Hardware" checks run on the
test laptop, the owner's answer to DQ-8 of 2026-12-18.)*

**All desktop code**

- **R22.1** [A] (US-1; CONTRIBUTING §3 as amended, its named
  exceptions) Every
  crate root is `#![forbid(unsafe_code)]`; `unsafe` exists only in the
  named boundary crates' `raw` modules -- `atomos-syscall/src/raw/`,
  `atomos-graphics/src/raw.rs` and, since 2026-12-20,
  `atomos-textdomain/src/raw.rs` (decision 0120) and
  `atomos-multiprecision/src/raw.rs` (decision 0131) and
  `atomos-giac/src/raw.rs` (decision 0204), the five exceptions
  CONTRIBUTING §3 now names. *Amended 2026-12-26*
  ([decision 0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)):
  §3 names eight -- with `atomos-openssl/src/raw/` (decision 0261),
  `atomos-zfs/src/raw/` (decision 0054) and
  `atomos-media-codec/src/raw/`, FFmpeg's one binding, which in an image
  only atomos Media's confined worker links; `atomos-syscall-process` and `atomos-pam`
  carry `atomos-syscall`'s exception, as §3 says.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §3; [0113](../decisions/0113-the-graphics-exception-crate.md), amended 2026-12-22; [0120](../decisions/0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md); [0131](../decisions/0131-multiprecision-adopted-from-rug.md), amended by [0300](../decisions/0300-the-exit-from-debian.md); [0204](../decisions/0204-giac-through-caseval-in-a-helper-process.md); M12.56; M22.1 | in force | security.integrity | major | analysis: the unsafe stage (forbid in every crate root, the named raw modules) |
- **R22.2** [A] GObject practice is §6; the gtk-rs macro allow-list is R6.5
  (US-16).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M22.1 | in force | maintainability.modifiability | minor | analysis: the lint stage's gtk-rs macro allow-list (atomos-conformance, ci/gtk-macros.tsv); inspection: GObject practice, by review |
- **R22.3** [A] No `std::env::set_var` and no `setlocale`: GTK sets the
  locale (R9.1), the test runner the environment.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0104](../decisions/0104-gtk-4-and-libadwaita-through-gtk-rs.md), amended 2026-12-22; M12.7 | in force | reliability.faultlessness | minor | inspection: no set_var and no setlocale in desktop code, by review |
- **R22.4** [A] Never poll for state: subscribe (inotify, netlink, udev,
  logind and D-Bus signals, `timerfd` with `TFD_TIMER_CANCEL_ON_SET`)
  (SP-11).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0110](../decisions/0110-the-clocks-clock-is-the-kernel-s-timers.md), amended by [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); [0215](../decisions/0215-the-settings-daemon-without-glib.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); M22.19; M22.32 | in force | performance.resource-utilisation | major | test: boundary; inspection: no polling, by review |
- **R22.5** [A] Idle means silent: with nothing changing, no process wakes
  more than once a minute, the compositor at most six times. A timer that
  must exist is one-shot or coarse, never a sub-second poll (SP-11,
  SP-13).
  - *For apps on the library (decision 0393):* a wait under a second --
    a timer's or a task's -- is asked only in an input handler, or in a
    task one spawned before its first wait; the loop refuses it anywhere
    else (`atomos_view::time::Error::Hurried`), so that no handler re-arms
    itself into a sub-second poll (built on the recommendation of
    uitime's second review, finding 1, ruled by the coordinator,
    2026-12-31, ruling 1).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0110](../decisions/0110-the-clocks-clock-is-the-kernel-s-timers.md), amended by [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); [0215](../decisions/0215-the-settings-daemon-without-glib.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); M22.19; M22.32; M22.72 | in force | performance.resource-utilisation | major | test: boundary |
- **R22.6** [A] Every parser has an afl.rs `read_*` or `check_*` target the
  day it is written; atomos writes no media parser of its own but the
  Camera RAW decoder of M22.162 (ST-21, ME-17) -- for pixels and samples:
  the metadata structure of every format (a picture's segments, chunks,
  directories and boxes, a sound file's tags, a video's boxes and EBML tags, a document's properties) is read
  and written by `atomos-metadata` alone (decision 0315, amending 0233),
  on the one reader of each framing (decision 0251 for PNG, `atomos-xml`,
  `atomos-archive`'s ZIP, the PDF crates of 0254); a project file's PNG
  structure -- its chunks, walked by the one reader of a PNG's framing
  (decision 0251), its header and their order, no pixel -- by
  `atomos-openraster` before decoding (decision 0248).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0233](../decisions/0233-one-metadata-reader.md); [0315](../decisions/0315-a-file-s-metadata-is-kept-corrected-and-shown.md); [0235](../decisions/0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md); [0248](../decisions/0248-the-project-file-is-openraster-with-atomos-s-namespace.md); [0251](../decisions/0251-one-reader-of-a-png-s-framing.md); M12.7; M22.112; M22.119; M22.162 | in force | security.integrity | major | test: syntax, property; analysis: the fuzz targets' stage |
- **R22.7** [A] Every performance budget has a stated noise model and is
  held by the class CONTRIBUTING §5d rule 45 gives it: a count or a
  processor time a gate, a slowdown an A/B regression, and a wait on the
  wall clock -- a start, a frame's latency -- a measurement, taken on a
  quiet machine and recorded, never a gate (measurement 0208: no
  wall-clock bound on a shared machine can be one); each a row of
  `ci/budgets.tsv`, the apps' still to move there (roadmap M0.391); a
  change of a budget carries its measurement (SP-23).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M0.142; M22.32; M22.121 | in force; not met until M22.32 | performance.time-behaviour | minor | analysis: each budget's gate and its stated noise model |

**Apps**

- **R22.8** [A] The window is presented first; work the first frame does
  not need runs after it (SP-5, SP-11; R16.2).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M22.32 | in force | performance.time-behaviour | major | test: boundary, scenario |
- **R22.9** [A] Warm start ≤ 220 ms, cold ≤ 320 ms, PSS with a typical
  document ≤ 150 MiB, each app's numbers rows of `ci/budgets.tsv`
  (roadmap M0.391); the stricter of these and R16.1 governs (SP-5,
  SP-22; R16.3).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.32; M0.142; M0.391; ESC-2 | in force; not met until M0.142 | performance.time-behaviour | major | test: boundary |
- **R22.10** [A] A widget changes its look per frame only from
  `add_tick_callback` or an `adw::Animation` (respecting
  `enable-animations`), never from `timeout_add`; a tick callback does no
  I/O and builds no widget (FL-17; R20.4). *For apps on the library
  (decision 0393):* by construction, as R20.4's part says -- motion only
  by `atomos-motion`'s values through the library, no call for a
  duration or a curve, and no view run per frame.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M22.31; M22.103 | in force | performance.time-behaviour | major | test: scenario; inspection: no timeout_add that changes a look, by review |
- **R22.11** [A] An app that shows nothing changing commits no frames;
  spinners only while work runs (FL-5). A value that changes draws its
  change and nothing more: a scrollbar is shown when a person scrolls or
  moves over it, not when a number changes. GTK lays a window out again
  for a label's new text and makes up a motion at the resting pointer
  after it, which a scrolled window shows its scrollbar for; every window
  of a kit app stops that motion before its widgets see it
  (`atomos_desktop_kit::pointer`, roadmap M22.426: the System Monitor's
  Resources page drew its scrollbar at the refresh on the test laptop).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.6 | in force | performance.resource-utilisation | major | test: scenario, boundary |
- **R22.12** [A] Each app's reference interaction (scroll, open, search)
  is in the fluidity harness with zero dropped frames as its budget
  (FL-17; R20.3).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0225](../decisions/0225-the-fluidity-harness.md), amended 2026-12-21; M22.31; M22.103 | in force; not met until M22.103 | performance.time-behaviour | major | test: boundary, scenario |
- **R22.13** [A] (DQ-5 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)) Every app with user data autosaves a
  draft ≤ 2 s after the last edit and restores it without a dialog
  (ST-11). The Text Editor meets it at its default delay (stage 3 open)
  (roadmap M12.22, 2026-12-31): its draft's timer, 2 s by default, is
  armed to the millisecond at the first edit no draft holds, so that the
  write of a draft holding every edit begins within 2 s of it, also
  while the person types on; the status, not met until M22.119, speaks
  for the image editor alone.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-616; M22.25; M22.27; M22.119 | in force; not met until M22.119 | reliability.recoverability | critical | test: state-transition, boundary, fault-injection |
- **R22.14** [A] Every app ships its app profile, written by the build
  from the app's one description; every declared right is exercised by a
  test; no network unless declared with a reason; user files only through
  the document portal or the file chooser (SE-13, SE-6).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md), amended 2026-12-24; Q-595; M22.3; M22.43 | in force; not met until M22.3 | security | critical | test: decision-table, fault-injection |

  *Amended 2026-12-26* (block appprofile; Q-591, decision 0323): the profile is
  [the app profile](app-profile.md) -- `/usr/share/atomos/app-profiles/<app
  ID>.yaml`, the format `atomos-app-profile` read by its one reader -- in
  place of a `sandbox.toml` beside the app's manifest, which was a name, no
  format; its rights each carry a `Reason`.
- **R22.15** [A] An app's seccomp allow-list is regenerated from its QEMU
  trace; a new system call fails the build until the profile changes
  (SE-7).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md), amended by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md); M12.24; M22.3 | in force; not met until M22.3 | security.integrity | critical | test: fault-injection; analysis: the seccomp allow-list regenerated from the QEMU trace at the build |
- **R22.16** [A] Apps never shell out; programs start only through GIO's
  launching or D-Bus activation, helpers only through the sandbox
  helper's nested mechanism. Console's own window is sandboxed, and the
  host shell is started by the host-spawn service, as the person's own
  user service, its PTY handed over and its caller checked (SE-18); what
  the person runs in it is unconfined (R18.4; DQ-23, decided in the
  confinement architecture, Q-575, Q-576). glycin's loaders start through
  atomos's sandbox helper, changed in atomos's copy of glycin, never
  through bwrap (DQ-24 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)) (SE-15, SE-35).
  A picture a program must not trust is decoded by the decode helper
  started so, never in the program's own process (decisions 0235 and
  0247): GdkPixbuf's loaders and GDK's and GTK's functions that decode a
  file, a stream or bytes are refused by Clippy in every crate, rows of
  `ci/owners.tsv`, each proven live by the desktop kit's test
  `every_decoder_the_workspace_refuses_is_named_and_decodes_a_picture`
  (a check of class S, decision 0279; added 2026-12-24).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §3 "What the ban is about, and the one module it does not reach"; [0114](../decisions/0114-the-archive-manager-reads-archives-in-rust.md), amended by [0135](../decisions/0135-tar-and-zip-are-atomos-s-own.md); [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md), amended by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md); [0235](../decisions/0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md); [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md), amended 2026-12-23; [0246](../decisions/0246-the-document-scanner-s-pages-decoded-in-process-encoded-by-gdkpixbuf.md); [0247](../decisions/0247-the-decode-helper.md); Q-575; Q-576; Q-616; M12.24; M12.26; M12.58; M22.24; M22.26; M22.27; M22.112; M22.134; M22.140; M22.291 | in force; not met until M22.3 | security.integrity | critical | test: decision-table, fault-injection; analysis: Clippy's disallowed-methods and the lint stage's rule §3 starters |
- **R22.17** [A] Video and camera frames go through `GtkGraphicsOffload`
  with offload enabled (`GtkVideo`'s default is off) and nothing that

  defeats it (FL-7, ME-7). *For apps on the library (decision 0393,
  point 11):* video and camera frames come from the confined media
  worker (R22.18) as DMA-BUFs, and the app shows each in the library's
  external-buffer surface, a subsurface whose buffer the app forwards to
  the compositor without touching a pixel, so that the compositor can
  scan it out.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended by [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md); M22.9; M22.28; M22.33; M22.167 | in force; not met until M22.28 | performance.resource-utilisation | major | test: scenario |
- **R22.18** [A] (DQ-2 answered by Q-521, 2026-12-18, and decision 0118
  as amended 2026-12-29;
  *rewritten 2026-12-26*,
  [decision 0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md),
  the owner's atomos Media in GStreamer's place, D-20261226-2240) Sound
  and video play through atomos Media: FFmpeg's decoders of atomos's own
  build in the app's confined worker `atomos-media-host`, never in the
  app's process. The graphics card first -- VA-API through FFmpeg's
  hardware acceleration, its frames handed to the compositor as DMA-BUFs
  -- then FFmpeg's software decoders, AV1 by dav1d through libavcodec.
  Nothing converts a picture between the decoder and the compositor: a
  card's frame is handed on as it is, and a software decoder writes into
  the app's frame pool -- directly where it renders directly, by one copy
  otherwise -- whose slot reaches the compositor as a `wl_shm` buffer;
  a camera's DMA-BUF from PipeWire is handed to the compositor as it is. No app bundles codecs; never libvpx, OpenH264, libde265 or
  libaom for playback (ME-5, ME-10).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0111](../decisions/0111-the-sound-recorder-records-through-gstreamer.md), amended by [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md); [0118](../decisions/0118-one-consent-for-everything-proprietary.md), amended 2026-12-24; [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), amended by [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md); [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended by [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md); Q-521; M3.77; M22.21; M22.28; M22.85; M22.146; M22.167 | in force; not met until M22.28 | performance.resource-utilisation | major | test: scenario, partition; analysis: the media module's package closure |
- **R22.19** [A] (*rewritten 2026-12-26*, decision 0399) What a program
  may decode is the build's component list: atomos's FFmpeg is built
  with only the listed containers, parsers, decoders and encoders, and no
  network protocol and no device, so what is not built cannot be reached.
  Each purpose's profile refuses by name what it does not take, and a
  format the build leaves out is refused at open with its name. The worker reads only the descriptors its app hands it, never
  a path or the network (ME-2).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0111](../decisions/0111-the-sound-recorder-records-through-gstreamer.md), amended by [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md); [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), amended by [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md); [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.21; M22.28; M22.84; M22.92; M22.171 | in force; not met until M22.84 | security.resistance | major | test: decision-table, fault-injection |
- **R22.20** [A] Apps record royalty-free by default, the Camera's video
  excepted (below). A stream no decoder of the image takes is refused at
  open with its name, never a generic "missing plugin" (ME-3, ME-4;
  roadmap M3.77). *Amended 2026-12-23
  ([decision 0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md);
  the owner, 2026-12-22, D-20261222-2343):* the Camera records on the
  graphics processor where it can, H.264 in MP4 where the card encodes
  it, a royalty-free format otherwise, and only in a codec the machine
  plays where it encodes one. **Amended 2026-12-24**
  ([decision 0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md)):
  by default an app records and converts to the format its purpose
  needs. **Amended 2026-12-29** (decision 0118 as amended; the owner,
  D-20261229-1147-10): every image carries the codecs under patent pools
  its hardware needs, in place of a project's consent to them (Q-521),
  which in turn replaced DQ-2's `codecs:` choice.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0118](../decisions/0118-one-consent-for-everything-proprietary.md), amended 2026-12-24; [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended by [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md); [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md); [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md); Q-521; M3.77; M22.13; M22.30; M22.91; M22.146; M22.215; M22.299 | in force; not met until M3.77 | functional.appropriateness | major | test: decision-table, partition |
- **R22.21** [A] A player never requests a small PipeWire quantum;
  software decoders run with the fewest threads that keep real time;
  players report decoder, QoS drops and presented frames on their debug
  interface (ME-9, ME-13).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.21; M22.28; M22.33; M22.86 | in force; not met until M22.86 | performance.resource-utilisation | major | test: boundary, scenario |
- **R22.22** [A] The camera only through the Camera portal and PipeWire
  (ME-15).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended by [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md); M22.30; M22.44; M22.178 | in force | security.confidentiality | critical | test: decision-table, fault-injection |
- **R22.23** [A] Scanning only through `de.ts13.atomos.Scanner`; pages arrive
  as file descriptors and are streamed; devices that scan lossy only are
  shown as such; every device error is a translated sentence saying what
  to do (SC-9 to SC-11, SC-21).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); M22.22; M22.25; M22.96; M22.148 | in force | functional.correctness | major | test: scenario, partition, fault-injection |
- **R22.24** [A] Settings loads a page's code when the page opens (SP-6).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.18 | in force | performance.time-behaviour | major | test: scenario, boundary |

**Compositor and shell**

- **R22.25** Every visual change is driven by the frame clock; animation
  time is the predicted presentation time; animations are pure functions
  of time in milliseconds (FL-1, FL-16).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.6; M22.241; M22.355 | in force; not met until M22.6 | performance.time-behaviour | major | test: property, scenario |
- **R22.26** Dispatch against a deadline from measured CPU and GPU time
  plus a margin; dispatch at once after idle; two frames in flight only
  above one refresh, never with scanout, VRR or tearing (FL-2, FL-19).
  The desktop's own motion -- the overview, its windows, the switcher,
  the handover -- is dispatched as the frame before it is shown, for the
  next blank it can make (roadmap M22.614): during it a client's commit
  or a pointer's move waits 0 or 1 refresh more than by the deadline,
  never 2, and, while the frames make their blanks, is shown at the
  latest at the second blank after it is made (`frame_clock`'s
  `during_a_passage_asked_ahead_a_change_waits_at_most_a_refresh_more`,
  for a change the next frame dispatched takes; the pointer's move is
  one by the cursor plane's own steps, tested in `kms::cursor::plan`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.6; M22.241; M22.358 | in force; not met until M22.6 | performance.time-behaviour | major | test: boundary, state-transition |
- **R22.27** No heap allocation per frame once warm; no file, network or
  D-Bus I/O and no fence waits on the main, render or KMS threads (FL-11,
  FL-12).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.6 | in force; not met until M22.6 | performance.time-behaviour | major | test: boundary, scenario |
- **R22.28** Only the KMS thread touches the DRM file descriptor; the
  cursor never waits for a scene frame (FL-8, FL-10).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0289](../decisions/0289-the-pointer-on-the-cursor-plane-committed-at-the-latch-s-deadline.md); M22.9; M22.102 | in force; not met until M22.9 | performance.time-behaviour | major | test: boundary, scenario |
- **R22.29** No damage, no render, no commit; exact `FB_DAMAGE_CLIPS` on
  every commit; frame callbacks only to visible surfaces on lit outputs
  (FL-5, SP-12, SP-14) -- and to the overview's component held ready while
  the overview is left, whose next showing leaves it no time to draw
  (R21.7's "The overview opens whole"; M22.738). That exception is the
  coordinator's ruling of 2026-12-29 on the block's review: kept, as the
  owner's "after an app is installed or the theme or a display changes it
  is made ready again" can be met only by drawing the hidden component,
  and a toolkit that draws only what changed asks for no frame at rest;
  answering only on a change the shell announces was weighed and not
  taken. Measured at rest, the component held ready woke not once in a
  minute, and the compositor no more often than without it
  ([0193](../measurements/0193-the-memory-of-a-desktop-session.md),
  amendment of 2026-12-29).

  What nobody sees is not read either (M22.827; findings speed-r12-2 and
  speed-r23-1): a surface of which nothing is seen on any head in the
  layout of the frame about to be composed -- covered whole by what is
  opaque above it, off every head, minimised, on a workspace not shown --
  keeps its newest buffer waiting, unread -- a DMA-BUF buffer, imported as
  it is made, not sampled --, the buffer it replaces released at once, and
  its commit asks no head for a frame; so does a surface seen in part
  whose damage since its last read lies wholly outside the part seen, its
  damage kept until it is read. The part seen is one pure function of a
  layout -- the heads, what is placed on each in order, each one's opaque
  region, a window laid to be seen whole (the overview's thumbnails; a
  captured window once one is, the block displaypower's item 3) counted
  whole -- reckoned from the buffers committed, the union over the heads
  (`desktop::seen`); the framepacing block reads it per head. What waits
  is read before the first frame whose layout shows any of it, ahead of
  the turn of reads as the focus's is. Read whatever is seen, as before: a
  window withheld, the pointer's image and a drag's icon, the overview's
  component held ready and the icons it reads ahead, a buffer changing
  nothing, a buffer committed again by the client it was last read from,
  which waits for it to draw on, and for a capture every placed surface's:
  a capture leaves out the surfaces of the trusted roles and those marked
  protected (`capture::leaves_out`), so it reads, and shows, the buffers
  such a surface or an ordinary window covers too. Presentation feedback
  of a commit whose surface nothing of is seen asks no head for a frame:
  it is told `discarded` when the surface's next commit replaces it, or by
  the next frame composed for anything else, as the callbacks of a surface
  nobody sees are held; a commit of a surface seen that composed nothing
  is answered -- its callback, its feedback `presented` -- by the head's
  unchanged frame at the blank its clock aims at, at most once a refresh.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.6; M22.9; M22.738; M22.827 | in force; not met until M22.6 | performance.resource-utilisation | major | test: boundary, property |
- **R22.30** An output that is off owns no timer and no frame clock; a
  pending frame waits for the power-on event (SP-13).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.9 | in force; not met until M22.9 | performance.resource-utilisation | major | test: state-transition |
- **R22.31** Every plane rejection is logged with its reason and counted;
  frame statistics from day one (FL-7, FL-15).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.6; M22.9; M22.31 | in force; not met until M22.9 | maintainability.analysability | major | test: scenario |
- **R22.32** The compositor is built with `release-compositor`
  (`panic = "unwind"`), catches panics per client dispatch, validates
  before it mutates, uses poison-tolerant locks and the pure-Rust Wayland
  backend (ST-8).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0318](../decisions/0318-one-build-for-every-image.md); M22.8 | in force; not met until M22.8 | reliability.fault-tolerance | major | test: fault-injection, scenario |
- **R22.33** Every per-client resource has a named quota constant with a
  test; `EMFILE`, `ENFILE`, `ENOMEM` and `EAGAIN` are never fatal (ST-7).
  A listening socket's failure after the first `accept(2)` of a readiness
  ends that readiness and is no refused connection: only a connection
  that waited is said refused, and it is served once descriptors are free.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0112](../decisions/0112-atomos-s-own-smithay-fork.md), amended 2026-12-21; [0221](../measurements/0221-the-refused-connection-test.md); M0.214; M12.9; M22.5 | in force | reliability.fault-tolerance | major | test: boundary, fault-injection |
- **R22.34** The public Wayland socket advertises no privileged global;
  each privileged global belongs to exactly one role. Shell clients are
  started by the compositor on a pre-connected socket
  (DQ-23, decided in the confinement architecture, Q-576; the clause that
  lets the compositor start them is CONTRIBUTING §15.16, granted by the
  owner as Q-641 on 2026-12-21; the clause of CONTRIBUTING §3 that lets the
  host-spawn service have the person's service manager start a shell is
  written there with the service, roadmap M22.24) (SE-16, SE-17). The desktop
  shell's components speak to the compositor through atomos's private
  protocol `atomos_desktop_shell_v1` (`atomos-wayland`'s `shell` module) on a second
  pre-connected socket, and are GTK `xdg_toplevel`s the compositor places
  and stacks by their role. The compositor offers no layer shell, as
  GNOME's does not (the owner, 2026-12-23 02:51, D-20261223-0251-2).
  *Amended 2026-12-24 (roadmap M22.227, block promptlayer):* another
  origin of a privileged connection beside those above: the protected
  dialog's (the Prompt role) is one end of a socket pair the login daemon
  makes for one live question and sends the compositor with the question's
  cookie, served only while that cookie is live; no unit is granted its
  role. The dialog is started by the system, not by the compositor (the
  study trusteddialog), so the compositor cannot hand it a pair; the rule's
  point stands -- a connection no other client can obtain -- since the
  daemon, which both reach as a peer the kernel names, makes it for that
  question alone.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §3 "What the ban is about, and the one module it does not reach"; CONTRIBUTING §15; [0222](../decisions/0222-input-methods.md), amended 2026-12-22; Q-576; Q-616; Q-641; M22.5; M22.12; M22.24; M22.71; M22.82; M22.90; M22.295 | in force | security | critical | test: decision-table, fault-injection |
- **R22.35** A privileged D-Bus or Varlink method checks its caller through
  a pidfd: the unit, not transient, its fragment under `/usr`, the pidfd
  alive after the check; never a bus name or a pid alone (SE-18).
  **Annotated 2026-12-22** (the owner, decision 0274): a unit of a person's
  own service manager, whose fragment and transience no system service can
  judge, and a program the person runs outside one, are granted a
  sensitive resource by the person's consent alone, asked through the
  trusted prompt and kept by the permission service -- never by the
  unit's name or group, and never by anything the person's processes may
  write. A system unit of the image keeps the rule whole.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); [0201](../decisions/0201-the-location-service.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); [0216](../decisions/0216-a-peer-s-identity-by-its-pidfd.md), amended 2026-12-23; [0219](../decisions/0219-the-compositor-s-privileged-interfaces.md), amended 2026-12-23; [0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); M12.34; M12.35; M12.63; M22.2; M22.10; M22.29; M22.126; M22.168 | in force | security.authenticity | critical | test: decision-table, fault-injection |
- **R22.36** `locked`, `LockedHint` and the release of the sleep inhibitor
  wait for a flip-completed lock frame on every output. While locked: no
  capture, whitelisted shortcuts only, no notification text, an empty
  clipboard. A dead lock client leaves a solid colour and is started
  again; only the lock-client role can unlock, and only after the login
  daemon's authentication succeeded (SE-20 to SE-24). *Amended
  2026-12-23 (decision 0303, the owner's choice of 2026-12-22):* the
  empty clipboard is literal: the clipboard and the primary selection are
  emptied when the lock engages, and none is set while locked. *Amended
  2026-12-29 (the coordinator, on block lockwiring's review; decision
  0297 point 3):* only the login daemon's word that the person is
  authenticated, given through the protected dialog, unlocks: the
  compositor holds every lock as its own as well and ends that hold on
  the word alone (`Session::person_authenticated`, whose caller the
  dialog's block 10-loginforms brings); a lock client's unlock ends its
  own lock alone. The lock screen of 06-lockclient1, once the daemon
  said yes to it, unlocks its own lock (`unlock_and_destroy`) and ends,
  and waits for nothing more: the screen unlocks once no hold is left,
  and the lock role is granted only in the train that carries the dialog
  too, so that no image locks without its unlock. While any hold is
  there the session is locked to the compositor's policy and to logind:
  `LockedHint` stays true until the last hold is gone. *Amended
  2027-01-01 (D-20261231-2118-6, the coordinator's ruling of 2026-12-31;
  block lockedshelltitles):* while locked the shell's components are
  told nothing of the desktop over `atomos_desktop_shell_v1` -- no window
  shown or gone, no title, no focus, nothing else the protocol carries
  --, so that the lock hides what is open from the shell's processes
  too; at the unlock each is told the desktop as it stands then, once,
  its newest state alone. The lock screen is not shown that protocol: it
  reads the session lock's global, the seat and the core globals, none of
  them withheld.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0303](../decisions/0303-the-selections-are-emptied-when-the-session-locks.md); M22.11; M22.16; M22.109; M22.819 | in force; not met until M22.11 | security.confidentiality | critical | test: state-transition, decision-table, fault-injection |
- **R22.37** The compositor never stores selection contents; capture always
  shows its indicator; trusted surfaces are excluded from every capture;
  password, PIN and sensitive fields never reach the input method (SE-25
  to SE-28, SE-31; *amended 2026-12-28*, decision 0222 as amended,
  D-20261227-2016: the desktop has no input method, and a sensitive
  field's copy still never enters the history). *Amended 2026-12-23
  (Q-648; decision 0303, items 6 and 7):* SE-26's "no clipboard history" gives way to the history of
  M22.161, under two guarantees: it is unreadable while locked (emptied
  when the lock engages, offered no selection while locked, data-control
  a privilege of its own shell role alone, never the lock's); and a
  selection marked sensitive -- its source offers
  `x-kde-passwordManagerHint`, or its client set it from a field
  `TextState::is_sensitive` names -- is never offered to it. Every
  atomos program that copies a secret from anything but such a field
  offers `x-kde-passwordManagerHint` with the value `secret`. *Amended
  2026-12-26 (the owner's clip-1, D-20261226-2101; decision 0303's
  amendment of that day):* an atomos program marks each copy of a
  secret it makes, from a field too, through the kit's one place
  (`atomos_desktop_kit::clipboard`: `copy_secret`, and `guard` on every
  password entry's Copy and Cut). The mark is the type's presence: the
  value `secret` is offered within the program alone, since GTK serves
  another program none of a type's bytes without a `/`, and no reader
  needs it. *Amended 2026-12-27 (clip-1 answered again,
  D-20261227-1526-43; decision 0303's amendment of that day):* the
  desktop's own browser marks the passwords it copies the same way and
  offers a password field's selection to the primary selection never;
  today's Chromium marks nothing on Linux and is named as such, with no
  work-around, until that browser stands (D-20261227-1526-16). The
  system clears a copied secret after two minutes, once for every
  program, and no program keeps a timer of its own (D-20261227-2253-3;
  built by `03-secretselectionend`). *Amended
  2026-12-27 (the coordinator's ruling):* the clipboard history's surfaces
  are excluded from every capture as the trusted surfaces are -- screen
  sharing and pictures never show what somebody copied --, by a question
  of its own asked of each role (`ShellRole::is_left_out_of_captures`);
  the history is no trusted surface otherwise. *Amended 2026-12-31
  (D-20261227-2253-3, the owner's cso-1 to cso-3; decision 0303's
  amendment of that day):* a secret is a password or a PIN, a key or a
  recovery key, a one-time code or its seed, a card number or its
  security code; an atomos program copies each through the kit's
  `copy_secret`. The compositor, in its one selection core and with no
  timer of any program's: unsets a selection marked sensitive two
  minutes after it became sensitive (`SECRET_KEPT_US`), as the lock
  unsets it; offers a primary selection set from a sensitive field to
  the client that set it alone; and passes a `receive` of a sensitive
  selection on only after a key or a button of the person's reached
  that client since it was offered the selection,
  else closes the descriptor unwritten and says so, once an offer. It
  may narrow the two for an offer, never widen them (`SecretTerms`): an
  end sooner than two minutes, a read after a key alone. It stores no
  selection's contents for any of it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0219](../decisions/0219-the-compositor-s-privileged-interfaces.md), amended 2026-12-23; [0222](../decisions/0222-input-methods.md), amended 2026-12-22; [0303](../decisions/0303-the-selections-are-emptied-when-the-session-locks.md), amended 2026-12-31; D-20261227-2253-3; Q-648; M22.5; M22.10; M22.14; M22.81; M22.83; M22.93; M22.161; M22.789 | in force; not met until M22.83 | security.confidentiality | critical | test: decision-table, state-transition, fault-injection |
- **R22.88** *(block focusbyinput, 2026-12-29; attack-r1's finding
  attack-r1-1)* A window gains the keyboard's focus by the person's act
  alone, judged by one rule in the compositor's focus code on every way to
  it: by the person's input on it or on the shell (a click, the switcher,
  the overview, a key binding); by an activation token made for the
  person's input and used before the person's next press of a key or a
  button or begun gesture, whatever it reached, handed before, with or
  after the window shows; as a dialog of
  the focused window, of that window's own client; by a component of the
  shell -- its request, or its own window as it shows; as the next window
  after the focused one closed, was minimised or left the workspace shown;
  as the window the person last had focused, given back once the windows
  of the last start are back -- each of which comes back without the
  focus until then (decision 0361, item 7, as amended 2026-12-29); and as
  the kiosk's program, the one client a kiosk serves. Mapping
  is no ground, nor is going full screen, and behind the lock no window
  gains it but as the next after the focused one went or as the window
  the person last had focused, given back. A window shown on no ground is shown without the focus,
  stacked beneath the focused window and the least recent of the windows,
  and marked as wanting the person's attention, which the shell is told;
  only the person's act raises and focuses it. The selections follow the
  focus unchanged (R22.37): a program in the background takes neither the
  keys the person types nor what was copied. **Annotated 2026-12-30**
  (finding foldtrainx-1): a request of the shell's that names an app
  raises a window of that app alone -- of a client whose process ran in
  that app's unit of the person's manager as it connected, read through
  its pidfd --, never a window that only set the app's ID; the shell is
  told each window's app so, and the switcher groups by it, so that a
  window of another program makes the app neither run nor come to the
  front. A program of the person's own that names a unit it asks the
  person's manager for is not held so; an app's confinement holds it. A
  window of no app's unit, as of a program started from a terminal, is
  shown in the dock and the switcher as a program of its own -- the
  windows of the process that made it together under one number the
  compositor never gives another process, the neutral program icon, and
  its newest window's own title, which proves nothing --, never under an
  installed app's name, icon or place, whatever ID it claims.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0303](../decisions/0303-the-selections-are-emptied-when-the-session-locks.md); [0361](../decisions/0361-every-window-comes-back-where-it-was.md); REQ-SEC-5; M22.7 | in force | security.confidentiality | critical | test: property, scenario, state-transition |
- **R22.38** (DQ-23, Q-576; its §3 clause with M22.3) Shell components are
  separate processes, restarted with backoff (100 ms to 5 s, at most 5 in
  60 s), then the built-in fallback and the emergency launcher; a UI
  process holds no state that is not in a daemon or on disk (ST-1, ST-2,
  ST-4).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md); Q-576; Q-616; Q-641; M22.12; M22.13; M22.90 | in force; not met until M22.13 | reliability.recoverability | major | test: state-transition, boundary, fault-injection |
- **R22.39** `Type=notify` and `WatchdogSec=20s` with a ping gated on
  progress (ST-9). The socket in systemd's file descriptor store; after a
  crash the compositor restarts into the locked state and the apps are
  started again automatically after the unlock, once a spike has shown
  that the store survives with `FileDescriptorStorePreserve=` on systemd
  257 (DQ-5 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20); ST-12).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0215](../decisions/0215-the-settings-daemon-without-glib.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-616; M22.8; M22.72 | in force; not met until M22.8 | reliability.recoverability | critical | test: state-transition, fault-injection |
- **R22.40** Robust EGL contexts, the reset status checked every frame, a
  full rebuild on reset, the software fallback when the GPU is gone
  (ST-13, ST-14).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.8; M22.133 | in force; not met until M22.133 | reliability.recoverability | major | test: fault-injection |
- **R22.41** Monitor configurations keyed by connector, vendor, product
  and serial; hotplug coalesced within 200 ms, at most 5 modesets per
  connector per second; windows return to their preferred monitor; EDID
  read by the fuzzed `read_edid` (ST-15 to ST-17, ST-20). *Amended
  2026-12-24 by [decision 0341](../decisions/0341-every-set-of-monitors-remembered.md):*
  a monitor is keyed by its vendor, product and serial, its connector
  only between monitors of a set alike in those three or for one with no
  EDID, since a dock numbers its connectors anew; hot plugs settle before
  anything moves (REQ-DISPLAY-5), and windows return to their place in
  each set (REQ-DISPLAY-6).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.9 | in force; not met until M22.9 | reliability.fault-tolerance | major | test: boundary, syntax, property |
- **R22.42** Never map an unsealed client pool (`pread` instead), never
  install a SIGBUS handler, never hold a Rust reference to memory another
  process can write, never `mmap` a client file descriptor outside
  `atomos-graphics` (US-6, US-7).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0112](../decisions/0112-atomos-s-own-smithay-fork.md), amended 2026-12-21; [0113](../decisions/0113-the-graphics-exception-crate.md), amended 2026-12-22; M12.9; M22.6 | in force | security.integrity | critical | test: fault-injection; analysis: the unsafe stage and review of atomos-graphics' raw module |
- **R22.43** GL effects only through `atomos-graphics`' safe effect API; no
  `dlopen`; no C compiled at build time (US-4, US-17, US-18).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0113](../decisions/0113-the-graphics-exception-crate.md), amended 2026-12-22; M22.1; M22.6 | in force | security.integrity | major | analysis: the deps stage (no libloading, no cc) and the unsafe stage |
- **R22.44** Compositor state and the GL context live on the main thread;
  only the KMS thread touches the DRM file descriptor; the KMS thread and
  the workers receive owned data through channels (US-19).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M22.9 | in force; not met until M22.9 | reliability.faultlessness | major | inspection: the compositor's threads and their channels, by review |
- **R22.65** The compositor is not dumpable from its first instruction: its
  program is laid executable and not readable by its person, so that the
  kernel starts it undumpable, and no process of the person's -- an app,
  a debugger, a core of it -- reads its memory, which holds every key
  typed in the session.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.228 | in force | security.confidentiality | critical | test: fault-injection, scenario |
- **R22.66** The compositor's environment is the one its unit writes,
  never the person's: it reads keymaps, cursor themes and fonts only from
  the image's own system paths, no path the person can write is read for
  any of them, and the person's settings choose only among the image's.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.228 | in force; not met until M22.228 | security.integrity | critical | test: decision-table, fault-injection |
- **R22.67** The compositor says in the journal, as it starts, what it
  draws with -- the renderer's name, the render node and whether that is
  the graphics card or the processor -- and says it at warning where it
  draws with the processor, so that a machine whose card has a driver and
  is drawn by the processor is seen. On the test laptop the hardware
  harness holds it: its `renderer` claim reads those lines, holds where
  each running compositor names a render node and Mesa says nothing of a
  shader cache, and leaves a machine drawn by the processor unmet, never
  held; its `gpu` claim fails a session whose card's render engine did no
  work.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0263](../decisions/0263-the-hardware-test-harness.md), amended 2026-12-28; [0237](../measurements/0237-the-compositor-s-shader-cache.md); M22.33; M22.285 | in force; not met until M22.285 | maintainability.analysability | major | test: scenario |
- **R22.68** No compositor of atomos keeps a shader cache on disk: Mesa's
  disk cache is off (`MESA_SHADER_CACHE_DISABLE=true`), since a directory
  the compositor writes is one the person's apps, of the same account,
  could plant a shader binary in, and a warm cache brought the first
  frame no sooner ([measurement 0237](../measurements/0237-the-compositor-s-shader-cache.md)).
  It is said once, by the confinement of every compositor that takes its
  devices from logind -- the desktop's and the kiosk's, and the
  greeter's once it exists -- (`atomos_program_manifest::MESA_ENVIRONMENT`),
  and such a compositor's unit that says it in its own environment is
  refused.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0237](../measurements/0237-the-compositor-s-shader-cache.md); M22.285 | in force | security.integrity | critical | test: decision-table, scenario |
- **R22.83** Mesa's software rasteriser is named
  (`GALLIUM_DRIVER=softpipe`) only where a compositor may draw in
  software: the desktop's session is told it by its drawing unit's file
  only where the machine draws in software, and the kiosk's compositor,
  which has no drawing unit, says it itself. Mesa reads it only where it
  makes a software screen, never on a card's own driver
  ([measurement 0237](../measurements/0237-the-compositor-s-shader-cache.md)).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0237](../measurements/0237-the-compositor-s-shader-cache.md); M22.285 | in force | performance.resource-utilisation | major | test: decision-table, scenario |
- **R22.69 Whether a client answers.** The compositor asks a client
  whether it is alive (`xdg_wm_base.ping`) only where the person or the
  desktop waits for it -- a key or a button sent to it, a window asked to
  close -- never on a timer, and once until it answers; an answer counts
  only for the serial last sent, and a client that has not answered
  within 5 s (mutter's `check-alive-timeout`) does not respond. Each
  change of the verdict is a structured line of the journal.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md), amended 2026-12-27; M22.283 | in force | reliability.fault-tolerance | major | test: state-transition, boundary, property |
- **R22.85 An app that does not respond.** The windows of an app that does
  not respond (R22.69) are darkened by a third and the close dialog is
  shown over the focused one, with Wait, the default, which asks again,
  and Force Quit; a late answer brings the app back without input. A
  kiosk's program is said and shown as it is.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md), amended 2026-12-27; M22.283 | in force | interaction.user-error-protection | major | test: state-transition, scenario |
- **R22.86** Force Quit signals the client through the pidfd its
  connection named when it was accepted (`SO_PEERPIDFD`), never by a pid.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md), amended 2026-12-27; M22.283 | in force | security.integrity | critical | test: fault-injection, scenario |
- **R22.87** Only the close dialog's role sends the close dialog's
  requests of `atomos_desktop_shell_v1`; the compositor refuses another
  client's (`unpermitted`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md), amended 2026-12-27; M22.283 | in force | security.integrity | critical | test: decision-table, fault-injection |
- **R22.70 A part of the shell that does not answer.** A component of the
  desktop shell the compositor waits for -- its surface due to show: the
  overview opened, the switcher's list shown, the close dialog told a
  window -- and that has not answered within R22.69's bound is ended
  through the pidfd its connection carries, its connection closed, and
  started again with R22.38's backoff, the compositor's own fallback
  serving meanwhile. The lock screen and the banners' component are ended
  and started again so only once each is a unit the service manager
  starts again -- before that, ending a lock screen could leave the
  session locked with nothing to unlock it --; until then each is said to
  the journal and asked again at its next input.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0232](../decisions/0232-the-compositor-draws-the-overview.md), amended 2026-12-27; M22.283 | in force; not met until M22.283 | reliability.recoverability | major | test: state-transition, fault-injection, scenario |
- **R22.71 Direct scanout.** Where the scene's topmost element covers an
  output whole, opaque, unscaled and untransformed, with nothing above it
  but the pointer on its own plane, the compositor puts the client's
  DMA-BUF on the primary plane once an atomic `TEST_ONLY` commit accepts
  it, counts every refusal with its reason (R22.31), and tells the frame
  clock the frame was made without a copy (R22.26); it composes again
  from the frame the condition fails. A `wl_shm` buffer is never scanned
  out.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.5; M22.9; M22.70 | in force; not met until M22.70 | performance.resource-utilisation | major | test: decision-table, scenario |
- **R22.72** The compositor holds for an input method the focused text
  field's newest state alone, and sends it where the input method's
  connection has room, never a history of the field's commits: an app
  that commits many times in one dispatch ends no input method, and one
  that reads slowly, or not at all, is told the newest state when it
  reads.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0222](../decisions/0222-input-methods.md), amended 2026-12-22; M22.14; M22.301 | in force; not met until M22.301 | reliability.fault-tolerance | major | test: boundary, fault-injection |
- **R22.73** The compositor's event loop (`atomos-event-loop`) takes
  signals only in a process of one thread, and its signal source gives
  back, when it ends, the signal mask it found.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended by [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md); M0.244 | in force; not met until M0.244 | reliability.faultlessness | major | test: state-transition, fault-injection |
- **R22.74** A dispatch of the event loop that fails ends the loop: the
  loop runs nothing after it and returns the source's typed error, as its
  error's `source()`.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md), amended by [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md); M0.244 | in force; not met until M0.244 | reliability.fault-tolerance | major | test: fault-injection, property |
- **R22.82 A client's dispatch is bounded.** A client's dispatch that has
  used `quota::DISPATCH_TIME` of the compositor's processor time is cut:
  the deadline's thread shuts the client's socket for reading and the
  client is disconnected, so that no client holds the compositor's thread
  more than an eighth beyond the budget, a dispatch armed while the
  thread waited included; a dropped deadline ends and joins its thread.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M0.289 | in force | reliability.fault-tolerance | major | test: boundary, state-transition |

**Session, login and power**

- **R22.45** The first frame comes first: no non-essential service starts
  before the session's first commit; no unit on the login path waits for
  the network (SP-3, SP-4).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.16; M22.32 | in force; not met until M22.16 | performance.time-behaviour | major | test: scenario, boundary |
- **R22.46** Every app runs in its service in `app.slice`; desktop
  infrastructure, portal back-ends included, in `session.slice`;
  background work in `background.slice` or with `CPUWeight=idle`;
  `user.slice` weighted over the system's background work (SP-8, SE-1).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md), amended 2026-12-23; M22.3; M22.107; M22.134 | in force; not met until M22.107 | performance.resource-utilisation | major | test: scenario |
- **R22.47** The compositor's and the greeter's `oom_score_adj` are set
  for them (`OOMScoreAdjust=` of their system units, DQ-3), and the KMS
  thread's realtime priority is granted on the compositor's request after
  checking the caller's unit and that the thread is the caller's, as rtkit
  does: `SCHED_RR` 1 with `RESET_ON_FORK` and `RLIMIT_RTTIME` (DQ-4 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)); nothing relies on `OOMScoreAdjust=` in a user unit (ST-10,
  FL-10). The grant is `atomos-realtime`'s, a program of its own on
  RealtimeKit's interface, which the sound server's data threads ask too
  ([decision 0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md),
  in place of the login daemon and its Varlink interface).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), amended by [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md); [0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md); Q-616; M22.16; M22.100; M22.102; M22.150; M22.182 | in force; not met until M22.16 | reliability.availability | major | test: decision-table, fault-injection |
- **R22.48** Lock before sleep ≤ 200 ms with the flip waited for; the
  first frame after resume is the lock screen. (DQ-6 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)) An alarm
  wake is a dark resume followed by power-off, unless a `shutdown` block
  inhibitor is held: then the alarm is re-armed and the machine suspends
  again (SP-15, SP-18).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); Q-616; M12.35; M22.11; M22.16; M22.109 | in force; not met until M22.109 | security.confidentiality | critical | test: state-transition, boundary, fault-injection |
- **R22.49** A discrete GPU is never kept awake (SP-21).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.33 | in force; not met until M22.33 | performance.resource-utilisation | major | test: scenario |
- **R22.50** A compositor's non-zero exit or signal is a crash: the
  journal, a core, a counter (ST-28).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.16 | in force; not met until M22.16 | maintainability.analysability | major | test: fault-injection |
- **R22.51** The image boots with `cgroup_favordynmods=true`
  (**built 2026-12-28, waits for review and stage 3**, appstartpath, the owner's D-20261227-0040:
  a word of the image builder's line for every machine whose
  configuration sets up a desktop session,
  `atomos_config::expectations::DESKTOP_COMMAND_LINE`, and the claim
  `desktop:cgroup/favordynmods` on the own options of the running
  desktop's control group hierarchy;
  [measurement 0216](../measurements/0216-the-start-of-an-app-stage-by-stage.md)
  holds both sides in boots alternated with and without it, and names
  the laptop's figure for QA's next round).
  Trusted session services are system units with `User=` (DQ-3, decided
  in the confinement architecture for every one of them, Q-576, after a
  spike showing that a `PAMName=` system unit gets the logind session
  `TakeDevice` needs). The user manager reads units only from the image, and
  trusted units inherit no loader or module paths (SE-4, SE-14).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-576; Q-591; M22.3; M22.16 | in force; not met until M22.3 | security.integrity | critical | test: decision-table, fault-injection; analysis: the image's command line and units |
- **R22.63** *(decisions 0238 and 0239, D-20261224-0540; block
  appsondemand)* No app starts at login: the session's target wants no
  unit, and an app's unit is started by the session bus when the app is
  used -- by a launcher, a file opened in it, another program's
  activation -- running the app as a `GApplication` service
  (`--gapplication-service`), which shows the window its call asks and no
  other. An app the person closed stays closed: no unit starts an app
  again once it ended, and an end by a fault is said in the journal by
  its service manager (D-20261223-0423-2) until the session's one restart
  form is decided.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md); [0239](../decisions/0239-every-app-is-activatable-by-its-own-unit.md) | in force | performance.resource-utilisation | major | test: scenario |
- **R22.64** *(block inflightdescriptors, 2026-12-28)* No app of the
  person's stops the session's programs from passing descriptors. The
  kernel counts the descriptors a user's processes sent over Unix sockets
  and nobody read yet, one count for every process of the user and every
  user namespace that maps the same ID, and refuses a sender the count has
  passed its own soft limit of open files (`ETOOMANYREFS`, unix(7)); one
  process brings it to its hard limit and one message's 253 at the most,
  and others add nothing ([measurement
  0497](../measurements/0497-descriptors-in-flight-per-kernel-user.md)).
  So an app's unit holds its open files at `LimitNOFILE=1024:16384` --
  Chromium, the largest asker measured, raises its own soft limit to
  16,384 and takes its hard limit where that is lower -- and every
  program of the session that must go on passing descriptors -- the
  session manager, the shell's parts, the clipboard history, the person's
  service units, the sound server's -- runs at 65,536, above 16,384 and
  253; the compositor at more again; and the Console's host, whose shells
  are the person's own programs, at an app's. The unit writer states each
  limit from its constant, and asserts the order when it is built.

  What a broker passes, a peer that never reads would leave on the
  broker's own count: the compositor writes a message carrying
  descriptors to a client only while at most one message's worth, 253,
  passed it stays unread there (`atomos_syscall::net::Unread`, read with
  `SIOCOUTQ`); only while the client's holder -- its process, or its
  sandboxed app's instance, whose processes count together, as for its
  connections -- holds at most 1,024 so over all its connections, served
  and ended alike; and only while the clients of its part hold at most
  theirs: the apps 11,324, the shell's roles 5,060 -- every role's two
  sockets at a message's worth --, together 16,384 (the coordinator's
  ruling of 2026-12-30 16:50). A message held back waits in the
  compositor's own queue for that client, 16 at most, past which that
  client alone is ended, whatever its sends wait for. A part's bound
  reached is put down to that part's holder that holds the most, its
  connection that holds the most ended, and said in the journal with how
  many it held -- the program that holds the descriptors, named as far as
  the compositor can read it --; never to another holder, and to none
  where that holder holds it all in connections ended before: their
  sockets are kept, what they hold counted, until their peers read or
  closed, and their places among their holder's connections with them.
  A holder at its own bound waits alone. A client is seen to have read as
  each turn begins, before its requests are answered, so that a client
  answered at every turn is seen all the same.

  So what holds: one process, or one sandboxed instance over any number of
  processes and connections, leaves at most 1,024 unread on the
  compositor's count, and the other apps pass on beside it; no app's
  hoard touches the roles' part, so that the shell's parts, the lock
  screen among them, are passed what they ask and never ended for what
  waits by any app's hoard -- only by their own unread past theirs. What
  does not: ten holders hoarding at once -- a program that forks, each
  child a process of its own, or ten instances of an app -- fill the
  apps' part, and then every app's sends wait until they read or close,
  an app with more than 16 waiting ended; until each app counts as one
  holder whatever its processes (M22.313) and runs as a kernel user of
  its own (M22.3).

  The kernel's own refusal of the compositor, where other programs of
  the person hold the count, ends no client by itself: its flush keeps what it could not pass for that
  client until the count falls, unless more than the display queues for
  one, 1 MiB or 64 descriptors, waits meanwhile. The bus is to hold the
  same bound of its own:
  with an app's most, 16,637, the two brokers' 16,384 each stay below
  65,536, so that the session's programs are never refused. Its wait for
  a connection's reading is an edge of the kernel's -- the peer's read of
  a socket that has room changes nothing `poll(2)` reports (measurement
  0497, case I: `poll(2)` asked for room answers at once, 96,697 times in
  0.1 s, while 200 descriptors lie unread; epoll's `EPOLLET` is told once
  at each read) -- so it comes with the broker's one wait on epoll (roadmap
  M22.108); atomos-bus is on no image before it.

  Left: a limit keeps no app from another: until each app runs as a
  kernel user of its own (M22.3), an app that hoards stops another app's
  passing as well -- another app's window, whose buffers are descriptors,
  among it. The bus's own bound, above, until M22.108. Debian's
  `dbus-daemon`, the person's session bus until
  atomos-bus replaces it (decision 0228), raises its own soft limit to its
  hard one, 524,288, so that an app's hoard of its own does not stop it;
  but it has neither bound: an app's connection that never reads makes it
  carry what it passes there on the person's count, up to its 524,288 and
  past the session's 65,536 (measurement 0497). Which program holds a
  refused sender's count the kernel does not say: it keeps one count for
  the user (`user_struct`'s `unix_inflight`), and no interface reads a
  process's share -- `/proc/<pid>/fdinfo` tells nothing of a socket's
  queue, and `sock_diag` (`UNIX_DIAG_RQLEN`) a socket's queued bytes
  alone, no descriptors; so a refused app is told nothing more than
  `ETOOMANYREFS`, and only the compositor names the client it puts a
  bound down to.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0152](../decisions/0152-layer-isolation.md); [0497](../measurements/0497-descriptors-in-flight-per-kernel-user.md); M22.3 | in force | reliability.availability | major | test: boundary, fault-injection |
- **R22.75 The session's start.** The compositor that is its session's
  display server starts the session's target itself, through the service
  manager that runs the session's units, once it serves and every monitor that is on
  has presented its first frame after the mode set -- at once where no
  monitor is on or the session is away from the front; a monitor gone
  before its first frame is waited for no longer, and one that joins
  meanwhile delays nothing. No path unit or other watch of the runtime
  directory starts the session
  ([measurement 0364](../measurements/0364-a-path-unit-misses-a-socket-in-a-directory-made-anew.md)).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md), amended 2026-12-27; [0364](../measurements/0364-a-path-unit-misses-a-socket-in-a-directory-made-anew.md); M0.203 | in force | reliability.availability | major | test: state-transition, scenario |
- **R22.76 The session's end.** The compositor ends alike on SIGTERM and
  SIGHUP, as logind's scope sends both, by its one end, and exits with
  status 0.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M0.200 | in force | reliability.availability | major | test: scenario, state-transition |
- **R22.84** At its end, the compositor that is its session's display
  server takes its public socket away, so that nothing more connects to
  it, has the service manager that runs the session's units stop
  `graphical-session.target` -- which stops every app -- and waits up to
  5 s for the apps to leave before it gives the screen back; a
  compositor nested in a person's session leaves that session's target
  as it is.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M0.200 | in force | reliability.availability | major | test: scenario, state-transition |
- **R22.77** At the session's end the desktop shell's components stop
  first, behind the handover frame, where neither they nor the apps show:
  the compositor, its content concealed, tells its service manager that
  it stops, which stops the shell's units bound to it; then it waits for
  the apps alone, the shell's clients counted in no wait and no message.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md), amended 2026-12-27; M0.209 | in force | interaction.user-engagement | minor | test: scenario |
- **R22.78 The end waits for held work.** When a logout is asked while an
  app holds it off (R23.15: `Unsaved`, `Writing`), the session asks the
  person first, listing the apps that hold it and why, as gnome-session's
  end-session question does, and ends only by the person's answer; a
  shutdown or a restart is held off by logind's `shutdown` inhibitor in
  the same way. Nothing a person has not saved or an app is writing is
  lost to a logout or a shutdown the person did not confirm.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md), amended 2026-12-25; M0.208; M22.94 | in force; not met until M0.208 | integrity | critical | test: state-transition, decision-table, scenario |
- **R22.79 An app nobody sees is frozen.** The compositor's visibility
  decides, and systemd's own freezer acts on the app's unit
  (`FreezeUnit`), with no other writer at the control group; never an
  app that plays or records, holds the Background grant or has a D-Bus
  call open. A frozen app is thawed within a measured bound before it is
  shown or called.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.296 | in force; not met until M22.296 | performance.resource-utilisation | major | test: state-transition, scenario |
- **R22.80 Every valid desktop entry starts.** The dock and the search
  show and start every valid desktop entry -- the image's, a
  development environment's exports, a person's own under
  `~/.local/share/applications`, an entry that is not D-Bus activatable
  among them -- through the one launcher; an entry's `Exec` is expanded
  by the Desktop Entry Specification's field codes without a shell, and
  its startup notification is bounded by a deadline. No launcher of the
  desktop shell, the kit or Files filters valid entries out, but where an
  environment's export has the id of an entry of the image, the image's
  entry is shown and not the export (REQ-ENV-25). How an entry that is
  not D-Bus activatable is started -- the row names a unit of its own,
  which decision 0238's body and R22.16 do not allow today -- is decided
  with roadmap M22.282, which amends both.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md), amended 2026-12-24; M22.282 | in force; not met until M22.282 | functional.completeness | major | test: syntax, decision-table, scenario |

**Tests**

- **R22.52** Sandbox, lock and caller-check code carries breaker tests,
  each with a control that removes the check and shows the attack
  succeeding (SE §8).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md); [0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md), amended by [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md); M12.24; M12.26; M22.3 | in force | maintainability.testability | major | analysis: the breakers and their controls, by the test strategy's checks; inspection: by review |
- **R22.53** (DQ-7 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)) Every change on the frame path runs the
  vkms harness; a dropped frame in a reference animation fails it at
  60 Hz, and at 120 Hz once calibrated (FL-3; R20.3).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0225](../decisions/0225-the-fluidity-harness.md), amended 2026-12-21; Q-616; M22.31; M22.101 | in force; not met until M22.101 | performance.time-behaviour | major | test: boundary, scenario |
- **R22.54** (DQ-7 (Q-616, the research's recommendation, in the coordinator's disposition of 2026-12-20)) Hotplug tests use virtio-gpu heads through
  QEMU's D-Bus display; frame tests the test kernel's vkms (ST-15,
  FL-20).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-616; M22.31; M22.101 | in force; not met until M22.101 | maintainability.testability | minor | inspection: the hotplug and frame tests' displays, by review |
- **R22.55** A suspend test trusts the hypervisor's or the wall clock's
  view of sleep, never the guest's counters (SP-16).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0263](../decisions/0263-the-hardware-test-harness.md), amended 2026-12-23; M22.33 | in force | maintainability.testability | minor | inspection: each suspend test's oracle, by review |
- **R22.56** Reference media and scans are made by committed scripts or
  recorded once by the owner, with pinned hashes; nothing copyrighted is
  downloaded (ME, SC-13).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.7; M22.22 | in force | maintainability.testability | minor | inspection: each reference medium's script or pinned hash, by review |
- **R22.57** The compositor and graphics suites pass valgrind's memcheck
  on llvmpipe with zero errors and zero suppressions. Coverage on llvmpipe
  is necessary; the same suite on a real GPU is required, on the test
  laptop (DQ-8 answered by the owner, 2026-12-18 ~19:10: the test laptop runs the hardware tests) (US-9).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0113](../decisions/0113-the-graphics-exception-crate.md), amended 2026-12-22; Q-586; M22.6; M22.33 | in force; not met until M22.33 | reliability.faultlessness | major | test: scenario |
- **R22.81 Every protocol error is tested.** Every `<error>` of a
  protocol the compositor serves, from its pinned XML, is a requirement
  of its own, written from the XML by `atomos-wayland-scanner`, and a
  test of `atomos-wayland` provokes each and asserts the error sent; every
  test of the crate names what it verifies, and the compositor's fuzz
  target drives every protocol it serves -- linux-dmabuf, text input, the
  input method, the virtual keyboard and `atomos_desktop_shell_v1` among
  them -- against a baseline of the resources a client holds.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §7a; M22.294 | in force; not met until M22.294 | maintainability.testability | major | analysis: the conformance rule of traced tests and the fuzz stage; test: syntax, fault-injection |
- **R22.58** *(corrected 2026-12-22: the owner's Secret Service decision,
  option (c), replaces "secrets never travel on the session bus")* An app
  reaches its secrets through the standard Secret Service interface on the
  session bus, which the atomos keyring speaks itself (Q-366), so that an
  app needs no change. Each app sees only its own secrets; another app's
  are reached through the one consent dialog camera and microphone use (the
  one permission model), and a caller is known by its unit or its sandbox.
  The security boundary is the bus broker's policy -- no other connection
  hears the call -- and the per-app access; the interface's encrypted
  session stays because the standard's clients negotiate it (SE-34).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0242](../decisions/0242-atomos-s-own-secret-service.md); [0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); Q-366; M12.4 | in force; not met until M12.4 | security.confidentiality | critical | test: decision-table, fault-injection |
- **R22.59** A host-access app (Console, System Monitor, Files with
  Disks) uses its named profile and nothing broader (SE-35). **Amended
  2026-12-24** ([decision 0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
  point 2): Disks is an app of its own and holds no device access, so it
  has no host-access profile: every act of it is a call to the media
  service. "Files with Disks" reads "Files".

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md); M22.23; M22.24; M22.29; M22.126 | in force; not met until M22.3 | security | critical | test: decision-table, fault-injection |

**The scan service** (they move to its own rules page under
`docs/modules/` once it is named)

- **R22.60** One process owns a scanner and all its interfaces; the device
  tables are the single source and generate the udev rules; no sleeps as
  protocol; a USB error is never "timeout"; a cancel always leaves the
  device usable; quirks are table rows with a scenario each; no multicast
  listener without a decision, a fuzz target and a rate limit; network
  scanners' certificates pinned; synchronous code with threads, no async
  runtime; no resident timers (SC-5 to SC-23). DQ-1 is moot for 1.0:
  scanning until 1.0 is eSCL alone, over the network and IPP-USB, with no
  device driver ported (the owner, 2026-12-18); should a GPL driver come
  after 1.0, it lives in its own crate and process with its
  `ATTRIBUTION.md`.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md), amended by [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md); M22.22; M22.95; M22.96; M22.97; M22.130; M22.131; M22.141 | in force | reliability | major | test: scenario, fault-injection, syntax |

**The screen lock**

- **R22.61** *(decision 0340; the owner, 2026-12-24)* The screen lock
  cannot be switched off on a machine with a desktop session: no page,
  key, configuration or settings write turns it off, and only the idle
  lock's delay is chosen, within the bound the settings daemon's
  `idle::LockDelay` holds. GNOME's `org.gnome.desktop.screensaver
  lock-enabled` and `org.gnome.desktop.lockdown disable-lock-screen` are
  read, written and defaulted by no part of atomos: each is a `refused`
  row of `docs/desktop/settings.tsv`, an owned spelling owned by no one,
  and the lint stage's rule over the owned spellings (C-SPELLINGS-1,
  `atomos-conformance`) fails a string or a word of a crate's code outside
  its tests, or a line of a text under a crate's `data/`, that names
  either.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0340](../decisions/0340-the-settings-hold-what-a-person-changes-at-run-time.md) | in force | security | major | analysis: the lint stage's rule over the owned spellings, C-SPELLINGS-1 |

- **R22.89** *(the coordinator's ruling r144-2, D-20261230-1224-2;
  archreview-r145's finding R145-1)* "Locked" has one producer, the
  compositor's own lock state, which it serves as
  `de.ts13.atomos.Compositor.Lock`. logind's `LockedHint` is an output
  only: the compositor sets it, and systemd lets the session's owner set
  it without polkit, so nothing of atomos reads it. The lint stage's
  repository rule R22.89 (`atomos-conformance`'s `locked_hint`) fails a
  string of a crate's Rust that is exactly `LockedHint` -- the property's
  name, as a read of it or a `PropertiesChanged`'s match uses it --
  outside the files and directories its list names, each with its reason:
  logind's stand-ins and the tests that send the hint, the hardware
  harness's claim until it moves onto the typed client, and hotplug's
  presence until it is re-laid onto the compositor's lock interface.
  `SetLockedHint`, the setter, is no read.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | D-20261230-1224-2; M22.16 | in force | security | critical | analysis: the lint stage's repository rule R22.89 |

**Presentation pacing**

- **R22.62** *(decision D-20261224-0540, Wayland compatibility fully
  stable; desktopcompat G13, A13, B9)* A surface's content updates wait
  in a queue of their own, as `wl_surface.commit` in wayland.xml 1.26
  describes it, and apply in order: fifo-v1's barrier holds an update
  until the primary output's next frame has latched the one that set it
  -- one refresh at the most, and not at all for a surface no frame
  shows -- and commit-timing-v1's time holds it until the first frame
  presented at or after that time, the session waking for it with
  nothing else to draw; a synchronised subsurface's commits wait with
  their parent's update. At most `quota::CONTENT_UPDATES` updates wait a
  surface; one more ends its client with `no_memory` (R22.33).
  tearing-control-v1's hint is kept with its commit and every frame
  waits for the vertical blank until a fullscreen surface's own buffer
  is scanned out (direct scanout, M22.70): an asynchronous flip of a
  composed frame would carry no other plane's change and refuse the
  cursor's commits while it is in flight.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.5 | in force | performance.time-behaviour | major | test: scenario, partition |

## 23. Interaction patterns

*(extends §6b and §8; the owner, 2026-12-20: one user experience across
every app, modernised like current GNOME. The study behind it is the
desktop-unification research; GNOME's practice is read from the HIG and from
upstream's main branch, not from the HIG alone, which has not described the
newer widgets since 2025.)*

**Every app is polished** (Q-628: the owner, 2026-12-20, between about
21:40 and 22:19). The polish first asked of the Calculator applies to every
application of the desktop: easy to use, beautiful, a great app. It keeps
all of GNOME's standards, the HIG among them, and atomos's own, and an app
is not finished until it meets both.

The sections before this one regulate how an app is engineered; this one
regulates how it behaves in a person's hands, so that every app, now and
later, is one desktop with the others. Each rule is carried by the kit
where the kit can carry it, and held by a check of the test kit where a
test can hold it, so that a template that breaks a rule fails a test:

| Check (`atomos_desktop_testkit::`) | Rules | What it says is broken |
|---|---|---|
| `menu::violations(&window)` | R23.1, R23.2 | not exactly one primary menu button shown; primary buttons of the window (one per header that carries the menu, one shown at a time) that hold different menus; the primary menu's button, groups, items, access keys, settings in it, its standard group |
| `keys::violations(&application, &program)` | R7.3, R23.9 | a key of the whole table (`shortcuts::table`, the common rows first) the application does not have for its accelerated action, an unreadable key, and the vocabulary's check (`atomos_desktop_vocabulary::table::violations`): a reserved key, a key of two actions, an action in two rows, a key of an act in another act's row without an exception, a row of an act without the act's keys |
| `layout::conditions(&ui, &Breakpoint::ALL)` | R23.7 | a breakpoint at a width of its own |
| `layout::coded(&src)` | R23.7 | a breakpoint made in code, where the templates' check cannot read it |
| `layout::fits(&window, 360, 294)` | R23.7 | a window drawn larger than the smallest size, and every warning GLib, GTK or libadwaita logs while it is laid out there |
| `manual::missing(&manual, page)` | R23.11 | the app's page of the manual unwritten, not listed, or not `desktop/<app>`, in the manual's desktop directory. That the manual's desktop part lists the directory whole, every page of it claimed by a desktop machine, is not this check's: atomos-config's test `schema::desktop::the_manual_s_own_desktop_part_lists_every_page_of_its_directory_once` holds it |
| `operations::violations(&window)` | R23.1, R23.5 | a progress bar of the window's own, outside the operations indicator and without `.osd`; an indicator placed in a header bar that is in none; an indicator placed at a sidebar's bottom that is not in a split view's sidebar |
| `operations::fits_while_working(&window, 360, 294)` | R23.5, R23.7 | what `layout::fits` says of a window with an operations indicator while it shows work: the check's own, shown, then ended and waited out, so that the verdict does not hang on whether the window's own work outlasted the kit's one-second delay |
| `location::violations(&application, &window)` | R23.1, R23.4 | where the window has the kit's path bar: a path bar outside a header bar; a search bar, or a search entry outside the path bar, beside it; no action with `Ctrl+F` or with `Ctrl+L` |
| `properties::violations(&window)` | R6.6 | a property an atomos type declares with `explicit_notify`, on the window's live objects (the widgets under it, its list models' items and the objects of atomos types they hold), that changes untold, or is told where it did not change |
| `utility_pane::violations(&window)` | R23.7 | a split view the window holds, shown or not, that is neither the kit's utility pane's nor one holding the kit's sidebar (K9): a pane beside the content of the app's own |
| `sidebar::violations(&window, narrow)` | R23.1, R23.7 | for each split view the window shows: a sidebar header bar without the primary menu; at the narrow width, a split view not collapsed; a kit sidebar in a collapsed split view not in its page mode |
| `menu::context_violations(&menu)` | R23.18 | an open context menu held by a widget without a layout manager; given less height than its content asks; drawing no item; its last item's distance to its lower edge other than its first item's to its upper one |
| `pseudolocale::violations(domain, crate_directory, made)` | R9.8 | the window made in `en-XA`: a label ellipsized, or drawn past a widget that clips it; a message of the template shown in English |

An app makes them all in one call,
`conformance::violations(&PROGRAM, &application, made, crate_directory)`,
`made` making the main window as it first opens: first in the
pseudo-locale, that drawing closed before the next, then once for the other
checks, the window it returns with what they found. It takes the common
keys, the page and the table from the app's `Program`, and its templates,
code, translations' template and manual from its crate's directory;
it makes the narrow check twice, without work and with work shown in the
window's operations indicator, the sidebars' check with the window at
360×294, where every split view is collapsed by R23.7, and last the
properties' check, which changes the window's state.
Every app's window tests make that call on its main window and assert the
list empty (R15.3); the contract stage of `ci/legacy.sh` fails an app on
the kit whose tests do not. A departure a later step removes is asserted
as the exact list it causes, with the step named. A main view or mode the
main window does not open in is held at 360×294 by `layout::fits` in its
own test.

Every app's window tests make the second call as well,
`conformance::every_language(&PROGRAM, crate_directory, under, &views)`,
and assert its list empty -- or the exact departures a later step
removes, with the step named; the contract stage asks it as it asks the
first (R15.3). For each language the app's `po/LINGUAS` names, its
catalogue is compiled and bound to the program's domain, and each of
`views` -- a view's name and what makes its window, its long work over --
is made, held at 360×294 by `layout::fits` and destroyed before the next
is made; the image's catalogues are bound again at the end. A view whose
states are shown in one window -- a bar a document's state shows, a
page of a stack -- is held in each of them by
`conformance::every_language_in_states(&PROGRAM, crate_directory, under,
&made, &states)`: one window a language, each of `states` -- a state's
name and what shows it in the window -- shown in turn and held at
360×294, the window destroyed before the next language's is made (the
Text Editor's five info bars, 2026-12-26: a window a state made 230
windows where this makes 46, 475 to 524 seconds of the target's fifteen
minutes). What the states leave in the app is taken away after them --
the Text Editor's history, which the states' files and drafts enter,
cleared -- so that the target's later tests do not pay for it.

- **R23.1 Window layout and header bars.**
  - `AdwApplicationWindow`, its content an `AdwToastOverlay` at the root
    (the kit shows its toasts there), then `AdwToolbarView`. In a tabbed
    app the `AdwTabOverview` is the window's content, as libadwaita asks,
    and the toast overlay the root of what it shows closed.
  - Header bar, start: the toggle of a sidebar that can be hidden
    (`sidebar-show-symbolic`, `F9`, the content's header), then back and
    forward (only inside a hierarchy), then at most two creation or main
    actions, icon buttons with tooltips. A label only for the app's single
    defining action (Record, Extract, Open): a named departure from the
    HIG, as upstream keeps it.
  - Header bar, centre: an `AdwWindowTitle`, the view switcher, or, in an
    app of locations, the kit's path bar (R23.4).
  - Header bar, end, from the outside in: the primary menu, the operations
    indicator in its header placement (R23.5), then at most two toggles or
    menu buttons of the view: search, a utility pane (R23.7), the View
    Options (R23.4).
  - The window's controls are the desktop's, never the app's nor a
    setting's: the close button alone at the window's top right
    (D-20261223-0742, R21.7), in a language written either way. GTK lays a
    header bar's start at its right in a language written right to left, so
    `atomos-portal` tells every app that reads the Settings portal `:close`
    as `org.gnome.desktop.wm.preferences` `button-layout` in a session whose
    language is written left to right and `close:` in one written right to
    left, and the `button-placement` of `org.freedesktop.appearance` from
    the same controls, in place of what the person, a site or a vendor's
    default for a desktop set (`settings::controls`); the window's other
    parts mirror as GTK mirrors them. *(Amended 2026-12-26, roadmap M22.317:
    the controls followed the system's `button-layout` until then.)*
    Chromium is the one named departure until 03-chromiumbuild (R21.7).
    atomos's own UI library (the owner, 2026-12-26) is to lay the controls
    out by itself, at the top right in either direction, with no layout to
    read; until it does, the kit's header bars follow the portal's.
  - With a sidebar, the primary menu sits in the sidebar's header bar and
    the operations indicator, in its sidebar placement, at the sidebar's
    bottom, as Files has them. While the sidebar is hidden -- toggled off,
    or collapsed at the narrow width and not shown over the content -- the
    content's header bar shows the primary menu and a header-placed
    indicator at its end, and hides them again when the sidebar shows, so
    that one primary menu button is shown at a time and the work is shown
    in one place. A view with a header bar of its own (an empty page)
    carries its own primary menu button and header indicator. Every primary
    button of a window holds the same menu. A utility pane moves neither
    the menu nor the indicator.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md), amended by [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md); M12.14; M12.15; M12.17 | in force | interaction.learnability | major | test: scenario; analysis: menu::violations, operations::violations, location::violations and sidebar::violations in every app's window tests (the contract stage of ci/legacy.sh) |
- **R23.2 The primary menu.** One `GtkMenuButton` per window is
  `primary` (F10), with `open-menu-symbolic` and the tooltip and accessible
  name "Main Menu". Its menu is at most five groups, 3 to 12 items, in this
  order, each group present only where the app's workflow needs it:

  | # | Group | Items |
  |---|---|---|
  | 1 | View row | the zoom row, where the content zooms |
  | 2 | Windows | New Window (`Ctrl+N`, in every app: R23.9); in a tabbed app New Tab (`Ctrl+T`) |
  | 3 | Undo | Undo and Redo, where no header button or toast offers them |
  | 4 | Workflow | the app's own commands, verbs |
  | 5 | Standard | Preferences where the app has any, Keyboard Shortcuts, Help, About <App> |

  - The view row is one custom row drawn in place of items, the only row
    of group 1, and not counted among the 3 to 12 items; a custom row
    anywhere else is a failure (the test kit's menu check). The app draws
    it in a `GtkPopoverMenu` of its own, the primary button's popover,
    whose model the kit completes as it completes a button's own
    (`atomos_desktop_kit::menu::model`).
  - **The kit adds group 5** to the menu of every window's primary button,
    before the window is first drawn (`atomos_desktop_kit::menu`), from the
    `Program`: its wording and order cannot drift. A template holds groups
    1 to 4.
  - Every item has an access key, and its label is a command's label as
    R23.6 writes every one: no ellipsis, Preferences' and Export's alike.
  - Never in it: Quit and Close, which keys and the window's controls
    carry; a submenu; a setting -- a radio item or an action with a state
    -- which belongs in Preferences (R23.10) or beside the content
    (R23.4); a colour scheme.
  - **The actions apps offer on the file shown** (R23.17, decision 0329)
    are a group apart in an app that shows a file, just before group 5,
    which none of the above counts or holds: items running
    `win.file-action` (`atomos_desktop_kit::menu::FILE_ACTION`) with the
    app as their target, named in the apps' words without an access key,
    the rest under the one submenu **More Actions**; empty where nothing
    fits (the test kit's menu check holds it apart there alone).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md), amended 2026-12-24; M12.14; M12.15 | in force | interaction.learnability | major | test: scenario; analysis: menu::violations (the contract stage of ci/legacy.sh) |
- **R23.3 Tabs** only where a window holds several documents or locations
  of one kind that a person switches between: the Text Editor, the
  Calculator, each tab a workspace (the owner, 2026-12-20, 22:17), later
  Files and Console. None in Clocks, Sound Recorder or the Archive Manager
  (the owner, 2026-12-20). In a tabbed app:
  - `Ctrl+T` opens a tab, `Shift+Ctrl+T` reopens the last closed, `Ctrl+W`
    closes the tab and the window with its last (R7.1),
    `Ctrl+Page Up/Down` and `Alt+1`..`9` move between them. A terminal's
    tabs take `Shift` as its other keys do (R7.1): `Shift+Ctrl+T` opens
    one and `Shift+Ctrl+W` closes it, as GNOME Console's and GNOME
    Terminal's do, and none is reopened -- a closed tab's shell has
    ended; an app whose own keys are libadwaita's tab keys -- the
    Calculator's `Alt` with a digit writes a subscript digit, its
    display's `Ctrl+Home` and `Ctrl+End` move the cursor -- removes those
    from the tab view (`AdwTabView:shortcuts`) and says so in its key
    table;
  - below the narrow width the tab bar gives way to an `AdwTabButton` and
    `AdwTabOverview`;
  - a tab's menu follows the HIG: Move to New Window, Close last, and no
    "left" or "right" in its wording.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-627; M12.14; M12.15; M12.54 | in force | interaction.operability | major | test: scenario, state-transition |
- **R23.4 Search, find and view options.**
  - Search filters, find moves and highlights.
  - Enter in a search acts on what is typed. GTK says a search entry's
    text changed a delay after the last key (`search-changed`, 150 ms) and
    an Enter or a match's key (`next-match`, `previous-match`) at once, so
    a search that acts on its results at a key joins its entry through the
    kit's `search::Search`, which searches a text not searched yet before
    the key acts (`on_enter`, `on_next_match`, `on_previous_match`), and
    searches a text the app sets and acts on at once (`search_typed`).
    Every search of the desktop is joined through it; a search that ranks
    on every change of the text (`changed`), as the Text Editor's open
    popover and its language and encoding dialogs do, has its list of what
    is typed already. The lint stage's rule R23.4 (`atomos-conformance`)
    holds it: no crate joins a search entry's `search-changed`,
    `next-match` or `previous-match` but the kit's search module, no Enter
    of an entry the kit joins is joined by hand, and no interface
    definition binds a search entry's `search-changed`, or its keys where
    it binds no `changed` (added 2026-12-23: Weather's places picked
    nothing, the overview launched a result of the text before, and the
    Console found in the pattern before, after a key quicker than the
    delay).
  - In an app of locations (Files, the Archive Manager), search is the path
    bar's: `Ctrl+F` or typing turns it into a search of the location and
    below, its results listing where each is, Escape returns it, `Ctrl+L`
    edits the location as text. The kit's `location::PathBar` is that path
    bar, in the content header's centre: the location's crumbs -- the root
    crumb named and drawn as the app sets it (an archive's name and
    icon) -- the location entry and the search entry, one at a time, the
    search's toggle at its end. A crumb clicked or a location typed is
    asked of the app through its `navigate` signal, and a location the app
    does not have keeps the entry, marked as an error. The app's `Ctrl+F`
    and `Ctrl+L` actions call `search` and `edit_location`; typing in the
    content starts the search through the search entry's key capture
    (`set_key_capture_widget`); Escape in either entry returns the crumbs
    and empties the query. A crumb has the context menu the app gives the
    bar (`menu-model`), on a secondary click, a long press, Shift+F10 and
    the Menu key, and the app hears which location it is for through
    `setup-menu`, as the kit's sidebar says its items' (M22.739). The path
    bar sets no key but those two of a context menu, bound on its class as
    libadwaita's sidebar binds them: the app's table owns the rest
    (R7.3).
  - In an app of lists, a `GtkSearchBar` under the header bar, `Ctrl+F` and
    an `edit-find-symbolic` toggle once the list can hold more than a
    screenful, and type-to-search through `key-capture-widget` always.
  - In a document, find is a bar in the document: `Ctrl+F`, `Ctrl+G`,
    `Shift+Ctrl+G`, `Ctrl+H` to replace.
  - A list that orders names orders them in the desktop's one order of
    names, `atomos_matching::compare_names` (decision 0205, amended
    2026-12-25): numbers by their value, a dot before anything else, the
    letters by the one folding, then accents, case and leading zeros; a
    GTK list by the kit's sorter of names
    (`atomos_desktop_kit::order::names`) where `gtk::StringSorter` and
    `glib::CollationKey` would collate by the language -- so that `file2`
    comes before `file10` and `\u{E9}` stands beside `e` in every list
    alike.
  - View options -- sort, a flat or folder view, hidden files, the size of
    icons -- have their own control beside the content, as Files's View
    Options, and are remembered without a Preferences entry, each written
    when it changes (R8.3). The kit's `location::ViewOptions` is that
    control: a menu button at the content header's end whose menu is the
    app's, each item a stateful action of the app's (radio items for the
    sort, toggles for the rest).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.14; M12.18; M22.739 | in force | interaction.operability | major | test: scenario; analysis: location::violations |
- **R23.5 Long work** (the owner: "one central, Nautilus-like operations
  indicator, everywhere";
  [decision 0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md),
  amended by [decision 0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md)).
  Work that can outlast a second -- opening, loading, saving, extracting,
  testing, printing -- is an operation of the kit's
  `atomos_desktop_kit::operations`, and shown in one place, the kit's
  operations indicator. No modal progress dialog, no progress window and no
  progress bar of a window's own, ever.
  - **The model.** The application `program::application` makes is the
    kit's (R7.1); it carries the app's one `Operations`, a `gio::ListModel`
    of the operations shown, so that every window of the app shows all of
    its work. The app starts an `Operation` with `Operations::start`, its
    title (`Extracting “photos.zip”`) and its scope -- `Scope::View`, a
    look for a window's view, or `Scope::Write`, a change written -- says
    how far it is (`progress_in_bytes`, the bytes done of all it does,
    where it knows them; `progress`, a fraction, where it does not; none
    said is indeterminate) and what it does (`say`), and ends it whatever
    happens -- `finish`, `fail` with the
    reason in words, or `cancelled`. The person's Cancel cancels the
    operation's `gio::Cancellable`, which the work listens to.
  - **The indicator** (`operations::Indicator`) has two placements
    (R23.1): `header`, a button at a header bar's end that shows one pie of
    all the work -- the bytes done of all the bytes, an operation of
    unknown size weighing the mean known size; a spinner where nothing
    knows how far it is -- and `sidebar`, at a sidebar's bottom, which lists the first three
    operations with their pies and titles and an ellipsis where there are
    more. Either opens a popover of every operation shown, each with its
    pie, title, status and Cancel; an operation that has ended shows the
    icon of how it ended and says "Finished", "Cancelled" or why it failed.
    An operation is shown once it has run for one second (`DELAY`) and
    stays three seconds after it ends (`LINGER`), so that work under a
    second never flashes and a result can be read; the indicator shows
    while any operation is shown, and finds its app's operations from its
    window by itself. A named departure from the HIG, which shows a spinner
    only after about three seconds: one second tells the person sooner that
    something long runs, and nothing shorter is ever shown.
  - **The work outlives its window.** While any operation runs the
    application is held, and once work that writes is shown the session's
    end and the machine's sleep are held off ("Operations are running",
    R23.15's `Writing`) until the last of it has ended, as Files holds the
    logout; work under a second never asks the session to wait, and work
    for a view holds nothing off. As the app's last window shown hides or
    goes, the kit cancels its work for views -- reading, testing, opening
    something to show it, finding what an extraction would replace --
    whose result nobody is left to see, and never work that writes: an
    extraction, an addition, a deletion, a rename, a save runs to its end.
    Work that writes and ends while no window of the app is shown is told
    in one notification once the last operation has ended: one by its
    title and how it ended, several by their count; cancelled work, and
    work for a view, is not told. Quitting is not closing:
    `program::quit` (`Ctrl+Q`) cancels every operation still running once
    no window is left, and the app ends when the last has ended (R7.1).
  - **Closing asks while work writes** (the owner, Q-629;
    `operations::closing`). Closing the app's last window shown -- its
    close button, `Ctrl+W`, or quitting -- while work that writes runs
    asks first, in an `AdwAlertDialog` the kit connects to every window's
    close request, ahead of the window's own: "Operation Still Running"
    or "Operations Still Running", that the work can keep running after
    the window closes and a notification tells when it has ended, the
    work listed in the indicator's rows, kept current. **Keep Running**
    (suggested, the default) closes the window and the work runs on;
    **Cancel Operation(s)** (destructive) closes, then cancels every
    operation -- the close is the cause, so the window's close request runs
    before any work hears of the cancel; **Back** (the close response,
    Escape) keeps the window. With another window of the app open, or only
    work for a view running -- an app that only plays or shows -- the window
    closes unasked; work that ends while it is asked makes it moot, and the
    window's close is asked anew: it closes, or asks about work that writes
    started meanwhile. An app's own closing logic is its window's
    `close_request` override, which runs after the question, never a handler
    of its own connected to the signal.
  - **Results** are toasts with one action ("Show the Files", "Open the
    Archive"), a newer result's toast in place of the one shown; a
    destructive action that can be undone is an Undo toast, not a
    confirmation; a failure is said as R13.2 says it, and in the indicator.
    The view the work is for may show where it happens as an overlay on
    itself, a progress bar with `.osd`, beside the indicator.
  - **The dock** (the owner, Q4 and Q-629; `operations::launcher`): the
    model's aggregate is what the dock shows under the app's icon. The kit
    emits `com.canonical.Unity.LauncherEntry`'s `Update` from the
    application's object on the session bus, `application://<id>.desktop`
    with `progress` and `progress-visible`, while the indicator shows work
    that knows how far it is, in whole percent and only when the percent
    changes or the progress shows or goes; no `count`. The dock accepts it
    only for the app whose own unit sends it, the sender's process told by
    the pidfd the bus hands and the unit `atomos-peer` reads (roadmap
    M12.33, M22.385).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0140](../decisions/0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md), amended by [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md); [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md), amended 2026-12-23; Q-602; Q-629; M12.17; M12.32; M12.33; M12.39 | in force; not met until M12.33 | integrity | critical | test: state-transition, decision-table, fault-injection; analysis: operations::violations |
- **R23.6 Empty, loading and error states.** An empty view is the kit's
  `empty_state::EmptyState` (the owner, 2026-12-22; [decision
  0267](../decisions/0267-one-overview-shape.md)), one shape in every view
  of every app: a large symbolic icon, the title that says what is not
  there ("No Alarms"), and under it the one button that adds the first of
  it ("Add Alarm"), which opens the same add dialog as the header's "+" at
  its start. The app gives the words; the kit carries no text of its own.
  **A command's label** -- a button's, a menu's entry's (the primary
  menu's, a secondary menu's, a context menu's), a dialog's response's and
  a shortcut's name in the shortcuts dialog -- is written in title case
  (GNOME's HIG: every word capitalised but the articles, the
  conjunctions and the short prepositions within it, a figure and the
  symbol of a unit after it left as written ("10 × 15 cm"), held by
  `atomos_desktop_vocabulary::case`; amended 2026-12-28)
  with its mnemonic and never ends in an ellipsis, also where the command
  opens a dialog first ("Add Alarm", "Export Laps", "Save As", not "Add
  Alarm…"): one rule for every app, the shell and every language (the
  owner, 2026-12-22, 13:55 for buttons and 21:50 for menus; [decision
  0267](../decisions/0267-one-overview-shape.md)), stated here once.
  **A common act has one word** across the desktop (amended 2026-12-28):
  the vocabulary's catalogue (`atomos_desktop_vocabulary::acts`) gives
  each -- Open, Save As, Move to Trash, Search, Find, Select None, Back,
  Refresh, New Window, Print, Undo, Copy, Insert Emoji, Restart, Power
  Off, Log Out, Record, Stop Recording and the rest -- its name, which a
  shortcut says, its command with one mnemonic, which a button and a menu
  say, and its keys, and an app takes them from it (`Label::name_of`,
  `Label::command_of`), never worded again; a label, a menu's entry, a
  tooltip or an accessible name that writes an act in other words is a
  finding of every app's conformance test (`acts::misworded`). A thing
  several programs name has one noun (`atomos_desktop_vocabulary::nouns`:
  the shell's System menu, Dock; a noun joins once a program says it).
  Putting a new item in an app's list is "Add" with the item's noun ("Add
  Alarm"); "New" makes a window, a tab, a folder or a document. An act
  that always asks for a place is Save As, never Export; Save writes where
  the document already is. Undo and Redo name what they undo ("Undo
  Reset"). *Known breaks, 2026-12-28, each with its place and new word in
  the queued brief actvocabulary2:*
  acts the apps still word themselves (the Text Editor's "_Find/Replace",
  "_Open in Files", "Open in File Manager", the Console's "Enlarge Text",
  the Archive Manager's "_Open the Archive"), the Clocks' "New Alarm",
  "New Timer", "New Stopwatch" and "Export Laps", Files' and the Clocks'
  deletion toasts' plain "Undo", the Greeter's and the polkit agent's
  session acts, and the Document Scanner's several names of one act. A
  command that does something that cannot be undone asks first, in an
  `AdwAlertDialog` (R23.8), whatever its label says; the label promises
  no question, and the question says so in the desktop's one sentence,
  "This cannot be undone." (`atomos_desktop_vocabulary::finality`;
  amended 2026-12-28). The session's ends are the owner's exception: Log
  Out, Restart and Power Off ask only where an app's work holds the
  session's end off, and come at once where none does (the owner,
  2026-12-27 15:26, D-20261227-1526-19; [decision
  0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md)).
  Asking is the default; where an app offers the question
  as a preference -- the System Monitor's "Alert Before Ending or Force
  Stopping Processes" (upstream's `kill-dialog`), on unless turned off
  --, turning it off is the person's own explicit choice, and the
  command then acts at once (the coordinator, 2026-12-23). An ellipsis stays where text is cut off because it does
  not fit -- what GTK ellipsizes, and a list's mark that more follows (the
  operations indicator's) -- and in running text: a status ("Loading…",
  "Searching for Scanners…"), a hint, a sentence. The kit's
  `label::Label` holds the rule by construction: a label constant that
  ends in an ellipsis does not compile, and code sets a command's label
  only through the kit's `label` module, which takes a `Label` -- a
  dialog's responses, a button's label, a file dialog's accepting
  button, a toast's and a banner's button, a menu's entry and a
  submenu's, a shortcut's name, the About entry --, GTK's, libadwaita's
  and GIO's own ways to set one from a string refused everywhere else by
  Clippy (`ci/owners.tsv`). A button or an entry that shows a value or
  names a thing rather than a command -- the Calculator's decimal point,
  the Console's zoom level, the Clocks' weekday toggles, a camera by its
  name, a column, a button another app hands the panel in its own words
  -- is granted its place there, with the reason. The test kit's `label`
  check holds every app's declared menus, buttons and responses and
  every label its window holds to the rule, and no catalogue's
  translation of a command's label ends in an ellipsis: each app lists
  its labels (`messages::LABELS`) for its translations, whose check
  finds one and whose blessing drops one a catalogue adds. A status or
  a sentence keeps the translator's own punctuation. Another empty-looking view is an
  `AdwStatusPage` with a symbolic icon, a heading in title case and a hint
  that names the first action; a search without results says "No Results"
  in the list's place; a view that cannot be shown says what failed and
  what to do. A failed action is a toast, a lasting state a banner, a
  decision an alert (R13.2).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0267](../decisions/0267-one-overview-shape.md), amended 2026-12-23; M12.79; M12.89; M12.91 | in force; not met until M12.89 | interaction.user-assistance | major | test: scenario |
- **R23.7 Adaptive layout: one set of widths.** Every window works at
  360×294 (the HIG's phone size) in every view and mode, and sets that as
  its `width-request` and `height-request` -- no exception (the owner,
  2026-12-20): content taller than 294 scrolls below what must stay in
  sight, or folds into a compact form. It rearranges only at three
  widths, the one table of `atomos_layout::Breakpoint`, each a
  breakpoint written in a template. The widths are written in `sp`,
  libadwaita's unit, which a text-size setting would scale. The desktop
  has no such setting (decision 0393), so an `sp` is one logical pixel.
  The unit stays only because libadwaita's templates read it until the
  last app is ported. Conditions are on width alone: a height
  condition is added when an app needs one.

  | Name | Condition | What happens there |
  |---|---|---|
  | compact | `max-width: 400sp` | button labels become icons; a row's secondary actions fold into a menu; the header keeps its start action, title and menu |
  | narrow | `max-width: 600sp` | one pane: sidebars collapse, utility panes become bottom sheets, the view switcher moves to the bottom bar, the tab bar gives way to the tab button |
  | two-column | `max-width: 720sp` | content set in two columns side by side reflows into one |

  At 360×294 nothing is drawn beyond the window, and GTK and libadwaita
  warn of nothing: libadwaita's "exceeds … width" is a failure, not a log
  line. Every main view has a reference picture at 360×294.
  - **A utility pane** -- a pane beside the content that works on it, as a
    history, a folder or a document's properties do, and not navigation,
    which is a sidebar -- is the kit's one,
    `atomos_desktop_kit::utility_pane::UtilityPane` (the coordinator,
    2026-12-22, block utilitypane, roadmap M22.184), drawn of libadwaita's
    own widgets: beside the content above the two-column width, where
    whether it shows is the person's lasting choice, which the app keeps;
    over the content at its side at the two-column width, and a bottom sheet
    from the narrow width down, in both hidden until asked for and closed
    once used, by Escape, by a click on the dimmed content or by the sheet's
    close button, the focus going back into the content. It is a breakpoint
    bin with the kit's widths, laid out by the room it is given -- the
    window's width where it spans the window -- so that it changes at these
    widths and no other, with no breakpoint or setter an app could forget; a
    pane in another pane's content is laid out by the room that pane leaves
    it, as text and two panes are three columns (M12.22, amended
    2026-12-24). A pane that holds the focus as the width changes stays
    shown, the focus where it was. A window shows one pane over its content
    at a time, and no split view of its own (`utility_pane::violations`).
    Beside the content a pane is between 280 and 360 `sp` wide, a quarter of
    the width (`utility_pane::MINIMUM_WIDTH`, `MAXIMUM_WIDTH`,
    `WIDTH_FRACTION`); an app's pane asks for no more than 280 `sp`,
    which its tests measure. Its key (`F9` for the pane that affects the
    main view, R23.9) and its toggle in the header (R23.1) run the action it
    makes, whose state is whether it shows. Its content is the app's; the
    pane is a region named by its title for assistive technology.
  - Every mode includes long work shown in the operations indicator
    (R23.5), and every language the app ships: words differ in length
    from language to language, so labelled buttons side by side in a
    view's content stand in an `AdwWrapBox`, which sets them one above the
    other where a language makes them wider than the window (the Archive
    Manager's empty window was wider than 360 in German and fourteen other
    languages, 2026-12-26), and every app's window tests hold its main
    views at 360×294 in each language it ships, by the test kit's
    `conformance::every_language`, which the contract stage asks of every
    app on the kit (R15.3). A header's labels give way to icons at the
    compact width instead.
    - A bar of words and buttons over a view (an info bar) is laid out
      as `AdwBanner` lays out its title and button: its words and its
      buttons in an `AdwWrapBox`, side by side where they fit and the
      buttons below the words where they do not, the buttons in a wrap
      box of their own at the bar's end, and each button's label
      wrapping where one alone is wider than the window (the Text
      Editor's five bars were wider than 360 in 39 of its 46 languages,
      2026-12-26). An app shows `AdwBanner` itself where a bar holds one
      title and one button; the wrap box is for the bars it cannot hold.
    - Words that name a scale's ends stand under the scale in labels of
      their own, each wrapping within its half (a mark's label cannot
      wrap), and the scale's marks at its ends are bare; a scale whose
      ends are named spans its row under its title, as GNOME Settings'
      Color Temperature row is laid out (the Document Scanner's Compression row was wider than
      360 in 13 of its 44 languages, 2026-12-26).
    - A view whose state changes what it shows (a bar shown, a page of a
      stack) is held in each state: a stack as wide as its widest page
      measures its hidden pages too, and one made as wide as the page
      shown would hide a page that clips.
  - libadwaita lays a window out once more in the layout it leaves, at
    the size the next breakpoint takes over at, to draw the change: a
    pane hidden there -- an `AdwOverlaySplitView`'s sidebar is given
    what the content leaves, a few pixels at 360 -- takes any width
    without a warning, scrolled sideways (`hscrollbar-policy` `external`)
    where its own minimum is wider.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.14; M12.15; M12.18 | in force | interaction.operability | major | test: boundary; analysis: layout::conditions, layout::coded and layout::fits |
- **R23.8 Dialogs and sheets.** Only `AdwDialog`, `AdwAlertDialog` and
  `AdwPreferencesDialog`, which become bottom sheets on a narrow window by
  themselves; no dialog wider than libadwaita's defaults, and every child's
  minimum fits in 360; at most one dialog deep, a file chosen through
  `gtk::FileDialog`; a confirmation only where undo is impossible.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.14 | in force | interaction.operability | major | test: scenario, boundary |
- **R23.9 Keyboard** *(extends R7).* The kit installs the common keys
  (R7.1) and puts their rows first in the shortcuts dialog
  (`shortcuts::common`); each app's table adds only its own. The action
  names are uniform: `app.help`, `app.preferences`, `app.new-window`,
  `app.about`, `app.shortcuts`. *Amended 2026-12-28:* the desktop has one
  key table, the vocabulary's (`atomos_desktop_vocabulary`, without a
  toolkit, which the planned UI library takes over whole): each common
  act's keys (`acts`), and the one check of an app's whole table
  (`keys::violations`), which the test kit runs on every app's.
  - **Desktop-wide keys.** A key of an act means that act in every app:
    `Ctrl+O` Open, `Ctrl+S` Save, `Shift+Ctrl+S` Save As, `F2` Rename,
    `Shift+Delete` Delete Permanently, `Alt+Return` Properties, `Ctrl+A`
    Select All, `Shift+Ctrl+A` Select None, `Alt+Left`, `Alt+Right`,
    `Alt+Up` and `Alt+Home` Back, Forward, Up and Home, `Ctrl+L` Enter
    Location, `F5` and `Ctrl+R` Refresh, `Ctrl+N` New Window, `Ctrl+T`
    New Tab, `Shift+Ctrl+T` Reopen Closed Tab, `Ctrl+Page Down` and
    `Ctrl+Page Up` the next and the previous tab, `Shift+Ctrl+N` New
    Folder, `Ctrl+P` Print, `Ctrl+Z` and `Shift+Ctrl+Z` Undo and Redo,
    `Ctrl+X`, `Ctrl+C` and `Ctrl+V` Cut, Copy and Paste, `Ctrl+.` Insert
    Emoji (GTK's text widgets take `Ctrl+;` as well), `F11` Fullscreen,
    `Ctrl+plus`, `Ctrl+minus` and `Ctrl+0` the zoom; besides, `F9` the
    pane that affects the main view and `F10` the primary menu. Two keys
    mean one of two acts by the kind of app, which never has both:
    `Ctrl+F` Search in an app of items (it filters them) and Find in an
    app of a document (it finds within it); `Ctrl+H` Show Hidden Files in
    an app of locations and Find and Replace in an editor. `Delete` is no
    act's: it deletes what the focused view holds. A row named by an act
    binds all its keys.
  - **`Ctrl+N` is New Window in every app** (R23.2 agrees); an app's
    main new thing is New Tab, `Ctrl+T`, in a tabbed app, and has no key
    otherwise; Files' New Folder is `Shift+Ctrl+N`. Given up on
    2026-12-28: the Clocks' four adds, the Document Scanner's New
    Document and the Archive Manager's New Archive.
  - **App-local keys.** An app that does not do the act a key means may
    give the key a meaning of its own only where `table::EXCEPTIONS` names
    the app, the key and the reason: the Archive Manager's `Ctrl+plus`
    (Add Files); the Calculator's `Ctrl+O` (octal, the degree sign),
    `Ctrl+H` (hexadecimal), `Ctrl+0` and `Ctrl+minus` (superscripts),
    `Alt+Left` and `Alt+Right` (the history); the Text Editor's `Alt+Up`
    (move the lines up, beside `Alt+Down`); the System Monitor's
    `Ctrl+O`, `Ctrl+S`, `Ctrl+C` and `Ctrl+T` (open files and the
    signals, upstream's keys). The keys of New Window, Search and Find,
    Print and Refresh (`table::EVERYWHERE`) are never an exception's: a
    person presses them in any window. So the Calculator's π (`Ctrl+P`),
    √ (`Ctrl+R`) and Factorize (`Ctrl+F`) have buttons and no key, the
    Sound Recorder's Record is `R` beside Stop's `S`, and the Document
    Scanner's scan from the feeder is `Ctrl+2` beside the single page's
    `Ctrl+1`. A terminal takes an act's keys with `Shift` and `Ctrl`
    (`Shift+Ctrl+N`, `Shift+Ctrl+F11`; `table::shifted`, R7.1).
  - **Escape leaves or cancels, and never destroys**: it closes, ends a
    search, pauses; what it ended is not lost (the Clocks' stopwatch page
    pauses on Escape and leaves; its Reset offers Undo Reset). A row of
    `Escape` is named Cancel, Close, Leave, Pause or Stop
    (`table::ESCAPE_WORDS`); the Calculator's Clear Display, which clears
    what is typed, is its named exception.
  - **No key in prose.** A text that names a key reads it from the key
    table (the Text Editor's empty page, `keys::key_label`). *Known breaks,
    2026-12-28:* the Calculator's keypad tooltips ("Square [Ctrl+2]" and
    40 more) and the Text Editor's "_Wrap Lines Automatically (Alt+W)",
    each in the queued brief actvocabulary2.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.14; M12.15 | in force | interaction.learnability | major | test: scenario; analysis: keys::violations |
- **R23.10 Preferences.** An `AdwPreferencesDialog` exists only where the
  app has settings that change how it behaves across sessions: formats,
  devices, locations, an editor's behaviour. Never in an app: light, dark
  or colour scheme, accent colour, the interface's font, the clock's 12- or
  24-hour format, units, language, animations, or anything else the
  system's Settings owns (the owner: no per-app colour scheme). "Units"
  are the ones the system's Settings owns -- metric or imperial, the
  temperature's, the clock's. **Amended 2026-12-27** (CONTRIBUTING §5d
  rule 55, block quantities): a quantity's unit is no preference either.
  Every app writes a quantity by one fixed rule, in the base its thing is
  sold in -- memory in binary units (GiB), disks, files and what is
  stored or sent in decimal ones (GB), a network's rate in bits a second
  -- without a switch (Nick, 2026-12-27 15:26, D-20261227-1526-23,
  answering cl1-1; it replaces the coordinator's reading of 2026-12-22
  that binary sizes and rates in bits may be a preference). The System
  Monitor's four switches of GNOME's (memory in IEC, network rates and
  totals in bits) are gone; a disk's rate and a file system's size are
  decimal by the same rule (the coordinator, 2026-12-27; the brief had
  the disk rates follow the switches).
  View state is remembered silently where it is shown, never in
  Preferences: how a view draws what it shows -- a graph's scale, its
  curves, a chart stacked -- is the view's, in its view options. The
  dialog is `Program::preferences`, shown by `app.preferences` (`Ctrl+,`).
  *Note, 2026-12-23:* of the look, the system's Settings set only the
  background picture (R1.8; Nick, 2026-12-23 07:42, D-20261223-0742).
  The style, the accent colour and the interface's font are fixed, not
  settings the system's Settings own; an app still offers none of them.
  *Note, 2026-12-30* (ISO 9241-110:2020 §5.5.4.3; the coordinator's
  ruling, firstrun-1 (2) (a), D-20261230-1224-4): atomos keeps GNOME's
  resets of a setting to its original value and adds none, since the
  desktop never has more settings than GNOME (R1.8), and a reset a port
  finds in upstream comes with that port.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.14; M22.127; M12.126 | in force | interaction.appropriateness-recognisability | major | inspection: each app's preferences, by the interaction review |
- **R23.11 Help** (the owner, 2026-12-20; F1 to the program in a terminal, 2026-12-22, D-20261222-0425). There is no Help app. The one
  atomos manual is the only documentation, and each app has its page,
  `manual/src/desktop/<app>.md`, named by `Program::manual`. F1 and the
  menu's Help open that page of the manual installed on the machine (a
  terminal's F1 is the program's in it, R7.1: there Ctrl+F1 and the
  menu's Help open it),
  `/usr/share/doc/atomos/html/<page>.html`, in the person's default browser
  -- offline, with the manual's own search -- through `GtkUriLauncher`,
  which goes through the OpenURI portal where the app is confined. The kit
  looks for the page first: a machine without it says "The manual is not
  installed" in a toast, rather than a browser's "file not found". No
  online address is ever opened, and no app carries one. The manual stays
  English (Q2); the apps stay translated.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-528; M12.14; M12.16 | in force | interaction.user-assistance | major | test: scenario, partition; analysis: manual::missing |
- **R23.12 About** (the owner, 2026-12-20, Q3). The kit's
  `AdwAboutDialog`, laid out as every GNOME app's, the same for every app:
  - the app's name, icon and summary in the person's language, followed by
    "Part of the atomos Desktop.", and the website;
  - the release version alone, `0.1.0`, as every GNOME app shows its
    version (the owner, 2026-12-21: no commit beside it);
  - developer and copyright holder Nick Hildebrandt, "© 2026 Nick
    Hildebrandt", the name alone;
  - upstream's authors credited, as upstream's own about dialog lists them,
    and upstream's licence named beside the port's, with the year the port
    changed it (GPL-3.0 §5(a));
  - each library the app links -- GTK, libadwaita, GLib and Graphene for
    every app, and the app's own -- pointing at its Debian copyright file;
  - every licence readable offline: each notice links the text Debian's
    `base-files` installs under `/usr/share/common-licenses/`, never a
    page on the network (GPL-3.0 §0's "Appropriate Legal Notices");
  - troubleshooting information without anything of the person, under
    Troubleshooting's Debug Info, where GNOME apps keep it: the exact
    atomos -- its version, the commit it was built from and that commit's
    day (decision 0068) -- the versions of GTK and libadwaita and the
    app's identifier.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | CONTRIBUTING §11 "The atomos Desktop's licence boundary"; [0068](../decisions/0068-every-program-names-its-commit.md), amended 2026-12-20; [0103](../decisions/0103-the-desktop-s-licence-boundary.md); M12.14 | in force | interaction.user-assistance | major | test: scenario |
- **R23.13 Window state.** The compositor keeps every window's place,
  size, maximised, tiled or full-screen state, display and workspace, and
  gives them back when the app's window opens again, at every start and
  after a crash (the owner, D-20261224-1439-2; decision 0361,
  `crates/atomos-compositor/src/restoration`). Apps keep none of their
  own: no size keys in their schema, none in a session file, and the kit
  remembers nothing of a window's size. A window opens at its template's
  default size, and the compositor's first configure gives it its kept
  one. The `lint` stage refuses `window-width`, `window-height` and
  `window-maximized` in any app's `data/*.gschema.xml` (atomos-conformance's
  rule of R23.13), and one test of the compositor holds every app of the
  desktop's table (`atomos_programs::applications`) to it: a window closed
  at its size, or maximised, opens again so (`tests/restoration.rs`).
  - An app that restores a session of several windows keeps what each
    window showed -- its documents, tabs or folder -- and not its size
    (the Text Editor, the Calculator).
  - GTK apps' own session restore, through xdg-session-management, follows
    once GTK ships it (GTK 4.26, owed): the kit then names each main
    window in a session and tags each other window.
  - *For apps on the library (decision 0393; D-20261224-1439-2, every
    app's window back where and as it was at every start and after a
    crash):* what the app keeps of its windows is written when it
    changes, never only at close, which a crash would lose. Where a window lies -- its monitor,
    workspace, place and size, maximised, tiled or full-screen -- is the
    compositor's to keep, as Wayland gives an app no position: through
    xdg-session-management, under the window's restore name (D-20261224-1434-9).
    Which windows were open, with what each showed, is the app's session
    store's (`atomos-application`), its restorable state declared on the
    state's type and written about a second after the last change. So an
    app on the library has no `window-width`, `window-height` or
    `window-maximized` key, and each fact has one keeper. A doubtful
    restore is never mended silently: a window whose monitor or workspace
    is gone is placed and said, and a state that may be stale -- a draft
    older than its file's change elsewhere -- is said, and the person
    asked.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.14 | in force | interaction.operability | major | test: state-transition |
- **R23.14 The interaction review** *(extends R19).* Every porting record
  has a section "Interaction review": the app's header layout, primary
  menu, keys, breakpoints, search and long work, held to this section and
  to upstream main's current layout, each departure with its reason or
  fixed; and the app's main tasks and the evaluation of its interaction
  that CONTRIBUTING §7a rule 16 asks of an app's review, made as
  [the porting playbook](porting.md)'s step 8.3 says. It is written with the
  port, renewed at each upstream release (R19.3), and the coordinator's
  review of a port checks it as it checks the porting record.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | Q-628; M12.14; M12.126; [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), amended 2026-12-31 | in force | maintainability.analysability | minor | inspection: the porting record's interaction review, by the coordinator |
- **R23.15 Holding the session off** (the owner, Q-629;
  [decision 0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md)).
  An app holds off what would end or interrupt a person's work with the
  kit's `inhibit::Inhibitor`, and in no other way: no call of
  `gtk::Application::inhibit` of its own, and nothing asked of logind --
  the session holds an app's inhibitions and forwards them to logind for
  the machine, as GNOME's session manager does.
  - The reason says what is held off: `Writing` -- an operation that
    writes, a recording -- the session's end and sleep (GTK's LOGOUT and
    SUSPEND); `Playing` -- a video, music, a slideshow, a recording played
    back -- the screen's blanking and sleep (IDLE and SUSPEND); `Unsaved`
    -- a document with unsaved changes -- the session's end (LOGOUT);
    `KeptAwake` -- the person's keep-awake toggle in the quick settings
    (roadmap M12.41) -- the screen's blanking and sleep (IDLE and SUSPEND),
    held with no window: the person's choice is the session's, not a
    window's.
  - It is held through GTK's standard path, `gtk::Application::inhibit`,
    in the app's words and with the window it is shown in, and let go when
    it is dropped -- on every path, a panic's and the process's end among
    them. An app keeps it in its window's or model's state for exactly as
    long as its reason lasts.
  - The compiler refuses any other call of GTK's inhibit: `clippy.toml`
    lists `GtkApplicationExt::inhibit` and `uninhibit` among the
    `disallowed-methods`, and the kit's inhibitor alone says why in an
    `expect` (decision 0259 §14, in place of the `contract` stage's scan).
    Its tests read it back from the test kit's session manager fake
    (`session::Services`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0209](../decisions/0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md), amended 2026-12-25; [0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md), amended 2026-12-23; Q-629; M12.40; M12.41; M22.94 | in force; not met until M22.94 | integrity | critical | test: state-transition, decision-table, fault-injection; analysis: Clippy's disallowed-methods on GtkApplicationExt::inhibit and uninhibit |
- **R23.16 Label colours** (the owner, 2026-12-22; decision 0267). An item
  a person names -- an alarm, a stopwatch, a timer -- may carry a colour,
  one of libadwaita's nine accent colours (`AdwAccentColor`: blue, teal,
  green, yellow, orange, red, pink, purple, slate), kept by its word and
  marked with the kit's `colour::apply`. It shows as the item's title
  written in the colour (`.coloured`) and a small round swatch
  (`.colour-swatch`), both in libadwaita's standalone form of the colour,
  the form its own accent takes as text. No app defines colours of its
  own. The kit's tests hold every colour, as drawn, to libadwaita's
  standalone colour, in the light and the dark style, and its contrast: a
  title 4.5:1 at least on the window, a view, a card in the window and a
  dialog; a swatch 3:1 at least there and on a card in a dialog, where a
  coloured title is not written (libadwaita's red reaches 4.1:1 on it in
  the dark style). These ratios are legibility, part of the look, which
  stays libadwaita's (decision 0393 point 1): they hold a title readable
  for every person on every surface it is drawn on, and are no
  accessibility test (R1.5, withdrawn; the coordinator, 2026-12-26). A
  colour is never the only carrier of a meaning: the item keeps its
  name, by which a person and a test know it, and a colour adds to it. The palette is one type,
  `atomos-palette`'s `Accent`, beside each accent's sRGB bytes, which the
  kit draws by libadwaita's `--accent-<word>`; an item's live item carries its colour to the desktop shell
  (decision 0262's `colour`), whose top bar marks it with the kit's swatch
  alone, held to 3:1 on every fill of the bar's buttons, its text the
  bar's white (amended 2026-12-23; the type 2026-12-25, block onepalette).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0262](../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md), amended 2026-12-24; [0267](../decisions/0267-one-overview-shape.md), amended 2026-12-23; M12.79; M22.288 | in force | interaction | major | test: partition, boundary |
- **R23.17 Actions apps offer on files** ([decision 0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md)).
  Files's context menus, in one section after the menu's first, and the
  main menu of every app that shows a file -- the Text Editor, and a
  viewer or a player once ported -- for the file it shows, after the
  document's own items, offer the actions that take every file chosen
  and their number, by a fixed rule: the
  closest type first (the files' own, a type above it, a media type, any
  file), then by name; three in the section and the rest under **More
  Actions**; never ordered by use. An action named as one of the menu's
  own items, and every action of a name two share, is withheld and said
  once to the journal. No menu waits for an app: the declarations are
  read from the installed entries, each entry's file off the main
  thread, and an app that never answers holds up nothing.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md) | in force | interaction | major | test: partition, scenario |
- **R23.18 Context menus** (2026-12-26). A context menu is the kit's
  (`atomos_desktop_kit::menu::context`, opened by `menu::open` once GTK
  has built its content, its separators added: a menu shown before
  grows after, and GTK can lose the growth -- Files's menu under QEMU
  kept the size it was shown with): a `GtkPopoverMenu` without an
  arrow, at the start of the point it opens at -- the pointer's, or the
  view's own place where a key opens it --, made as it opens and taken
  away once closed or with its host; as it closes, the focus goes back
  to the widget that had it, or, where none had it, to the widget the
  menu is for. Its host is a widget whose layout manager
  presents it each time it is allocated (`menu::Host`: an `AdwBin`
  around the view, a `GtkBox` around the widget the menu is for, or the
  kit's sidebar, which holds its items' menus), as
  GNOME Files holds its menus by its view: GTK adds a menu's separators,
  and shows an item hidden while its action was disabled, after the menu
  is first shown, and a list, grid or column view or a text view
  presents no popover of another's, so a menu it held kept the height of
  its first showing, its last item cut and its lower margin gone. A key
  a view binds to an action its menu offers is bound on the host: GTK
  shows an item's key from the keys bound on the menu's holder and the
  widgets around it, not on its siblings. A widget that acts on losing
  the focus has a host of its own, which holds its focus controller, so
  that the focus going into its menu does not leave it (the Calculator's
  converter entries). Every app's test of its context menu finds it in
  its host as the kit finds it (`menu::shown`). The check
  `menu::context_violations` reads the geometry of a menu shown on the
  display, so it is made per open menu, not in
  `conformance::violations`: the kit's tests make it on the kit's menu,
  and the compositor's test on the kit's menu, opened by a key with its
  grab, at 1, 1.25 and 2, with the menu's rows on the screen -- an app's
  menu, which opens with a grab, is not shown on the widget tests'
  display, which grants a grab only to a press. A text field's own menu
  is GTK's: the desktop's QEMU test holds the Text Editor's first one to
  its picture. [The table of context menus](context-menus.md) lists, for
  every place in the apps and the shell, the menu a right click opens
  there or why none opens; a new place a person can right-click gets its
  row there with its menu.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md), amended 2026-12-24; M22.312; M22.739 | in force | interaction.operability | major | test: decision-table, scenario, fault-injection |
- **R23.20 One folding.** Every search and filter of the desktop matches
  through the one folding (`atomos_matching`; decision 0205), which drops
  every code point of Unicode's `Default_Ignorable_Code_Point` before a
  character is folded -- the soft hyphen, the zero-width space, the word
  joiner, the byte order mark, the marks of bidirectional text, the
  variation selectors, the tag characters, the Hangul fillers -- as
  `NFKC_Casefold` drops them, so that "bildschirm" finds
  "Bild\u{AD}schirm" as GNOME Settings does; the zero-width non-joiner
  and joiner are kept, for Persian's half space, a conjunct's form after
  a virama and an emoji sequence. The property is a table generated from
  the pinned version's `DerivedCoreProperties.txt`, never a hand list.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0205](../decisions/0205-the-central-search-s-names-index.md), amended 2026-12-27; M22.179; M22.290 | in force | functional.correctness | major | test: exhaustive, property, differential |

## 24. The apps' own rules

*(the musts of the apps' own features, beside the rules every app keeps;
written from their decisions and roadmap rows, roadmap M0.415. Each is
the app's behaviour, whichever toolkit draws it: an app on the library
meets it by the library's components (decision 0393).)*

**Files**

- **R24.1 Converting is one window of Files.** Pictures, sound and video
  are converted in one top-level window of Files, the same wherever it is
  opened from, for one file or many, always with every option in that
  window. It opens without a browsing window of Files, and has no app id
  of its own, no desktop entry and no place in the app list; no other app
  carries a second form of it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.218 | in force; not met until M22.218 | functional.appropriateness | major | test: scenario |
- **R24.2 The converting window's order.** The window shows, in this
  order: the files, each with a preview of before and after; the purpose
  (Sending, Plays Everywhere, Best Quality, Sound Only, Custom); format,
  quality, and size with privacy, each choice with one sentence on its
  effect, by the one explaining component of `atomos-encoding`; the
  destination; More Settings, with every option in the same window. A
  summary stays in sight whatever is scrolled or opened: the sizes before
  and after, the time once it is measured (M22.224), and the drive's free
  space after the conversion.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.213; M22.218 | in force; not met until M22.218 | interaction.user-assistance | major | test: scenario |
- **R24.3 Personal data, asked anew each time.** The converting window's
  privacy section names the personal data the files hold -- a place,
  serial numbers, names, identifiers -- and has one switch, "Leave out
  personal data", which is off whenever the window opens: what a person
  chose for one conversion is never carried to the next (the owner,
  2026-12-24 02:03, D-20261224-0203).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.218 | in force; not met until M22.218 | security.confidentiality | major | test: state-transition |
- **R24.4 One Convert action.** Files declares "Convert" as a file action
  of its own ([decision 0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md)),
  for the types the image's encoding catalogue and the project's consent
  can convert; Files' menus and every app that shows a file -- the Image
  Viewer, the Video Player, the Sound Recorder, the Camera's gallery --
  offer it from that one declaration, by R23.17's rule, and open the one
  window of R24.1 with the files chosen.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); [0329](../decisions/0329-apps-offer-actions-on-files-a-kind-of-0262-s-providers.md), amended 2026-12-27; M22.219 | in force; not met until M22.219 | interaction.operability | major | test: partition, scenario |
- **R24.5 The image editor's export as a sealed frame.** The image
  editor's Export hands its rendered picture to Files' converting window
  on Files' bus interface as a frame in a memory file sealed against
  every change, in the form of [decision 0247](../decisions/0247-the-decode-helper.md),
  never as a path or a file the editor writes first.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0247](../decisions/0247-the-decode-helper.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.219 | in force; not met until M22.219 | security.integrity | major | test: scenario, fault-injection |
- **R24.6 Never larger than the source.** A conversion's plan never raises
  what the source has: no greater width or height, frame rate, sample
  rate, channel count or bit depth than the source's, whatever purpose
  or quality is chosen.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.215 | in force; not met until M22.215 | functional.appropriateness | major | test: property, boundary |
- **R24.7 What fits is copied.** A stream of the source that already fits
  the plan's format and quality is copied into the output packet by
  packet, never decoded and encoded again.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.215 | in force; not met until M22.215 | functional.appropriateness | minor | test: partition |
- **R24.8 Originals are never written.** A conversion writes only new
  files, named by Files' one keep-both rule (`name (2).ext`), which the
  conversion calls and never copies, so that no name already taken is
  used; no output is visible under its name before it is whole (the
  operations service's staging and publishing), and a conversion that
  fails or is cancelled leaves no file behind.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.215 | in force; not met until M22.215 | integrity | critical | test: property, fault-injection |
- **R24.9 Sizes before starting.** Before a conversion starts, its window
  says the size it will make: a picture's, an animated picture's among
  them, by encoding it; a video's at constant quality as a range from
  four warm sample windows' ratio, narrowed by twelve windows to a range
  as wide as the encoder family's measured error
  ([measurement 0211](../measurements/0211-sampled-size-estimates-and-two-pass-size-targets.md));
  and, while the conversion runs, the size it has reached.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); [0211](../measurements/0211-sampled-size-estimates-and-two-pass-size-targets.md); M22.215; M22.221 | in force; not met until M22.215 | functional.correctness | major | test: boundary, property; analysis: the estimate against measurement 0211's corpus |
- **R24.10 Size targets.** A conversion to a size the person names encodes
  in two passes aimed 3 % under the target, checks the result, and
  encodes once more, lower, where it is over; it never retries a second
  time.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.215 | in force; not met until M22.215 | functional.correctness | major | test: boundary, state-transition |
- **R24.11 Free space first.** A conversion starts only where the
  destination's free space holds the estimate's upper bound and a reserve
  beyond it; otherwise it starts nothing.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.215 | in force; not met until M22.215 | reliability.fault-tolerance | major | test: boundary |
- **R24.12 Converting is the operations service's work.** A conversion is
  a described piece of work of the operations service (M12.88), with the
  service's states, never a closure and never a queue or scheduler of the
  conversion's own; it goes on when its window or Files ends, and its
  output is written by the service as the person, with no grant to
  create files beside the source.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.215; M22.218; M22.219 | in force; not met until M22.215 | reliability.recoverability | major | test: scenario, fault-injection |
- **R24.13 The originals to the Trash, only when asked.** After a
  conversion succeeds, its window offers to move the originals to the
  Trash; nothing moves them unless the person takes the offer, and a
  conversion that failed or was cancelled offers nothing (the owner,
  2026-12-23 06:40, D-20261223-0640-2).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.215; M22.218 | in force; not met until M22.218 | interaction.user-error-protection | major | test: state-transition |
- **R24.14 Animated pictures from a video.** An animated picture is made
  of the frames of the chosen trim range alone, decoded by the
  converter's decode path: GIF by atomos Media's convert worker, its
  palette generated from those frames and applied with dithering
  (FFmpeg's `palettegen` and `paletteuse`), animated WebP by
  `atomos-webp`; no other writer makes either.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.221 | in force; not met until M22.221 | functional.correctness | minor | test: partition, scenario |
- **R24.15 Disk usage is a view of Files.** The use of a folder, a drive
  or a dataset is a view of Files, in a tab of its own, opened from a
  folder, from the sidebar and from a folder's free-space line; no app of
  its own shows it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.321 | in force; not met until M22.321 | interaction.operability | minor | test: scenario |
- **R24.16 What ZFS knows, first and by its name.** For a dataset the view
  shows first, without walking, what ZFS accounts -- the space used, the
  snapshots' share, the children's, reservations, quota, compression, what
  was written since the newest snapshot, the snapshots -- labelled as
  ZFS's own accounting, and apart from it what a walk of the files finds;
  one sentence says how the two differ.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.321 | in force; not met until M22.321 | interaction.user-assistance | major | test: partition, scenario |
- **R24.17 A dataset's accounting for those who can open it.** Files reads
  a dataset's accounting from the node's published status, through the
  one ZFS reader, and it is answered only for a dataset whose mount point
  the caller can open.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.321 | in force; not met until M22.321 | security.confidentiality | critical | test: decision-table, fault-injection |
- **R24.18 One walker.** What a walk finds is counted by one walker that
  stays on the file system it starts on, counts each file's allocated and
  apparent size, and counts a file of several hard links once.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.321 | in force; not met until M22.321 | functional.correctness | major | test: partition, property, differential |
- **R24.19 Kept current without a rescan.** While the view is open, its
  figures follow the changes Files' monitoring reports; the tree is never
  walked again to bring them up to date.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.321 | in force; not met until M22.321 | performance.resource-utilisation | major | test: scenario, state-transition |
- **R24.20 What a deletion frees.** Deleting from the view is Files' own
  operation, and before it the view says how much the deletion frees now
  and, where a snapshot still holds the rest, which snapshot; it never
  calls a snapshot a copy (Q-469).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); Q-469; M22.321 | in force; not met until M22.321 | functional.correctness | major | test: partition, scenario |
- **R24.21 What makes no search.** Files searches nothing, and shows the
  folder as it is, for a text that is empty, white space alone -- every
  character Unicode's `White_Space` names, NEL (U+0085) among them --,
  whose every word folds to nothing by the one folding, or longer than
  `atomos_files_model::search::LONGEST_QUERY` (4,096 bytes); every other
  text is a query.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M0.230 | in force | functional.correctness | minor | test: partition, boundary, property |

**Disks**

- **R24.22 A drive read into an image.** Disks reads a drive or a
  partition into an image file as work of the operations service, the
  file published under its name only once it is whole and leaving
  nothing behind where the work fails or is cancelled.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.325 | in force; not met until M22.325 | integrity | critical | test: scenario, fault-injection |
- **R24.23 One way to restore and attach an image.** Disks restores an
  image to a drive only by opening Files' one Write-to-Drive window
  (Q-637), and attaches an image only by Files'
  read-only mounter of disk images; it has no second way to do either.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); Q-637; M22.325 | in force; not met until M22.325 | interaction.operability | major | test: scenario |
- **R24.24 A benchmark writes only where the person agreed.** Disks'
  benchmark, work of the operations service, reads from any drive; it
  writes only to a drive the project's configuration does not own, and
  only after the person has confirmed, in a question that names the
  drive, that the data on it is destroyed.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.326 | in force; not met until M22.326 | interaction.user-error-protection | critical | test: decision-table, state-transition, fault-injection |
- **R24.25 Self-tests where the person owns the drive.** Disks starts a
  SMART self-test, as work of the operations service, only on a drive the
  project's configuration does not own; for the machine's own drives it
  names the schedule of self-tests the machine keeps and starts none.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.326 | in force; not met until M22.326 | functional.correctness | major | test: decision-table |
- **R24.26 Encrypted removable storage.** Disks unlocks, locks, changes
  the passphrase of and formats encrypted a drive the project's
  configuration does not own, in LUKS2 alone, foreign formats -- BitLocker,
  VeraCrypt -- not opened (the owner, D-20261224-1413-16).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0296](../decisions/0296-files-is-the-one-place-for-work-on-a-person-s-files.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.327 | in force; not met until M22.327 | security.confidentiality | critical | test: state-transition, fault-injection |

**The Camera**

- **R24.27 The countdown.** A picture or a video waits for the countdown
  the person chose -- off, 3 s or 10 s, and no other value -- and the
  shutter pressed again while it counts cancels it. While it counts, no
  camera is switched and no mode is changed, so that what is taken is what
  was framed.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | functional.correctness | minor | test: state-transition |
- **R24.28 Modes as the camera offers them.** A camera's resolutions and
  frame rates are those its stream offers, every one of them offered. A
  mode the person chose holds while the window is open, wherever the
  camera still offers it, in the format that needs the least conversion;
  otherwise the Camera takes the automatic mode, so that no choice leaves
  a camera dark.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.91; M22.299 | in force | functional.correctness | major | test: partition, property |
- **R24.29 Cameras chosen as upstream offers them.** Two cameras are
  chosen by a switch, three or more by a menu of their names.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | interaction.operability | minor | test: partition |
- **R24.30 A missing microphone fails no video.** Where the microphone the
  person chose is not connected as a video starts, the video records from
  the default microphone and a toast says so.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | reliability.fault-tolerance | minor | test: fault-injection |
- **R24.31 The stream goes on through a recording and through reading
  codes.** Starting or stopping a recording, and entering or leaving the
  code mode, never asks the camera to negotiate its stream again or
  reconnect it: the viewfinder shows every frame across the change.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.167 | in force; not met until M22.167 | reliability.availability | major | test: scenario |
- **R24.32 Codes read without holding the viewfinder.** QR codes are read
  in the code mode alone, from at most five frames a second, off the
  thread that shows the viewfinder, which never waits for a reading;
  outside the code mode no frame is read for codes.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | performance.resource-utilisation | major | test: boundary, scenario |
- **R24.33 A code waits for the person.** A code read is shown in a sheet,
  and nothing is done with it until the person acts; a sheet the person
  closed is not opened again for the same code.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | security.integrity | major | test: state-transition |
- **R24.34 Open Link for web links alone.** Open Link is offered only for
  an `http` or `https` link written in printable ASCII with an authority,
  and opens it through the portal that opens links; any other code -- an
  other scheme, an internationalised name that may imitate another -- is
  text the person may copy. Copy copies the code as it was read.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | security.integrity | major | test: partition, decision-table |
- **R24.35 The gallery is the desktop's apps.** The gallery opens the last
  capture in its type's app by D-Bus activation, the one way every
  launcher opens a file (decision 0239); the Camera keeps no gallery of its
  own.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | functional.appropriateness | minor | test: scenario |
- **R24.36 The gallery's picture decodes nothing.** The gallery's
  thumbnail is the frame the viewfinder showed as the capture began, kept
  in memory: the Camera reads no capture back and decodes no picture; at
  the start, the newest capture of the person's folders is shown by its
  kind's icon.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | security.integrity | major | test: scenario |
- **R24.37 The shutter's sound.** The shutter's sound is upstream's,
  carried in the program and played on the session's default output as an
  event sound, on by default.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | interaction.user-engagement | minor | test: partition |
- **R24.38 The mirror is the viewfinder's alone.** By default the
  viewfinder of every camera but a back one is mirrored, as the person's
  setting says; nothing the Camera writes is ever mirrored. The
  composition guidelines divide the picture as it is fitted, not the bars
  beside it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | functional.correctness | minor | test: decision-table |
- **R24.39 What the Camera holds off** (R23.15). While the viewfinder
  shows a camera in a window that is not suspended, the screen is kept on
  (`Playing`); while a video records, the session's end and sleep are held
  off (`Writing`).

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | integrity | critical | test: state-transition |
- **R24.40 The camera starts and stops off the main thread.** The
  camera's stream starts and stops on the media engine's own thread, never
  on the thread that draws the window; a stop asked while a start is under
  way follows that start, never precedes it, and a refusal reaches the
  window as any failure does.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | performance.time-behaviour | major | test: state-transition, scenario |
- **R24.41 No camera unseen.** The camera's stream stops while the window
  is suspended -- minimised, or hidden on the compositor's word -- and
  opens again on its return, a countdown cancelled meanwhile; a video
  being recorded, or a picture being written, keeps the camera until it is
  finished.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | security.confidentiality | major | test: state-transition |
- **R24.42 The Camera's keys.** Space and T press the shutter, C shows
  the composition guidelines, Ctrl+G opens the gallery and Ctrl+, the
  preferences. The shutter's keys are the window's own: a control the
  person moved to by the keyboard, or a dialog, keeps Space.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27; M22.91 | in force | interaction.operability | minor | test: decision-table |
- **R24.43 The next encoder where one fails** (R22.20 states the table's
  order). As a video starts, every row of the one table of encodings the
  machine encodes is kept in order, those it plays first; a row that fails
  before anything reached its file gives way to the next, the journal
  saying which failed, why and which records instead, and no empty file is
  left. Only where no row is left is the person told ("Could not record
  video"); a failure after the first frame fails that video, and what was
  written of it is kept.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.299 | in force | reliability.fault-tolerance | major | test: fault-injection, decision-table |
- **R24.44 The choice said.** As each video starts, the journal says its
  codecs, its container, its encoder and whether the graphics card or the
  processor encodes it, and warns where the machine plays it nowhere.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.299 | in force | maintainability.analysability | minor | test: partition |
- **R24.45 A video cut short plays.** An MP4 is written in fragments of a
  second, each with its own index, so that a recording cut short -- the
  program ended, the power lost -- plays from its first frame up to its
  last whole fragment, as a `WebM` file does.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.299 | in force | reliability.recoverability | major | test: fault-injection |
- **R24.46 Every recording choice explained.** The Camera's preferences
  offer every choice the machine can really make -- the video format, the
  resolution and the frame rate, the video's and the sound's quality, the
  picture's format and quality -- and no codec switch (no profile, key
  frame distance or rate control). Each row puts "Automatic
  (recommended)" first, and beside each choice one sentence on its effect
  on quality, size and processor load, with the size a minute (or a
  picture) takes and whether the graphics card does the work, as the one
  catalogue of encodings (`atomos-encoding`) words it; a format is offered
  only where the machine records and plays it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.213; M22.299 | in force | interaction.user-assistance | major | test: partition, scenario |
- **R24.47 Automatic is never below upstream.** "Automatic" takes each
  kind's recommended step of the catalogue, none below the quality
  upstream records at: a picture at Best, a video and its sound at
  Standard. A lower step is the person's own choice.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0330](../decisions/0330-the-camera-s-video-encoder-chosen-by-the-machine.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.213; M22.299 | in force | functional.appropriateness | major | test: partition |
- **R24.48 No Camera Portal.** Where no connection owns the Camera
  portal's name and no service provides it -- judged by the bus's own
  word, never by the error of a call alone -- the Camera shows a page of
  its own, "No Camera Portal", and says so once at warning with its cause;
  a portal that runs, one the bus can start, or one that answers wrongly
  stays a failure, said at err.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended 2026-12-27; M22.305 | in force | reliability.fault-tolerance | major | test: decision-table, fault-injection |
- **R24.49 A portal that comes later is taken.** The Camera follows the
  owner of the Camera portal's name from the moment it asks for it, and
  takes up a portal that comes while its window is open, as it shows a
  camera plugged in later, with no restart; a window closed lets the watch
  go.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0223](../decisions/0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md), amended 2026-12-27; M22.305 | in force | reliability.recoverability | major | test: state-transition, scenario |

**The Sound Recorder**

- **R24.50 The recorder's formats from the one catalogue.** The Sound
  Recorder's formats and its three quality steps are rows of the one
  catalogue of encodings (`atomos-encoding`), with decision 0143's values,
  its recording made of the catalogue's encoder and muxer for the format
  chosen, and each choice shown with its sentence as the catalogue words
  it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); M22.213; M22.223 | in force; not met until M22.223 | maintainability.modularity | major | test: partition, scenario |
- **R24.51 An unreadable waveform cache is rebuilt.** Where a recording's
  waveform cache is there but cannot be read, or is damaged, the Sound
  Recorder decodes the recording anew, at most once a window for each
  recording, writes the cache over whole, and says so at warning in one
  structured journal line.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M12.93 | in force; not met until M12.93 | reliability.recoverability | minor | test: fault-injection |
- **R24.52 One list of microphones.** The Sound Recorder and the Camera
  list the microphones by one reader: the sound server's sources, named by
  the server's own name -- so that Settings and both apps show the same --,
  the system's default first and monitors of an output left out, read by
  the one client whose stream captures them, so that the list and the
  capture cannot disagree.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0143](../decisions/0143-the-sound-recorder-s-capture-settings.md), amended by [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md); [0266](../decisions/0266-the-camera-s-second-slice.md), amended 2026-12-27 | in force; not met until M22.572 | functional.correctness | major | test: scenario |
- **R24.53 The microphones' list started once.** The microphones' list is
  started once, against the sound server's socket that is always there; a
  start that fails is said once in the journal and leaves the microphones
  unlisted until the list is started anew. No timer retries it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | M22.300 | in force | reliability.fault-tolerance | minor | test: fault-injection, scenario |

**The players**

- **R24.54 The corpus gate.** Every player passes one corpus of media: no
  file stalls it or ends it, every seek lands where its kind says -- an
  accurate one on the frame asked (R24.55) --, sound and picture keep in
  step, and subtitles show at their times; each failure is
  named by its file and its check.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.170 | in force; not met until M22.170 | reliability.fault-tolerance | major | test: scenario, fault-injection, boundary |
- **R24.55 Accurate seeks.** An accurate seek shows the frame at the time
  asked, in every format of the corpus, HEVC with open groups of pictures
  and MPEG-TS among them.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0399](../decisions/0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md), amended by [0421](../decisions/0421-one-picture-library-of-atomos-s-own.md); M22.172 | in force; not met until M22.172 | functional.correctness | major | test: partition, boundary |

**The Document Viewer**

- **R24.56 A caret and a selection by keyboard.** The Document Viewer has
  a caret in the page's reading order, moved by character, word, line and
  page, and a selection made and extended by the keyboard alone.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), amended 2026-12-27; M22.211 | in force; not met until M22.211 | interaction.operability | major | test: state-transition, partition |
- **R24.57 One signing dialog.** A document is signed from one dialog:
  the visible signature, one of the person's own or none; the key's
  source; and a timestamp authority only where the person or the
  configuration names one (REQ-PDF-105). The signature is placed where the
  person puts it on the page, and nothing is signed until the person
  confirms.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), amended 2026-12-27; M22.226 | in force; not met until M22.226 | security.authenticity | critical | test: state-transition, scenario |
- **R24.58 What a signature proves, said.** The signatures panel shows
  each signature as the validation's typed result gives it, with one
  sentence on what its kind proves -- a visible signature nothing by
  itself, a digital one what its validation found -- and View Signed
  Version shows the revision a signature covers.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), amended 2026-12-27; M22.226 | in force; not met until M22.226 | security.authenticity | critical | test: partition, scenario |
- **R24.59 Only this session's signature is taken back.** Remove Last
  Signature removes only a signature the person made in the session
  shown, never one the document came with.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md), amended 2026-12-27; M22.226 | in force; not met until M22.226 | security.integrity | critical | test: state-transition, fault-injection |

**System Settings**

- **R24.60 About says what needs attention, and only then.** Settings >
  System > About shows "Needs attention" at its top only where an item of
  the machine's status is wrong, the worst first.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0302](../decisions/0302-what-a-machine-says-of-itself.md); M22.254 | in force; not met until M22.254 | interaction.user-assistance | major | test: partition, scenario |
- **R24.61 About reads as the person.** About makes no privileged call:
  its atomos part reads the machine's status socket at the person's tier,
  a value that is root's said as "details for root", and its Hardware
  part, with Hardware Details by `lshardware`'s categories, reads the
  hardware library directly.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0302](../decisions/0302-what-a-machine-says-of-itself.md); M22.254 | in force; not met until M22.254 | security.confidentiality | major | test: decision-table, partition |
- **R24.62 Copy Details without serial numbers.** About's Copy Details
  copies the page's facts in English and without serial numbers.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0302](../decisions/0302-what-a-machine-says-of-itself.md); M22.254 | in force; not met until M22.254 | security.confidentiality | minor | test: partition |
- **R24.63 About adds no setting.** About offers no setting, and the
  machine's name is shown read-only, since the configuration names it.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0302](../decisions/0302-what-a-machine-says-of-itself.md); M22.254 | in force; not met until M22.254 | interaction | minor | test: scenario |

- **R23.19 Find in a text** ([decision
  0453](../decisions/0453-find-in-a-text-held-in-chunks-by-regex-automata-s-lazy-dfa.md);
  D-20261224-1340). Find in a text an app holds in chunks -- the
  Console's history, the Text Editor's documents -- is one engine's,
  `atomos-find`, so that a query finds the same in each; an app's find
  moves onto it with its own row, and no app adds a second. It finds a
  literal or a regular expression, its case sensitive, insensitive or
  smart -- any case until a capital letter is written, as the Console
  searches today --, the next match after the cursor and the one before
  it, wrapping round the text or stopping at its end. A match
  is never empty, and one across the border of two chunks of the app's
  text is one match; the text is walked where the app holds it, never
  copied whole. The count is "n of m", and "1000+" past a thousand. Each
  new query cancels the last before it reads another chunk, and the first
  match of a literal -- the Console's search -- over a million lines comes
  within 50 ms of processor time. A
  query that cannot be searched for is said with its reason -- the place
  a malformed expression fails at, a Unicode word boundary, an automaton
  too large -- and an engine that gives up is said, never shown as no
  match.

  | Source | Status | Quality | Level | Verified by |
  | --- | --- | --- | --- | --- |
  | [0453](../decisions/0453-find-in-a-text-held-in-chunks-by-regex-automata-s-lazy-dfa.md); M22.770 | in force | functional.correctness | major | test: property, partition, boundary, fault-injection; analysis: the fuzz targets' stage, the budget absolute-find-first-match of a literal's first match (measurement 0427), an expression's measured in decision 0453 |

## What this page adds to CONTRIBUTING

| Rule | Extends | What it adds |
|---|---|---|
| R1.2 | §11 | the GPL boundary of the desktop crates (decision 0103) |
| R1.4 | §8 | later work (isolation, screen capture, audio, displays, power) constrains today's design |
| R1.5-R1.7 | §7, §8 | accessibility withdrawn (decision 0393); digital wellbeing, parental controls and night light out; the desktop shell's acceptance criteria and fluidity bind |
| R1.8 | §11b | GNOME's customisability the upper bound: a new setting names the way people differ that it serves and the GNOME setting it matches |
| R3.1-R3.5 | §5, §5d rules 4 and 7 | an app is a model crate and a program crate; a widget is one module, `mod.rs` and `imp.rs`; on the library, the program's run in its `lib.rs` and a component one file |
| R4.1-R4.7 | §5, §6b, §14 | MVVM: the model crate, GObject ViewModels with properties, list models and actions, views bound in their templates; a mirror function only with its reason; bounded work; on the library, no ViewModel and a view a function of the model's state, by the runtime's thirteen rules; R4.7 withdrawn |
| R5.1-R5.6 | §3, §5d rule 7 | GtkBuilder XML in `data/ui/`, embedded; no Blueprint, and no GResource but an app's one for its own icons and sounds (decision 0109, proposed); the kit's templates without a domain or a translatable string, their texts said in the app's; nothing deprecated; every template built by a test; on the library, no interface definition and no view language |
| R6.1-R6.6 | §3, §6 | GObject types only where GTK must see one; the three idioms that need `unsafe` replaced by composition; a property told by its own setter, held by the kit's `properties` check; on the library, no GObject type |
| R7.1-R7.5 | §6b | the common actions and keys of the kit, quitting through each window's close request; one key table per app, of the kit's type; the kit's shortcuts dialog; the kit's command search, every command a window offers found by its name |
| R8.1-R8.5 | §6, §5d rule 32 | the schema's id and path; settings opened without GLib's abort; written at once, a window's state on close; the compiled fixture and its oracle; on the library, the settings store (decision 0393); a setting bound to a window ends with it |
| R9.1-R9.10 | §1, §6, §7, §5d rules 32 and 55 | the app's domain; `printf` placeholders filled by `atomos_gettext::filled`; the template a golden beside the catalogues; catalogues the one non-English text; LINGUAS the desktop's one list, each language complete; the tests' own locale; every language drawn with the image's faces, in one order by language; every main window drawn in a lengthened pseudo-locale; every quantity by the one writer; one text type and one domain type in `atomos-gettext` |
| R10.1-R10.3 | §5d rule 7 | one stylesheet per app; Adwaita's classes first; the Adwaita icon theme |
| R11.1-R11.6 | §7 | every control named, by construction on the library; roles and states; an error said in words; keyboard reach; the tree of names and roles held to a golden; announcements and R11.6 withdrawn (decision 0393) |
| R12.1-R12.7 | §14 | async on GLib's main context in desktop crates, on the library's executor for apps on it; results matched three ways; tasks cancelled, by dropping their handle on the library; nothing blocking on the main thread; no GObject in a worker, its messages sent through the kit's `worker`, and no UI state in one on the library, as it is `!Send`; a read into a text view written aside and moved in once ended, between its frames and its layout; what a read hands a text counted against one bound as it is read, and a line past the app's bound shown wrapped, read-only, saved as read |
| R13.1-R13.4 | §6, §6b, §5d rules 27 and 39 | errors said once at the window's boundary, as messages of the journal's catalogue; the command line through GApplication; what GTK and the libraries under it say, in the program's journal |
| R14.1 | decision 0041 | a desktop process on GTK speaks D-Bus through GDBus on its main loop |
| R14.2 | decision 0041 | proposed: the amendment that allows it; on the library, `atomos-dbus` without blocking (decision 0393) |
| R15.1-R15.6 | §7, §5d rules 31-33 and 44 | upstream's tests as fixture rows; a fuzz target per parser and state machine; window tests in a `harness = false` target, on the library plain tests in the test world; `Test::ignored`; reference pictures looked at, then three unblessed runs, on the library drawn by the shipped renderer and compared exactly; coverage by restructuring; one wait, on an event armed before the act |
| R16.1-R16.3 | §14 | start-up and memory budgets against upstream and absolute; what makes the first frame fast |
| R17 | §5d rules 14, 15, 18 | the desktop's names: ids, domain, GType (the kit's `AtomosKit<Type>`), actions, style classes |
| R18.1-R18.10 | §6, §12, §15 | no root, bounded input, no network unless the app's function is one; the terminal unconfined; which layer confines what; trusted prompts without a secure attention key; PipeWire the one sound stack; an app's network declared; files handed to an app only by an action the image installed; isolation never in the way of use, proven by the workflow suite |
| R19.1-R19.3 | §8 | the upstream version recorded; fixes and departures recorded; upstream's releases read |
| R20.1-R20.5 | §7, §14 | GSK's GPU renderers, no renderer variables; frame-time budgets; zero dropped frames at 60/120/144 Hz; tick callbacks and libadwaita's animations, on the library motion by `atomos-motion`'s values alone, by construction |
| R20.6-R20.13 | §6b, decision 0257 | the one motion: kinds of change and their motion, one duration and two curves, every stack's kind declared through the kit, input never waiting, reduced motion, frames recorded; the test kit's checks that hold them; on the library, each kind made by the library; every app's motions measured on the test laptop |
| R21.1-R21.10 | §7 | the desktop shell's and Settings' acceptance criteria: top bar, notifications, Do Not Disturb, power, screenshots and recording, the apps' providers, the overview and the window switcher, the search's ranking from use, the quick settings' tiles and buttons, Keep Awake |
| R22.1-R22.60 | §3, §6, §7, §14, §15 | desktop-quality §15's rules, those pending an owner question marked with its DQ number; on the library, media in the confined helper and frames through the external-buffer surface |
| R22.61 | §12 | the screen lock no key switches off (decision 0340) |
| R22.64 | §11d | an app's open files held below the session's programs', and what the compositor passes held to what its clients read, per holder (1,024) and with the shell's roles' part apart (the bus's with M22.108), so that no app stops the session's programs passing descriptors (`ETOOMANYREFS`, measurement 0497); ten holders at once fill the apps' part, app against app until M22.313 and M22.3 |
| R22.65-R22.87 | §3, §7, §12, §14 | the compositor undumpable on the image's own environment, its renderer said, no shader cache on disk and the software rasteriser only where it draws in software, a client and a part of the shell that do not answer, direct scanout, the input method's newest state, the event loop's contract, a client's dispatch bounded; the session's start and end, held work asked about, unseen apps frozen, every valid desktop entry started; every protocol error tested |
| R22.89 | §12 | logind's `LockedHint` read by no part of atomos: "locked" has one producer, the compositor's lock (D-20261230-1224-2) |
| R23.1-R23.20 | §6b, §8 | the interaction patterns: header bars, the primary menu and its kit-made standard group, tabs, search in the kit's path bar and the View Options, long work as the kit's operations and its one indicator (decision 0140), the question at closing while work writes, the dock's progress and the one inhibitor through the session (decision 0209), states and the kit's one empty state with the label style (decision 0267), label colours from libadwaita's accent palette, the three widths and 360×294, dialogs, keys, preferences without look settings, help through the local manual, the about dialog, window state, written on change on the library, the interaction review; the test kit's checks that hold them; the one folding |
| R24.1-R24.63 | §6b, §8 | the apps' own features: Files' converting window and disk usage, Disks, the Camera, the Sound Recorder, the players, the Document Viewer, System Settings' About |
