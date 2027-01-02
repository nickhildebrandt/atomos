# Porting a GNOME app to the atomos Desktop

This playbook takes one GNOME app from its upstream release to a crate pair
of this repository. The [rulebook](rules.md) says what the result must be;
this page says in what order to get there. The Calculator
(`atomos-calculator-model`, `atomos-calculator`) was the pilot and is the
worked example for every step.

## 0. Before the first line

1. **Take the newest upstream release** and read it whole: the engine, the
   windows, the interface definitions, the data files, the tests, the
   `po/` directory. Then read the open and recently closed issues: they
   are where the bugs the port must fix are written down.
2. **Write the porting specification** in
   `docs/desktop/ports/<app>.md`, in the change that starts the port, so
   that the analysis comes before the tests (CONTRIBUTING §7) and the
   next person reads what was planned (§8). Its map and its improvement
   list are kept there; the rest of the research may stay outside the
   repository. It has these sections:
   - a map of upstream's files to Rust modules;
   - the language or file formats, exactly, with upstream line references;
   - every window and dialog: widgets, actions, keys, CSS;
   - the settings schema;
   - the command line;
   - the tests and how many rows each has;
   - the translations: domain, languages, completeness per language, which
     messages go with what is dropped;
   - an improvement list. Mark each entry **F** (a bug, fixed without
     asking) or **D** (a change a person sees, which needs a product
     decision; keep upstream's behaviour until it is decided).

   The Calculator's specification had 14 sections and found 43
   improvements.
3. **Decide what is dropped**, and why, before porting. The Calculator
   dropped:
   - currency conversion: a network service on the critical path, with
     four providers;
   - the GNOME Shell search provider: no GNOME Shell;
   - the GCalc library and its `gci` widgets: unused by the app;
   - `gcalccmd`: `--solve` covers scripted use.
4. **Check the targets** (rules §2). Find every widget or call that needs a
   newer GTK or libadwaita than Debian 13's, and every deprecated one. The
   Calculator needed libadwaita 1.8 for `AdwShortcutsDialog` alone, which
   the kit replaces.
5. **Measure what a library choice depends on.** The Calculator's numbers
   were measured across five libraries before MPFR was chosen, reached
   first through `rug` and now through the adopted `atomos-multiprecision`
   ([measurement 0102](../measurements/0102-arbitrary-precision-for-the-calculator.md),
   [decision 0106](../decisions/0106-the-calculator-counts-with-mpfr.md),
   [decision 0131](../decisions/0131-multiprecision-adopted-from-rug.md)).

## 1. The crates

1. **Add the crates.** Add both members to the root `Cargo.toml` and to
   CONTRIBUTING §5's table, each with its sentence, which is its
   `description`. Add both to the direction table in `ci/legacy.sh`:
   - `atomos-<app>-model: atomos-gettext`;
   - `atomos-<app>: atomos-<app>-model atomos-desktop-kit atomos-gettext atomos-journal atomos-version`.

   Give each `license = "GPL-3.0-or-later"` and an `ATTRIBUTION.md`;
   the checks that hold the GPL crates read them from the manifests.
2. **No licence to grant.** GPL-3.0-or-later and every other open
   licence a program can carry are on `deny.toml`'s one list, which
   excepts no crate (CONTRIBUTING §11). A crate of atomos's that depends
   on the port makes every program that links it GPL: the deps stage says
   which, and each declares it in its manifest.
3. **Fix the names** (rules §17):
   - app id `de.ts13.atomos.<App>`;
   - domain `atomos-<app>`;
   - binary `atomos-<app>`.

## 2. The model

1. **Port the engine module by module**, in the order its dependencies
   run: numbers, then the lexer, the parser, the evaluator, the formatter,
   the editor's state.
   - Global state becomes values passed in: upstream's precision, error
     channel and singletons.
   - Upstream's class per syntax node becomes one enum.
   - Where upstream's tests depend on an algorithm's quirks, port the
     algorithm literally. The Calculator's precedence table is one example:
     804 test rows depend on its special cases.
2. **Bound every evaluation**:
   - a deadline and a cancel flag the caller gives;
   - limits on input, nesting, digits, exponents, exact sizes and
     factorials;
   - a call-depth limit for anything recursive.

   Test each limit.
3. **Return message identifiers, not text.** Every user-visible message is
   upstream's exact `msgid`, with its context, plus the values for its
   placeholders. Add one function that lists every identifier the crate can
   return.
4. **Port upstream's tests as data**, one row per case with its upstream
   line. A row that differs on purpose (an F fix) says why.
5. **Add the other test kinds:**
   - property tests;
   - an oracle test against Debian's build of the upstream program, for the
     cases on which Debian's version and the ported release agree;
   - a fuzz target `fuzz/src/bin/read_<input>.rs` with seeds in
     `fuzz/corpus/`. Its licence header is GPL-3.0-or-later, and the fuzz
     package's licence becomes `Apache-2.0 AND GPL-3.0-or-later`.
     `cargo xtask build derived` writes `fuzz/Cargo.lock` again, which is
     derived, never edited by hand.
6. **Cover every line** (§7), then fmt, then clippy.

## 3. The interface definitions

1. **Convert each `.blp`** once with `blueprint-compiler compile` into
   `data/ui/<widget>.ui`. Blueprint never enters the build (rules R5.1).
2. **Edit each file by hand:**
   - `<interface domain="atomos-<app>">`;
   - remove what was dropped;
   - replace deprecated and libadwaita 1.8 widgets (rules R5.5);
   - add the accessible names and descriptions upstream lacks (rules §11).
   - Keep every translatable string's text, context and comments.
3. **Port `style.css`** to `data/style.css`, dropping the rules nothing
   uses.

## 4. The program

1. **Write `main.rs`.** It binds the translation domain, builds the
   application with `atomos_desktop_kit::program::application(&PROGRAM,
   flags)` and runs it. `PROGRAM` is what the app is (rules §23):
   - its identifier, name, summary, stylesheet and licence;
   - its origin: upstream's project, version, copyright, authors
     as upstream's own about dialog lists them, and upstream's licence;
   - the libraries it links beyond GTK, libadwaita and GLib, by Debian
     package;
   - its About item's text, its page of the manual (`desktop/<app>`),
     its preferences dialog where it has settings, the action Ctrl+W
     activates (`program::CLOSE_WINDOW`, or a tabbed app's own close-tab
     action), and its key table.

   The kit gives the app its start-up -- `Program::run`, its messages
   bound, `--version`, its settings opened as it is launched and handed
   to every start it serves (`program::connect_activate` and its
   siblings) -- `app.quit`, `app.about`, `app.shortcuts`, `app.help`,
   `app.preferences` and their keys -- with Ctrl+W, the common rows of
   `shortcuts::common`, which the shortcuts dialog shows first, so that
   the key table holds only the app's own -- and adds the primary menu's standard group to every
   window: the template holds only the groups before it (R23.2).
2. **Write one module per widget type** with its template (rules §3, §6).
   Write the window's actions on its class, and the app's keys as one table
   of the kit's `shortcuts::Shortcut`, which also builds the shortcuts
   dialog (rules §7). Lay the window out by §23: the header bar's
   placements, a minimum of 360×294, and breakpoints only at the kit's
   three widths. The window keeps no size of its own: the compositor keeps
   every window's place, size and maximised state (R23.13; the owner,
   D-20261224-1439-2; decision 0361).
3. **Wire in the settings** the kit opened, each written when it changes
   (rules §8); a key a menu or a switch shows is the window's
   `settings::action`.
4. **Make the work asynchronous.** Long work runs on `gio::spawn_blocking`
   with the model's budget and is cancelled when it no longer matters
   (rules §12). Work that tells the main thread as it goes -- batches of
   results, progress -- runs through the kit's `worker`, and holds no
   GObject (R12.5). Errors reach the journal as messages of its catalogue
   (R13.2) and the person through a toast, a banner or an alert (rules
   §13).
5. **Write the command line.** It runs through GApplication's options and
   prints through `print_literal`.

## 5. The data files

1. **Write the schema**: id and path from the app id, `gettext-domain` set,
   unused keys dropped.
2. **Write the desktop entry and the AppStream metainfo.** Use generic
   names and atomos as the developer. Write the app's page of the manual,
   `manual/src/desktop/<app>.md`, which F1 opens (R23.11). A paragraph about what was dropped is
   reworded. The metadata licence is CC0-1.0, as upstream's is, and
   `ATTRIBUTION.md` says so.
3. **Rename the app icons** to the app id. Their licence is upstream's, as
   `ATTRIBUTION.md` records.

## 6. Translations

1. **Make the template from the sources**, in a test that holds it to the
   committed `po/atomos-<app>.pot` (rules R9.4). The test is a few lines:
   it names the sources in their order to the test kit's
   `translations::Template` and reads `po/` against it as
   `translations::Catalogues`, whose checks every app's test asserts
   empty; the reading of every source and every check are the kit's.
2. **Make each language's catalogue** from upstream's: the template's
   messages, with translations taken by context and identifier
   (`atomos_gettext::read`, `Catalogue::po`).
3. **Count completeness per language.** `po/LINGUAS` names the desktop's
   languages, written by blessing from the one list
   (`atomos_gettext::languages`, R9.5), and each translates every
   message. Which languages ship is the owner's, for every app at once
   (D-20261227-2016), never a port's. The port's new messages
   are translated in every shipped language as R9.5 says: from upstream's
   or another GNOME catalogue, else by atomos with a back-translation.
   `po/untranslated.tsv` is empty, a working state that may hold a new
   message only until the next release (R9.5).
   - Before counting, compare each catalogue with upstream's: a message
     upstream's catalogue translates and the port's leaves untranslated
     was lost in step 2, and keeps the language out. The Clocks lost
     "List of world clocks to show." in 79 languages that way, and shipped
     none of their 83 until it was found.
   - Every language of the desktop's one list (`atomos_gettext::languages`,
     rules R9.5) is translated whole before the port lands: a catalogue of
     each, none of another language, and `LINGUAS` as blessing writes it.

## 7. The window tests

In a `harness = false` target per topic (rules §15), with
`.schemas(<the compiled fixture>)` and `.data(<the crate's data/>)`, whose
icons the about dialog shows:

1. **Construct** every template.
2. **Drive behaviour** through actions and keys, asserting the model's
   state and what the window shows.
3. **Compare reference pictures** of every mode and dialog, in English and
   in one other language.
4. **Check names, roles and the keyboard** (the rulebook's §11): a tree
   golden per window and dialog, `unnamed` empty, and the keyboard walk.
5. **Hold the app to §23** with the test kit's one call, given `made`,
   what makes the main window, `conformance::violations(&PROGRAM,
   &application, &made, Path::new(env!("CARGO_MANIFEST_DIR")))`, which
   returns the window and what it found, asserted empty -- the window
   drawn in the pseudo-locale among it (R9.8) -- and its second,
   `conformance::every_language`, with the app's main views, which holds
   each at 360×294 in every language the app ships, asserted empty (or,
   for either call, the exact departures a later step removes, with the
   step named), and `conformance::every_language_in_states` for a view's
   states shown in one window (a bar, a page of a stack); the contract
   stage fails an app on the kit whose tests lack either call. Every other
   main view and mode is held by `layout::fits` at 360×294, and every one
   has a reference picture at that size.
6. **Test the command line** through the built binary.
7. **Bless** with `ATOMOS_BLESS=1`, look at every picture, then run three
   times without blessing.

## 8. Measure and prove

1. **Measure start-up and memory** against the upstream program, on the
   same machine and in the same way (rules R16.1). Record it in
   `docs/measurements/`.
2. **Run the gates** and read their exit codes: `cargo xtask
   test`, all of it, as CONTRIBUTING §9 and §10 require before
   `develop` moves -- `format`, `lint`, `contract`, `deps`, `docs`,
   `docbuild`, `coverage`, `affected` and `secrets` among its stages --
   and the fuzz targets built with `--locked` and run briefly. Run clippy
   with every feature after `cargo fmt --all`, not before.
3. **Write the porting record** in the commit:
   - what was ported, and from which version;
   - what was dropped, and why;
   - every F fix;
   - every D item left as upstream has it;
   - the interaction review (R23.14), and in it the evaluation of the
     app's interaction that CONTRIBUTING §7a rules 13 and 16 ask, made
     as follows:
     - *The main tasks.* The record lists the app's three to six main
       tasks, each a goal that brings a person at the desktop to the
       app, one of the users the rulebook's context of use names
       ([the rulebook](rules.md) §1), named in the person's words, with
       the window test that drives it (step 7.2): the input of the
       walkthrough below.
     - *The heuristic evaluation.* Three fresh reviewer agents, none of
       which wrote the port, each alone and given the app's views, its
       manual page and the rulebook but not each other's notes, evaluate
       the ported app against Nielsen's ten heuristics and, as rule 13
       asks, ISO 9241-110:2020's seven interaction principles, and give
       each problem a severity on Nielsen's scale, from 0 (no problem)
       to 4 (a catastrophe). The record merges their problems into one
       list, each with the heuristic or principle it breaks, the
       evaluators who found it and the severity each gave, and fixed in
       the port or kept with its reason, as R23.14 keeps a departure.
     - *The walkthrough.* One of them, or a fourth, walks each main task
       through the window test's own scenario with the manual's
       screenshots -- the test's reference pictures, which the manual
       shows -- step by step, recording at each step whether the next
       action is visible, named as the person expects, and answered
       (Wharton et al.'s cognitive walkthrough, 1994).
     - *What it is.* The record keeps both under "Interaction review",
       where `docs/desktop/ports/<app>.md` keeps the app's interaction
       review, as an agents' evaluation, and says in one sentence that
       the method's literature uses people and that this evaluation
       departs from it. The owner's own use on the test laptop stays
       what it is.
   - the measured numbers.

## Every port's specification

The specification each port starts with (step 0), one a port:

| Port | What it ports |
|---|---|
| [`ports/calculator.md`](ports/calculator.md) | GNOME Calculator 51.1, the pilot |
| [`ports/camera.md`](ports/camera.md) | GNOME Camera (Snapshot) |
| [`ports/clocks.md`](ports/clocks.md) | GNOME Clocks 51.0 |
| [`ports/compositor.md`](ports/compositor.md) | Mutter and gnome-shell 51, onto Smithay |
| [`ports/console.md`](ports/console.md) | GNOME Console 51.0 |
| [`ports/file-roller.md`](ports/file-roller.md) | GNOME File Roller 44.8, the Archive Manager |
| [`ports/files.md`](ports/files.md) | GNOME Files 52.alpha |
| [`ports/notifications.md`](ports/notifications.md) | the notification daemon |
| [`ports/polkit-agent.md`](ports/polkit-agent.md) | GNOME Shell's polkit agent |
| [`ports/settings.md`](ports/settings.md) | GNOME Settings 52.alpha, its first slice |
| [`ports/shell.md`](ports/shell.md) | the desktop shell's top bar, overview and switcher |
| [`ports/sound-recorder.md`](ports/sound-recorder.md) | GNOME Sound Recorder (Vocalis) |
| [`ports/system-monitor.md`](ports/system-monitor.md) | GNOME System Monitor |
| [`ports/terminal.md`](ports/terminal.md) | GNOME's VTE 0.80.1, the terminal's emulator |
| [`ports/text-editor.md`](ports/text-editor.md) | GNOME Text Editor 51.0 |
| [`ports/weather.md`](ports/weather.md) | GNOME Weather 50.0 |

## The Calculator, for reference

| Step | Where it is |
|---|---|
| Specification | [`ports/calculator.md`](ports/calculator.md) |
| Precision decision | measurement 0102, decision 0106 |
| Engine | `crates/atomos-calculator-model` |
| Program | `crates/atomos-calculator` |
| Catalogues | `crates/atomos-calculator/po/` |
| Kit and harness | `crates/atomos-desktop-kit`, `crates/atomos-desktop-testkit` |
