// SPDX-License-Identifier: GPL-3.0-or-later

//! The apps the shell lists and finds, from the one table of the
//! applications installed: which are listed, how a search orders what it
//! finds, and that a keystroke's search over two hundred entries opens no
//! file and keeps to its budget of processor time (`ci/budgets.tsv`,
//! `absolute-shell-app-search`; measurement 0615).

use std::path::Path;
use std::time::Duration;

use atomos_desktop_entry::installed::{self, Installed};
use atomos_desktop_entry::keyfile::Locale;
use atomos_shell_interface::apps;

/// `text` written as the entry `id` in `directory`.
fn written(directory: &Path, id: &str, text: &str) {
    std::fs::write(directory.join(id), text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// An activatable entry named `name`, with `more` lines.
fn entry(name: &str, more: &str) -> String {
    format!("[Desktop Entry]\nType=Application\nName={name}\nDBusActivatable=true\n{more}")
}

/// The table of the entries in `directory`.
fn table(directory: &Path) -> Installed {
    let (installed, refused) = Installed::read(&[directory.to_owned()]);
    assert!(refused.is_empty(), "{refused:?}");
    installed
}

/// The keystrokes a person types into the search, one after another.
const KEYSTROKES: [&str; 5] = ["a", "ap", "app", "appl", "applic"];

/// Two hundred entries written into `directory`, each named, described
/// and with keywords, as a person's system holds them: the table of them.
fn two_hundred(directory: &Path) -> Installed {
    for index in 0..200 {
        written(
            directory,
            &format!("org.example.App{index}.desktop"),
            &entry(
                &format!("Application {index}"),
                "GenericName=Tool\nKeywords=one;two;three;\nComment=Does something\n",
            ),
        );
    }
    table(directory)
}

/// The IDs of `found`.
fn ids(found: &[&installed::App]) -> Vec<String> {
    found.iter().map(|app| app.id().to_owned()).collect()
}

/// Verifies: R21.6, R14.3. Technique: decision table (shown or not, in
/// the session's desktops or not, activatable or not, an ID that makes no
/// bus name). Oracle: specification (GIO's `g_app_info_should_show`;
/// decision 0239: the shell starts an app by D-Bus activation alone).
#[test]
fn an_app_is_listed_where_shown_and_reached_by_activation() {
    let folder =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let directory = folder.path();
    written(directory, "org.example.Shown.desktop", &entry("Shown", ""));
    written(
        directory,
        "org.example.Hidden.desktop",
        &entry("Hidden", "NoDisplay=true\n"),
    );
    written(
        directory,
        "org.example.Elsewhere.desktop",
        &entry("Elsewhere", "OnlyShowIn=KDE;\n"),
    );
    written(
        directory,
        "org.example.Started.desktop",
        "[Desktop Entry]\nType=Application\nName=Started\nExec=started\n",
    );
    written(directory, "nobus.desktop", &entry("Nobus", ""));
    let installed = table(directory);
    let desktops = vec!["GNOME".to_owned()];
    let listed: Vec<&str> = installed
        .apps()
        .iter()
        .filter(|app| apps::listed(app, &desktops))
        .map(installed::App::id)
        .collect();
    assert_eq!(listed, ["org.example.Shown.desktop"]);
    let kde = vec!["KDE".to_owned()];
    assert!(
        installed
            .app("org.example.Elsewhere.desktop")
            .is_some_and(|app| apps::listed(app, &kde))
    );
}

/// Verifies: R21.6, R23.4. Technique: partition (a word's start, a term
/// inside, by a keyword, by a translated name, by the ID, nothing typed,
/// nothing found, a bound). Oracle: specification (decision 0205: the one
/// matching's rank, then the one order of names).
#[test]
fn a_search_finds_by_name_keyword_and_id_the_best_first() {
    let folder =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let directory = folder.path();
    written(
        directory,
        "org.example.Notes.desktop",
        &entry("Notes", "Keywords=text;writing;\n"),
    );
    written(
        directory,
        "org.example.Keynote.desktop",
        &entry("Keynote", "Name[de]=Vortrag\n"),
    );
    written(
        directory,
        "org.example.Writer.desktop",
        &entry("Writer", "GenericName=Word Processor\n"),
    );
    written(directory, "org.example.Alpha.desktop", &entry("Notes", ""));
    let installed = table(directory);
    let found =
        |typed: &str, locale: Option<&Locale>| ids(&apps::found(&installed, typed, locale, &[], 8));
    assert_eq!(
        found("note", None),
        [
            "org.example.Alpha.desktop",
            "org.example.Notes.desktop",
            "org.example.Keynote.desktop"
        ]
    );
    assert_eq!(found("writing", None), ["org.example.Notes.desktop"]);
    assert_eq!(found("processor", None), ["org.example.Writer.desktop"]);
    let german: Locale = "de_DE"
        .parse()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        found("vortrag", Some(&german)),
        ["org.example.Keynote.desktop"]
    );
    assert_eq!(found("vortrag", None), Vec::<String>::new());
    assert_eq!(
        found("example.writer", None),
        ["org.example.Writer.desktop"]
    );
    assert_eq!(found("   ", None), Vec::<String>::new());
    assert_eq!(found("zebra", None), Vec::<String>::new());
    assert_eq!(ids(&apps::found(&installed, "note", None, &[], 1)).len(), 1);
}

/// Verifies: R12.4, R21.6. Technique: boundary (two hundred entries, one
/// keystroke), counting (the table's reads of files). Oracle:
/// specification (the search reads the table alone, never a file per
/// keystroke: the count of files read is unchanged, however often it
/// searches).
#[test]
fn a_keystroke_s_search_opens_no_file() {
    let folder =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let installed = two_hundred(folder.path());
    assert_eq!(installed.apps().len(), 200);
    let reads = installed::reads();
    for typed in KEYSTROKES {
        let found = ids(&apps::found(&installed, typed, None, &[], 8));
        assert_eq!(found.len(), 8, "{typed}");
    }
    assert_eq!(installed::reads(), reads, "a keystroke opened a file");
}

/// Verifies: R12.4, R21.6. Technique: measured (the processor time of a
/// keystroke's search over two hundred entries, the five keystrokes of a
/// word each searched in turn). Oracle: the budget (`ci/budgets.tsv`,
/// `absolute-shell-app-search`, measurement 0615): the least of nine runs
/// alone on their core within it.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_keystroke_s_search_over_two_hundred_entries_keeps_to_its_budget() {
    use atomos_testkit::budget::held::{self, Count};
    use atomos_testkit::budget::{Absolute, Statistic};
    /// A keystroke's search, in nanoseconds of the thread's processor
    /// time: 4 ms, the least of nine runs alone read 2.51 to 2.54 ms in a
    /// test build on a shared build machine (measurement 0615), rounded up
    /// to the next whole millisecond but one, so that a machine of another
    /// processor does not fail it and the next rise is seen; within the
    /// rulebook's half a frame at 60 Hz a keystroke (R21.8).
    const BUDGET_NANOSECONDS: u64 = 4_000_000;
    /// The budget, judged by the least of nine runs alone.
    const SEARCH: Absolute = Absolute {
        test: "a_keystroke_s_search_over_two_hundred_entries_keeps_to_its_budget",
        what: "a keystroke's search over two hundred entries",
        limit: Duration::from_nanos(BUDGET_NANOSECONDS),
        statistic: Statistic::Least,
        count: Count { alone: 9, most: 27 },
    };
    let since = held::counts();
    let runs = SEARCH.runs(
        since,
        || {
            let folder = tempfile::tempdir()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let installed = two_hundred(folder.path());
            (folder, installed)
        },
        |(_, installed)| {
            let before = held::thread_time();
            for typed in KEYSTROKES {
                assert_eq!(apps::found(installed, typed, None, &[], 8).len(), 8);
            }
            let spent = held::thread_time().saturating_sub(before);
            u64::try_from(spent.as_nanos() / KEYSTROKES.len() as u128).unwrap_or(u64::MAX)
        },
    );
    let judged = SEARCH
        .judged(&runs)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    eprintln!("{judged}");
}
