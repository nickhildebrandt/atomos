// SPDX-License-Identifier: Apache-2.0

//! The table of apps
//! ([decision 0396](../../../docs/decisions/0396-every-application-of-a-person-runs-under-an-app-uid-of-its-own.md)):
//! one row per app of the catalogue, by which each app of a person runs
//! under a number of its own (`atomos_accounts::app`) -- its index, the
//! app's part of the number, and its short name, the name of its user and
//! group for each person.
//!
//! **Append-only.** A row's index, short name, application ID and first
//! release never change, a row is never taken out, and a retired row stays
//! retired: so no index is ever given twice, and nothing an app left on a
//! person's disk -- its directory, owned by its number -- can belong to
//! another. atomos-conformance's C-APPS-1 holds every commit of a change
//! to it against the tree before. An app that leaves the images keeps its
//! row, marked with the release it left in ([`App::retired`]); one that
//! comes is a row after the last.
//!
//! **The catalogue** is every app of atomos's one table of programs -- a
//! program a person starts by its name, with an application ID
//! (`atomos_programs::Role::App`) --, carried by an image yet or not: an
//! index costs nothing, and a later one keeps the order apps came in. The
//! table's test holds it to the one table of programs. The browser, a
//! package's app, enters with its move to its number (the brief
//! 04-browsernumber), once its application ID is proven.
//!
//! **An app's own unit.** A program whose manifest says
//! [`crate::User::App`] runs as the template `app-<AppID>@.service` of its
//! row ([`App::template`]), an instance for each person, as the person's
//! user and group of the app's short name.

use atomos_accounts::app::{AppIndex, ShortName};

/// What every directory of a person's apps is under, beneath `/var/lib`
/// and beneath `/run`: `/var/lib/atomos-apps/<p>` is the person's apps'
/// file system, opened with the person's key at their login (decision 0396,
/// point 4), each app's directory in it its own ([`App::directory`]).
pub const DIRECTORY: &str = "atomos-apps";

/// Where the person `person`'s apps keep what they keep,
/// `/var/lib/atomos-apps/<person>`: the mount point of the person's apps'
/// file system, which an app's unit asserts is mounted before it starts.
/// `person` is the person's uid in digits, or `%i` in a template of the
/// person's instances.
#[must_use]
pub fn persons_apps(person: &str) -> String {
    format!("/var/lib/{DIRECTORY}/{person}")
}

/// A row of the table of apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App {
    /// Its index, its part of the number each person's instance of it runs
    /// under: never another row's, retired or not.
    pub index: AppIndex,
    /// Its short name: what its user and group are named by for each
    /// person, `<short name>-<p>`, and its directory under the person's
    /// apps; never another row's.
    pub short: ShortName,
    /// Its application ID: its desktop entry's ID without `.desktop`, a
    /// D-Bus well-known name (decision 0239), which its unit is named by --
    /// its program's in atomos's one table of programs, never written here.
    pub id: &'static str,
    /// Its program, as it is installed: the name of its binary, the table
    /// of programs' too.
    pub program: &'static str,
    /// The release whose table first holds the row: `1.0` for every row
    /// written before it.
    pub first: &'static str,
    /// The release whose images no longer carry it, where it has left
    /// them: its index and short name are given no other app.
    pub retired: Option<&'static str>,
}

impl App {
    /// The template of its unit, `app-<AppID>@.service`: the unit each
    /// person's instance of it runs as (`atomos_app_id::app_unit_for`),
    /// the ID escaped as systemd escapes a part of a unit's name.
    #[must_use]
    pub fn template(&self) -> String {
        format!("{}@.service", self.stem())
    }

    /// Its directory for the person `person`, below `/var/lib` and below
    /// `/run`, `atomos-apps/<person>/<short name>`: made by systemd under
    /// its number, its own alone (mode 0700), as its unit's state and
    /// runtime directory. `person` is the person's uid in digits, or `%i`
    /// in a template of the person's instances.
    #[must_use]
    pub fn directory(&self, person: &str) -> String {
        format!("{DIRECTORY}/{person}/{}", self.short.word())
    }

    /// The name its unit's file and its instances begin with,
    /// `app-<AppID>`: the template's ([`App::template`]) without `@` and
    /// what follows, which its program's manifest names it by.
    #[must_use]
    pub fn stem(&self) -> String {
        let unit = atomos_app_id::app_unit(self.id);
        unit.strip_suffix(".service").unwrap_or(&unit).to_owned()
    }
}

/// `index` as an app's index, where the table is compiled: an index of 999
/// or more stops the build.
const fn index(index: u16) -> AppIndex {
    match AppIndex::new(index) {
        Some(index) => index,
        None => panic!("an app's index is below 999"),
    }
}

/// `name` as an app's short name, where the table is compiled: one that is
/// none stops the build.
const fn short(name: &'static str) -> ShortName {
    match ShortName::new(name) {
        Some(short) => short,
        None => panic!("an app's short name is lower-case words joined by dashes"),
    }
}

/// The application ID of `program`, an app of atomos's one table of
/// programs, where the table is compiled: the ID is that table's alone, and
/// a program with none stops the build.
const fn identifier(program: &atomos_programs::Program) -> &'static str {
    match program.identifier {
        Some(identifier) => identifier.word(),
        None => panic!("an app of the table of apps has an application ID"),
    }
}

/// The table: every row ever written, in the order of their indexes.
pub const APPS: [App; 12] = [
    App {
        index: index(0),
        short: short("archive-manager"),
        id: identifier(&atomos_programs::ARCHIVE_MANAGER),
        program: atomos_programs::ARCHIVE_MANAGER.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(1),
        short: short("calculator"),
        id: identifier(&atomos_programs::CALCULATOR),
        program: atomos_programs::CALCULATOR.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(2),
        short: short("camera"),
        id: identifier(&atomos_programs::CAMERA),
        program: atomos_programs::CAMERA.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(3),
        short: short("clocks"),
        id: identifier(&atomos_programs::CLOCKS),
        program: atomos_programs::CLOCKS.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(4),
        short: short("console"),
        id: identifier(&atomos_programs::CONSOLE),
        program: atomos_programs::CONSOLE.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(5),
        short: short("document-scanner"),
        id: identifier(&atomos_programs::DOCUMENT_SCANNER),
        program: atomos_programs::DOCUMENT_SCANNER.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(6),
        short: short("files"),
        id: identifier(&atomos_programs::FILES),
        program: atomos_programs::FILES.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(7),
        short: short("sound-recorder"),
        id: identifier(&atomos_programs::SOUND_RECORDER),
        program: atomos_programs::SOUND_RECORDER.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(8),
        short: short("system-monitor"),
        id: identifier(&atomos_programs::SYSTEM_MONITOR),
        program: atomos_programs::SYSTEM_MONITOR.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(9),
        short: short("system-settings"),
        id: identifier(&atomos_programs::SYSTEM_SETTINGS),
        program: atomos_programs::SYSTEM_SETTINGS.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(10),
        short: short("text-editor"),
        id: identifier(&atomos_programs::TEXT_EDITOR),
        program: atomos_programs::TEXT_EDITOR.name,
        first: "1.0",
        retired: None,
    },
    App {
        index: index(11),
        short: short("weather"),
        id: identifier(&atomos_programs::WEATHER),
        program: atomos_programs::WEATHER.name,
        first: "1.0",
        retired: None,
    },
];

/// The row of index `index`; none where no row has it.
#[must_use]
pub fn app(index: AppIndex) -> Option<&'static App> {
    APPS.iter().find(|app| app.index == index)
}

/// The row of the application ID `id`; none where no row has it.
#[must_use]
pub fn of_id(id: &str) -> Option<&'static App> {
    APPS.iter().find(|app| app.id == id)
}

/// The row of the short name `short`; none where no row has it.
#[must_use]
pub fn of_short(short: &str) -> Option<&'static App> {
    APPS.iter().find(|app| app.short.word() == short)
}

#[cfg(test)]
mod tests {
    //! The table's three makers, each also run where a test runs, not only
    //! where the table is compiled: each gives what it is handed where that
    //! is a row's part, and stops with its own words where it is none.

    use atomos_accounts::app::{AppIndex, ShortName};

    use super::{identifier, index, short};

    /// Verifies: R18.1. Technique: boundary. Oracle: specification
    /// (decision 0396 point 1: an app's index is below 999).
    #[test]
    fn an_index_below_999_is_an_app_s_index() {
        assert_eq!(index(0), AppIndex::new(0).expect("an index"));
        assert_eq!(index(998).get(), 998);
    }

    /// Verifies: R18.1. Technique: boundary. Oracle: specification
    /// (decision 0396 point 1: 999 is the person's apps' group, no app's).
    #[test]
    #[should_panic(expected = "an app's index is below 999")]
    fn an_index_of_999_stops_the_table() {
        let _ = index(999);
    }

    /// Verifies: R18.1. Technique: partition. Oracle: specification
    /// (`atomos_accounts::app::ShortName`: words of lower-case letters
    /// joined by dashes, the name of a person's user of the app, decision
    /// 0396 point 3).
    #[test]
    fn a_short_name_of_lower_case_words_is_an_app_s_short_name() {
        assert_eq!(
            short("sound-recorder"),
            ShortName::new("sound-recorder").expect("a short name")
        );
    }

    /// Verifies: R18.1. Technique: partition. Oracle: specification
    /// (`atomos_accounts::app::ShortName`: no capital letter).
    #[test]
    #[should_panic(expected = "an app's short name is lower-case words joined by dashes")]
    fn a_short_name_of_capitals_stops_the_table() {
        let _ = short("Sound-Recorder");
    }

    /// Verifies: R18.1. Technique: example. Oracle: reference (atomos's one
    /// table of programs, which every row takes its application ID from).
    #[test]
    fn an_app_s_application_id_is_its_program_s() {
        let calculator = atomos_programs::CALCULATOR;
        let expected = calculator.identifier.expect("the Calculator's ID").word();
        assert_eq!(identifier(&calculator), expected);
    }

    /// Verifies: R18.1. Technique: example. Oracle: specification (decision
    /// 0396 point 2: a row's application ID is its program's).
    #[test]
    #[should_panic(expected = "an app of the table of apps has an application ID")]
    fn a_program_with_no_application_id_stops_the_table() {
        let _ = identifier(&atomos_programs::Program {
            identifier: None,
            ..atomos_programs::CALCULATOR
        });
    }
}
