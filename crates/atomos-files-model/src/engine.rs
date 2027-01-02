// SPDX-License-Identifier: GPL-3.0-or-later

//! A folder searched as GNOME Files 52 searches one
//! (`src/nautilus-search-engine.c`), through the person's search service
//! where its index holds the folder, as upstream asks Tracker for a
//! location Tracker indexes, and walked where it does not (roadmap M22.54).
//!
//! A folder of the home is asked of the service on the session bus
//! (`atomos-search-interface`'s `Find`, the bus starting the service where
//! it does not run), by a question of Files' own that names whether
//! hidden names are wanted -- Show Hidden Files -- never through the
//! shell's answer. Where the index holds the folder, its names are what
//! Files lists ([`search::indexed`]); where it does not, or the folder lies
//! outside the home, the folder is walked ([`search::walked`]). A service
//! that cannot be asked is said to the journal, and the search ends with
//! nothing found, the outcome saying that nothing was searched
//! ([`Ending::NotAsked`]): the walk stands in for no index that is there
//! but failing, so that a broken index is seen, never hidden.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use atomos_dbus::address::Unnamed;
use atomos_dbus::connection::Connection;
use atomos_journal::Priority;
use atomos_journal::message::files::FILES_INDEX_NOT_ASKED;
use atomos_search_interface::find::{self, Find, Found};

use crate::search::{self, Ending, Hit, Indexed, Outcome, PassedOver, Query, SearchBounds};

/// The longest the bus is waited for, and the service's answer: the bus
/// starts the service where it does not run, and a service that holds its
/// index answers from memory in milliseconds (measurement 0151).
const ANSWER: Duration = Duration::from_secs(5);

atomos_error::error! {
    /// Why the service could not be asked.
    #[derive(Debug)]
    enum Unasked {
        /// No session bus is named, as the bus's one reader says.
        #[error(transparent)]
        Unnamed(#[from] Unnamed),
        /// The folder has no `file` URI: its path is not absolute. Its path is
        /// not said: a person's folder is no text of the journal's (decision
        /// 0122, the coordinator's ruling of 2026-12-31).
        #[error("the folder is no absolute path")]
        Relative,
        /// The bus could not be reached.
        #[error("the session bus could not be reached")]
        Bus(#[from] atomos_dbus::connection::Error),
        /// The service was not asked, refused, or answered what is no answer.
        #[error(transparent)]
        Find(#[from] find::Error),
    }
}

/// The session bus [`searched`] asks the person's search on, as the bus's
/// one reader names it for this process: its variable, else the runtime
/// directory's socket -- so that Files, which links no bus client of its
/// own (§5), names the bus as every program of atomos names it.
///
/// # Errors
///
/// [`Unnamed`], where neither names a bus.
pub fn session_bus() -> Result<String, Unnamed> {
    atomos_dbus::address::of_the_process(atomos_dbus::address::Bus::Session)
}

/// Searches `folder` for `query` within `bounds`, the home at `home` and
/// the session bus at `bus`, as the bus's one reader names it
/// ([`atomos_dbus::address::of_the_process`]): its hits handed
/// to `found`; how it ended, and an error where the folder walked could not
/// be read.
///
/// # Errors
///
/// The walk's, where `folder` was walked and could not be read.
pub fn searched(
    folder: &Path,
    home: &Path,
    bus: Result<&str, Unnamed>,
    query: &Query,
    bounds: &SearchBounds,
    cancel: &AtomicBool,
    found: &mut dyn FnMut(Hit),
) -> Result<Outcome, crate::listing::Error> {
    if folder.starts_with(home) {
        match asked(folder, bus, query, bounds.hidden) {
            Ok(Found::Held {
                found: uris,
                complete,
                closed,
            }) => {
                let answer = Indexed {
                    found: &uris,
                    complete,
                    closed: &closed,
                };
                return Ok(search::indexed(
                    folder, &answer, query, bounds, cancel, found,
                ));
            }
            Ok(Found::Unheld) => {}
            Err(unasked) => {
                atomos_journal::say(
                    Priority::Warning,
                    &FILES_INDEX_NOT_ASKED,
                    format!(
                        "a folder's search was not asked of the person's search: {}",
                        atomos_error::said(&unasked)
                    ),
                );
                return Ok(Outcome {
                    shown: 0,
                    ending: Ending::NotAsked,
                    passed_over: PassedOver::default(),
                    // Nothing was searched, which the ending says.
                    index_unread: false,
                });
            }
        }
    }
    search::walked(folder, query, bounds, cancel, found)
}

/// What the person's search service on the bus at `bus` answers for
/// `folder` and `query`, hidden names wanted where `hidden` says so.
fn asked(
    folder: &Path,
    bus: Result<&str, Unnamed>,
    query: &Query,
    hidden: bool,
) -> Result<Found, Unasked> {
    let address = bus?;
    // Spelt as the service spells a folder, whatever slash the home's
    // variable ends in: by its names alone.
    let folder: PathBuf = folder.components().collect();
    let folder_uri = atomos_uri::file::write(&folder).map_err(|_| Unasked::Relative)?;
    let mut connection = Connection::open(address, ANSWER)?;
    let asked = Find {
        folder: folder_uri,
        text: query.text().to_owned(),
        hidden,
    };
    Ok(find::asked(&mut connection, &asked, ANSWER)?)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;

    use atomos_dbus::address::Unnamed;
    use atomos_search_interface::find::{self, Find, Found};
    use atomos_testkit::bus::Scripted;
    use tempfile::TempDir;

    use super::{searched, session_bus};
    use crate::search::{Ending, Query, SearchBounds};

    /// A home of the test's own: a report at its root, one in a folder, a
    /// hidden one, and one in each of two folders the index holds closed,
    /// `node_modules` and a hidden `.git`.
    fn home() -> TempDir {
        let home = tempfile::Builder::new()
            .prefix("searching-")
            .tempdir()
            .expect("a home");
        let made = fs::create_dir(home.path().join("Documents"))
            .and_then(|()| fs::write(home.path().join("Documents/report.odt"), b""))
            .and_then(|()| fs::write(home.path().join("a report.txt"), b""))
            .and_then(|()| fs::write(home.path().join(".report"), b""))
            .and_then(|()| fs::create_dir_all(home.path().join("node_modules/pad")))
            .and_then(|()| fs::write(home.path().join("node_modules/pad/report.js"), b""))
            .and_then(|()| fs::create_dir(home.path().join(".git")))
            .and_then(|()| fs::write(home.path().join(".git/report"), b""));
        made.expect("the home laid");
        home
    }

    /// The `file` URI of `path`.
    fn uri(path: &Path) -> String {
        atomos_uri::file::write(path).expect("a URI")
    }

    /// A bus on which the search service answers its one question with
    /// `found`, and the question it heard.
    fn answering(found: Found) -> (Scripted, mpsc::Receiver<Find>) {
        let (hearing, heard) = mpsc::channel();
        let bus = Scripted::serve(move |client| {
            client.authenticate(false);
            client.welcome();
            let call = client.message();
            hearing
                .send(find::read(call.body().unwrap_or(&[])).expect("a question"))
                .expect("heard");
            client.send(&find::answer(&call, &found).expect("an answer"));
        });
        (bus, heard)
    }

    /// The names a search of `folder` for "report" finds, relative to it
    /// and sorted, and what ended it; the home at `home`, the bus at `bus`.
    fn found(folder: &Path, home: &Path, bus: Option<&str>) -> (Vec<String>, Ending) {
        let query = Query::new("report").expect("a query");
        let mut hits = Vec::new();
        let outcome = searched(
            folder,
            home,
            bus.ok_or(Unnamed::Session),
            &query,
            &SearchBounds::DEFAULT,
            &AtomicBool::new(false),
            &mut |hit| {
                hits.push(
                    hit.path
                        .strip_prefix(folder)
                        .expect("beneath the folder")
                        .to_string_lossy()
                        .into_owned(),
                );
            },
        )
        .expect("searched");
        hits.sort();
        assert_eq!(outcome.shown, hits.len());
        (hits, outcome.ending)
    }

    /// Verifies: R4.6. Technique: partition. Oracle: specification.
    ///
    /// A folder of the home is asked of the person's search by Files' own
    /// question -- the folder spelt without the slash its path was given
    /// with -- and where the index holds the folder, its names are what
    /// Files lists, and the folders it holds closed are walked, a hidden
    /// one not (roadmap M22.54; clarity round 36, A36-3): a service of the
    /// test's own answers names unlike the walk's.
    #[test]
    fn a_folder_the_index_holds_lists_the_index_s_names_and_walks_its_closed_ones() {
        let home = home();
        let (bus, heard) = answering(Found::Held {
            found: vec![uri(&home.path().join("Documents/report.odt"))],
            complete: false,
            closed: vec![
                uri(&home.path().join("node_modules")),
                uri(&home.path().join(".git")),
            ],
        });
        let slashed = Path::new(&format!("{}/", home.path().display())).to_path_buf();
        let (names, outcome) = found(&slashed, home.path(), Some(bus.address()));
        bus.ended();
        assert_eq!(
            names,
            ["Documents/report.odt", "node_modules/pad/report.js"]
        );
        assert_eq!(outcome, Ending::Index, "the index's answer was cut short");
        assert_eq!(
            heard.recv().expect("heard"),
            Find {
                folder: uri(home.path()),
                text: "report".to_owned(),
                hidden: false,
            }
        );
    }

    /// Verifies: R4.6. Technique: partition. Oracle: specification.
    ///
    /// A folder the index does not hold, and one outside the home, is
    /// walked (roadmap M22.54): not held, and outside the home with no bus
    /// asked, against the tree's names that hold the text.
    #[test]
    fn a_folder_the_index_does_not_hold_is_walked() {
        let home = home();
        let walked = vec![
            "Documents/report.odt".to_owned(),
            "a report.txt".to_owned(),
            "node_modules/pad/report.js".to_owned(),
        ];
        let (bus, _heard) = answering(Found::Unheld);
        assert_eq!(
            found(home.path(), home.path(), Some(bus.address())),
            (walked.clone(), Ending::Complete)
        );
        bus.ended();
        let elsewhere = Path::new("/nonexistent-home");
        assert_eq!(
            found(home.path(), elsewhere, None),
            (walked, Ending::Complete)
        );
    }

    /// Verifies: R13.2. Technique: fault-injection. Oracle: specification.
    ///
    /// A search service that cannot be asked is said, never hidden by a
    /// walk: the search ends with nothing found, saying nothing was
    /// searched ("detect and warn") -- no bus named, a bus not there, a
    /// refusal, a folder with no URI.
    #[test]
    fn a_service_that_cannot_be_asked_ends_the_search_unasked() {
        let home = home();
        let nothing = (Vec::new(), Ending::NotAsked);
        assert_eq!(found(home.path(), home.path(), None), nothing);
        let gone = home.path().join("no-bus");
        let address = format!("unix:path={}", gone.display());
        assert_eq!(found(home.path(), home.path(), Some(&address)), nothing);
        let refusing = Scripted::serve(|client| {
            client.authenticate(false);
            client.welcome();
            let call = client.message();
            client.send(
                &atomos_dbus::message::Message::error(
                    &call,
                    atomos_dbus::specified::LIMITS_EXCEEDED,
                    "too many",
                )
                .expect("a refusal"),
            );
        });
        assert_eq!(
            found(home.path(), home.path(), Some(refusing.address())),
            nothing
        );
        refusing.ended();
        let relative = Path::new("relative");
        assert_eq!(found(relative, Path::new(""), Some(&address)), nothing);
    }

    /// Verifies: R13.2. Technique: scenario. Oracle: specification.
    ///
    /// The bus Files asks its search on is the one the bus's one reader
    /// names for the process, whatever the process's environment.
    #[test]
    fn the_session_bus_is_the_one_the_bus_s_reader_names() {
        assert_eq!(
            session_bus(),
            atomos_dbus::address::of_the_process(atomos_dbus::address::Bus::Session)
        );
    }
}
