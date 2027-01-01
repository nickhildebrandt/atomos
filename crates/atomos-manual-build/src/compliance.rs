// SPDX-License-Identifier: Apache-2.0

//! The Grundschutz++ catalogue's pin (roadmap M14.30): `pin` fetches the
//! BSI's catalogue at a commit of its repository, reads it as a release
//! (`atomos_compliance::grundschutz::Pinned::of`), holds the compliance
//! data set's rows to it (`grundschutz::held`) and writes the pin -- the
//! commit, the document's digest and the catalogue's versions -- into
//! `atomos-compliance`; `check` fetches the pinned commit again, refuses
//! the document where its SHA-256 is no longer the pin's, fails where the
//! pin is no longer what it writes or the rows no longer hold to the
//! release, and counts the requirements no row maps. No part of the
//! catalogue is written into the tree (its licence, `grundschutz`'s
//! documentation says why), and a test reaches no network: the check is
//! what holds the rows to the BSI's document.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_compliance::Row;
use atomos_compliance::grundschutz::{self, Held, Pin, Pinned, Refused, Unheld};
use atomos_engine::upstream::Unfetched;
use atomos_syscall_process::replacement::{self, Attributes, Existing};

/// Where the catalogue's document is at the commit `commit` of the BSI's
/// repository (`grundschutz::SOURCE`): `grundschutz::DOCUMENT` there, as
/// GitHub serves a file of a commit. The tool fetches it from a developer's
/// machine; no machine atomos builds reaches it.
pub(crate) fn location(commit: &str) -> String {
    format!(
        "https://raw.githubusercontent.com/BSI-Bund/Stand-der-Technik-Bibliothek/{commit}/{}",
        grundschutz::DOCUMENT
    )
}

/// The pin, in the workspace.
pub(crate) const PIN_FILE: &str = "crates/atomos-compliance/src/grundschutz/pin.rs";

atomos_error::error! {
    /// Why the catalogue was not pinned, or its pin does not hold.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// It was not fetched.
        #[error("fetching {url}")]
        Unfetched {
            /// From where.
            url: String,
            /// Why.
            #[source]
            source: Unfetched,
        },
        /// It is no release of the catalogue, or not the pinned one.
        #[error("the catalogue at {url}")]
        Refused {
            /// From where.
            url: String,
            /// Why.
            #[source]
            source: Refused,
        },
        /// The rows do not hold to the release.
        #[error("the compliance data set's rows and the catalogue at {url}")]
        Unheld {
            /// From where.
            url: String,
            /// Why.
            #[source]
            source: Unheld,
        },
        /// The pin was not read or written.
        #[error("{doing} {path}", path = path.display())]
        File {
            /// What was done.
            doing: &'static str,
            /// The pin.
            path: PathBuf,
            /// Why it failed.
            #[source]
            source: std::io::Error,
        },
        /// The pin is not what the pinned release writes.
        #[error(
            "{path} is not the pin of the pinned release: `cargo xtask compliance update --commit {commit}` \
             writes it again", path = path.display()
        )]
        Differs {
            /// The pin.
            path: PathBuf,
            /// The pinned commit.
            commit: &'static str,
        },
    }
}

/// The catalogue at `commit`, fetched with `download`, pinned once `rows`
/// hold to it: its pin written into the workspace at `workspace`. Answers
/// the release and how the rows stand to it.
pub(crate) fn pin(
    workspace: &Path,
    commit: &str,
    rows: &[Row],
    download: crate::oracles::Download<'_>,
) -> Result<(Pinned, Held), Error> {
    let url = location(commit);
    let bytes = fetched(download, &url)?;
    let pinned = Pinned::of(commit, &bytes).map_err(|source| Error::Refused {
        url: url.clone(),
        source,
    })?;
    let held = grundschutz::held(&pinned, rows).map_err(|source| Error::Unheld { url, source })?;
    let path = workspace.join(PIN_FILE);
    let text = grundschutz::written(&pinned);
    replacement::replace(
        &path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(|source| Error::File {
        doing: "writing",
        path,
        source,
    })?;
    Ok((pinned, held))
}

/// The release `pin` names -- `grundschutz::PIN`, the pinned one -- fetched
/// with `download` again and held to it, the pin in the workspace at
/// `workspace` held to the release, and `rows` held to it. Answers the
/// release and how the rows stand to it.
pub(crate) fn check(
    workspace: &Path,
    pin: &Pin,
    rows: &[Row],
    download: crate::oracles::Download<'_>,
) -> Result<(Pinned, Held), Error> {
    let url = location(pin.commit);
    let bytes = fetched(download, &url)?;
    let pinned = pin.admit(&bytes).map_err(|source| Error::Refused {
        url: url.clone(),
        source,
    })?;
    let path = workspace.join(PIN_FILE);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::File {
        doing: "reading",
        path: path.clone(),
        source,
    })?;
    if text != grundschutz::written(&pinned) {
        return Err(Error::Differs {
            path,
            commit: pin.commit,
        });
    }
    let held = grundschutz::held(&pinned, rows).map_err(|source| Error::Unheld { url, source })?;
    Ok((pinned, held))
}

/// What `url` answers, at most a catalogue's most.
fn fetched(download: crate::oracles::Download<'_>, url: &str) -> Result<Vec<u8>, Error> {
    let most = u64::try_from(atomos_oscal::catalogue::MOST).unwrap_or(u64::MAX);
    download(url, most).map_err(|source| Error::Unfetched {
        url: url.to_owned(),
        source,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use atomos_compliance::grundschutz::{self, Held, Pin, Refused, Unheld};
    use atomos_compliance::{Carrying, Requirement, Row, Standing};
    use atomos_engine::upstream::Unfetched;

    use super::{Error, PIN_FILE, check, location, pin};

    /// A commit's full name.
    const COMMIT: &str = "91e640d02c7297417fa2bdee15b0b6084416e964";

    /// The UUID of the catalogue's one requirement.
    const UUID: &str = "80351189-6ffc-495e-a995-6219b9704724";

    /// A catalogue of one requirement, as the BSI writes one.
    const CATALOGUE: &str = r#"{"catalog": {"uuid": "a101d59a-e82a-48e2-bd7e-9fc9266c3fe3",
        "metadata": {"title": "A user catalogue", "last-modified": "2026-12-18T06:16:05Z",
                     "version": "2026-12-18", "oscal-version": "1.2.3"},
        "groups": [{"title": "Configuration", "controls": [{"id": "_c", "title": "A requirement",
            "props": [{"name": "label", "value": "KONF.1.1"},
                      {"name": "alt-identifier", "value": "80351189-6ffc-495e-a995-6219b9704724"}]}]}]}}"#;

    /// A row of the requirement labelled `label` of the UUID `uuid`.
    const fn row(label: &'static str, uuid: &'static str) -> Row {
        Row {
            requirement: Requirement::Grundschutz(grundschutz::requirement(label, uuid)),
            standing: Standing::Organisational(Carrying {
                how: "",
                decisions: &[],
                claims: &[],
            }),
        }
    }

    /// The rows of a data set that maps the catalogue's one requirement.
    pub(crate) const ROWS: [Row; 1] = [row("KONF.1.1", UUID)];

    /// A download that answers `bytes` and records what it was asked.
    fn serving<'a>(
        bytes: &'static [u8],
        asked: &'a Mutex<Vec<(String, u64)>>,
    ) -> impl Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync + 'a {
        move |url: &str, most: u64| {
            asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((url.to_owned(), most));
            Ok(bytes.to_vec())
        }
    }

    /// A download that answers a catalogue of one requirement, whatever it
    /// is asked.
    pub(crate) fn serving_catalogue() -> impl Fn(&str, u64) -> Result<Vec<u8>, Unfetched> + Sync {
        |_: &str, _: u64| Ok(CATALOGUE.as_bytes().to_vec())
    }

    /// A workspace of the test's own, with the pin's directory.
    fn workspace() -> tempfile::TempDir {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let pin = workspace.path().join(PIN_FILE);
        std::fs::create_dir_all(pin.parent().unwrap_or(Path::new("."))).expect("made");
        workspace
    }

    /// The pin of the release `pin` wrote into `workspace`, as the crate
    /// records one.
    fn recorded(pinned: &grundschutz::Pinned) -> Pin {
        Pin {
            commit: COMMIT,
            sha256: pinned.sha256.clone().leak(),
            version: pinned.version.clone().leak(),
            oscal_version: pinned.oscal_version.clone().leak(),
        }
    }

    /// Verifies: REQ-COMPLIANCE-10. Technique: scenario (pinned, then
    /// checked; the pin changed; the document changed). Oracle:
    /// specification -- the pin is written from the document fetched at
    /// the commit's location, no more than a catalogue's most, once the
    /// rows hold to it, and a check holds the document to the pin, the pin
    /// to the document and the rows to the release, counting what no row
    /// maps.
    ///
    /// Class: P.
    #[test]
    fn a_pinned_release_is_checked_and_a_changed_pin_or_document_fails_the_check() {
        let workspace = workspace();
        let asked = Mutex::new(Vec::new());
        let (pinned, held) = pin(
            workspace.path(),
            COMMIT,
            &ROWS,
            &serving(CATALOGUE.as_bytes(), &asked),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(pinned.requirements.len(), 1);
        assert_eq!(
            held,
            Held {
                mapped: 1,
                unmapped: 0
            }
        );
        assert_eq!(
            location(COMMIT),
            "https://raw.githubusercontent.com/BSI-Bund/Stand-der-Technik-Bibliothek/\
             91e640d02c7297417fa2bdee15b0b6084416e964/control_layer/Grundschutz++/\
             Grundschutz++-resolved_catalog.json"
        );
        let file = workspace.path().join(PIN_FILE);
        let written = std::fs::read_to_string(&file).expect("the pin");
        assert_eq!(written, grundschutz::written(&pinned));
        assert!(!written.contains("KONF"), "{written}");
        let pin_of = recorded(&pinned);
        assert_eq!(
            check(
                workspace.path(),
                &pin_of,
                &[],
                &serving(CATALOGUE.as_bytes(), &asked)
            )
            .map(|(_, held)| held)
            .ok(),
            Some(Held {
                mapped: 0,
                unmapped: 1
            })
        );
        let most = u64::try_from(atomos_oscal::catalogue::MOST).expect("a size");
        assert_eq!(
            *asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [(location(COMMIT), most), (location(COMMIT), most)]
        );

        std::fs::write(&file, format!("{written}// changed\n")).expect("changed");
        match check(
            workspace.path(),
            &pin_of,
            &ROWS,
            &serving(CATALOGUE.as_bytes(), &asked),
        ) {
            Err(Error::Differs { path, commit }) => {
                assert_eq!((path, commit), (file.clone(), COMMIT));
            }
            other => panic!("{other:?}"),
        }
        let changed: &'static [u8] = CATALOGUE.replace("KONF.1.1", "KONF.1.2").leak().as_bytes();
        match check(workspace.path(), &pin_of, &ROWS, &serving(changed, &asked)) {
            Err(Error::Refused {
                source: Refused::Digest { .. },
                ..
            }) => {}
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-COMPLIANCE-10. Technique: partition (a row the release
    /// labels otherwise at a pin; a row of a UUID the release does not hold
    /// at a check). Oracle: specification -- a release the rows do not hold
    /// to is not pinned, and the check fails with the row.
    ///
    /// Class: P.
    #[test]
    fn rows_that_do_not_hold_to_the_release_fail_the_pin_and_the_check() {
        let workspace = workspace();
        let asked = Mutex::new(Vec::new());
        match pin(
            workspace.path(),
            COMMIT,
            &[row("KONF.1.2", UUID)],
            &serving(CATALOGUE.as_bytes(), &asked),
        ) {
            Err(Error::Unheld {
                url,
                source:
                    Unheld::Relabelled {
                        label, released, ..
                    },
            }) => assert_eq!(
                (url, label, released.as_str()),
                (location(COMMIT), "KONF.1.2", "KONF.1.1")
            ),
            other => panic!("{other:?}"),
        }
        assert!(!workspace.path().join(PIN_FILE).exists());
        let (pinned, _) = pin(
            workspace.path(),
            COMMIT,
            &ROWS,
            &serving(CATALOGUE.as_bytes(), &asked),
        )
        .expect("pinned");
        let missing = "00000000-0000-4000-8000-000000000000";
        match check(
            workspace.path(),
            &recorded(&pinned),
            &[row("KONF.9", missing)],
            &serving(CATALOGUE.as_bytes(), &asked),
        ) {
            Err(Error::Unheld {
                source: Unheld::Missing { uuid, .. },
                ..
            }) => assert_eq!(uuid, missing),
            other => panic!("{other:?}"),
        }
    }

    /// Verifies: REQ-COMPLIANCE-10. Technique: fault-injection (nothing
    /// fetched, no catalogue fetched, the pin not writable, the pin
    /// not there). Oracle: specification -- each failure said with what
    /// failed, and nothing written.
    ///
    /// Class: P.
    #[test]
    fn a_fetch_a_document_or_a_pin_that_fails_fails_the_task_and_says_why() {
        let workspace = workspace();
        let asked = Mutex::new(Vec::new());
        let nothing = |url: &str, _: u64| {
            Err(Unfetched::Unrecorded {
                path: url.to_owned(),
            })
        };
        match pin(workspace.path(), COMMIT, &ROWS, &nothing) {
            Err(Error::Unfetched { url, .. }) => assert_eq!(url, location(COMMIT)),
            other => panic!("{other:?}"),
        }
        match pin(workspace.path(), COMMIT, &ROWS, &serving(b"{}", &asked)) {
            Err(Error::Refused {
                source: Refused::Unread(_),
                url,
            }) => assert_eq!(url, location(COMMIT)),
            other => panic!("{other:?}"),
        }
        assert!(!workspace.path().join(PIN_FILE).exists());
        let pinned = grundschutz::Pinned::of(COMMIT, CATALOGUE.as_bytes()).expect("a release");
        match check(
            workspace.path(),
            &recorded(&pinned),
            &ROWS,
            &serving(CATALOGUE.as_bytes(), &asked),
        ) {
            Err(Error::File { doing, .. }) => assert_eq!(doing, "reading"),
            other => panic!("{other:?}"),
        }
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        match pin(
            elsewhere.path(),
            COMMIT,
            &ROWS,
            &serving(CATALOGUE.as_bytes(), &asked),
        ) {
            Err(Error::File { doing, path, .. }) => {
                assert_eq!((doing, path), ("writing", elsewhere.path().join(PIN_FILE)));
            }
            other => panic!("{other:?}"),
        }
        let said = atomos_error::said(
            &pin(workspace.path(), COMMIT, &ROWS, &nothing).expect_err("failed"),
        );
        assert!(
            said.starts_with(&format!("fetching {}", location(COMMIT))),
            "{said}"
        );
    }
}
