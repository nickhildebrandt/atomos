// SPDX-License-Identifier: Apache-2.0

//! `release describe <package> <version> <commit> <into>`: a release's bill
//! of materials and its guide, written beside its Debian package.
//!
//! **Read from the package, as it is.** The programs it names are those
//! atomos's one table names for a release (`atomos-programs`): the command
//! line, every program an image carries beside it
//! ([`atomos_programs::beside`]) in [`super::LIBRARY`], and the atomos
//! Desktop's ([`atomos_programs::desktop`]) in its tree there, each at its
//! role's place. Each is read out of the package's data -- its SHA-256 is
//! that of the bytes a person installs -- with the list of the crates it is
//! built from, which the release wrote beside the programs and the package
//! holds in `crates/` (roadmap M4.102, `atomos_engine::sbom::crates`): the
//! list an image's bill reads, so that the package's bill and an image's
//! name a program by the same crates. A program of the table the package
//! does not hold, or one without its list, is refused by its place: a bill
//! that left it out, or named its crates as unknown, would say less than
//! the release ships.
//!
//! **One writer.** The document is written by the engine's writer of bills
//! (`atomos_engine::sbom::package`), the one an image's is written by,
//! whose tests hold every shape of document it writes to CycloneDX 1.7's
//! own schema (decision 0119).
//!
//! **The same package gives the same files.** The time is
//! `SOURCE_DATE_EPOCH`, the commit's, which every time in the package is
//! (reproducible-builds.org's definition); nothing is read from a clock or
//! the machine.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_archive::tar::Kind;
use atomos_engine::manifest::{Kind as LaidKind, Laid, LaidFile};
use atomos_engine::sbom::{self, crates};
use atomos_programs::Program;

use super::{Error, sha256};

/// What a release's build asked to be described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The Debian package's file.
    pub(crate) package: PathBuf,
    /// The release's version: `0.1.0-nightly.20261213`.
    pub(crate) version: String,
    /// The commit its programs were built from, as `ci/revision.py` states
    /// it (decision 0068).
    pub(crate) commit: String,
    /// The commit's time, `SOURCE_DATE_EPOCH`, in RFC 3339 at UTC, as the
    /// bill says it: `2026-12-13T10:00:00Z`.
    pub(crate) built: String,
}

/// What was written: the bill's and the guide's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Described {
    /// The bill of materials.
    pub(crate) bill: PathBuf,
    /// The guide.
    pub(crate) guide: PathBuf,
}

/// A program of the release, where its package holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    /// Its name.
    name: String,
    /// Its file, from the package's root.
    path: String,
}

/// Every program a release's package holds, in the order its bill names
/// them: the command line, then every program of atomos's one table an
/// image carries beside it, then the atomos Desktop's, each in the table's
/// order.
fn places() -> Vec<Place> {
    let library = |program: &str| format!("{}/{program}", super::LIBRARY);
    let beside = atomos_programs::beside();
    let desktop = atomos_programs::desktop();
    std::iter::once(Place {
        name: super::COMMAND_LINE.to_owned(),
        path: library(super::COMMAND_LINE),
    })
    .chain(beside.iter().map(|program| Place {
        name: program.name.to_owned(),
        path: library(program.name),
    }))
    .chain(desktop.iter().map(|program: &&Program| Place {
        name: program.name.to_owned(),
        path: format!("{}/{}{}", super::LIBRARY, super::DESKTOP, program.path),
    }))
    .collect()
}

/// Where the list of the crates the program `name` is built from is in the
/// package.
fn list_of(name: &str) -> String {
    format!("{}/{}/{name}", super::LIBRARY, crates::DIRECTORY)
}

/// The package's bill of materials, as JSON, and every program it names:
/// read from `deb`, the package's bytes, at `path`.
///
/// # Errors
///
/// [`Error`]: the package is none, or holds a program of the release
/// without its list of crates, or not at all.
pub(crate) fn bill(asked: &Asked, deb: &[u8]) -> Result<String, Error> {
    let path = &asked.package;
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    if name != super::package_file(&asked.version) {
        return Err(Error::Malformed {
            path: path.clone(),
            why: format!(
                "a release of {} is the package {}",
                asked.version,
                super::package_file(&asked.version)
            ),
        });
    }
    let places = places();
    let wanted: BTreeSet<String> = places
        .iter()
        .flat_map(|place| [place.path.clone(), list_of(&place.name)])
        .collect();
    let files = read_files(path, deb, &wanted)?;
    let missing = |what: &str, place: &str| Error::Malformed {
        path: path.clone(),
        why: format!("it holds no /{place}, {what}"),
    };
    let mut programs = Vec::new();
    for place in &places {
        let bytes = files
            .get(&place.path)
            .ok_or_else(|| missing("a program of the release", &place.path))?;
        if place.name == super::COMMAND_LINE && !holds(bytes, asked.commit.as_bytes()) {
            return Err(Error::Malformed {
                path: path.clone(),
                why: format!(
                    "its /{} was not built from {}: it says another commit (decision 0068)",
                    place.path, asked.commit
                ),
            });
        }
        let list = list_of(&place.name);
        let text = files
            .get(&list)
            .ok_or_else(|| missing("the list of the crates a program is built from", &list))?;
        let linked =
            crates::read(&String::from_utf8_lossy(text)).map_err(|source| Error::Crates {
                path: path.clone(),
                list: list.clone(),
                source,
            })?;
        programs.push(Laid {
            name: place.name.clone(),
            kind: LaidKind::Program,
            part: None,
            files: vec![LaidFile {
                path: format!("/{}", place.path),
                sha256: sha256(bytes),
            }],
            crates: Some(linked),
        });
    }
    Ok(sbom::package(&sbom::Package {
        name: super::PACKAGE.to_owned(),
        debian_version: super::debian_version(&asked.version),
        architecture: super::ARCHITECTURE.to_owned(),
        distribution: super::DISTRIBUTION.to_owned(),
        sha256: sha256(deb),
        version: asked.version.clone(),
        commit: asked.commit.clone(),
        built: asked.built.clone(),
        programs,
    }))
}

/// Whether `bytes` hold `needle` somewhere.
fn holds(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

/// The regular files of `wanted` the package `deb` at `path` holds, by
/// their place from its root; every member read to the end of the data, so
/// that a package whose data does not read through is refused.
fn read_files(
    path: &Path,
    deb: &[u8],
    wanted: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    let unread = |source| Error::Contents {
        path: path.to_owned(),
        source,
    };
    let mut data = atomos_engine::deb::contents(deb).map_err(|source| Error::Package {
        path: path.to_owned(),
        source,
    })?;
    let mut files = BTreeMap::new();
    while let Some(member) = data.next_member().map_err(unread)? {
        let name = String::from_utf8_lossy(&member.name);
        let place = name.trim_start_matches("./").trim_start_matches('/');
        if member.kind == Kind::Regular && wanted.contains(place) {
            let bytes = data.contents(member.size).map_err(unread)?;
            files.insert(place.to_owned(), bytes);
        }
    }
    Ok(files)
}

/// The time `SOURCE_DATE_EPOCH` says, `stated` -- whole seconds since the
/// epoch, as reproducible-builds.org defines the variable -- in RFC 3339 at
/// UTC, as a bill says it.
///
/// # Errors
///
/// What it is where it is no such number.
pub(crate) fn epoch(stated: Option<&str>) -> Result<String, String> {
    let stated = stated.ok_or_else(|| {
        "SOURCE_DATE_EPOCH is not set: a release is described at its commit's time".to_owned()
    })?;
    stated
        .parse::<u64>()
        .ok()
        .filter(|_| stated.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|seconds| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
        .map(atomos_engine::moment::recorded)
        .ok_or_else(|| {
            format!("SOURCE_DATE_EPOCH is {stated:?}, not a number of seconds since the epoch")
        })
}

/// The bill and the guide of the release `asked` names, written into
/// `into` -- the directory its package is in -- read from the package as it
/// is, the guide naming the release key of the workspace at `workspace`.
///
/// # Errors
///
/// [`Error`], and neither file left written ([`super::write_all`]): the
/// package is none or misses a program of the release or its list, a key's
/// half in the workspace is not the one its page publishes, or a file
/// cannot be written.
pub(crate) fn describe(workspace: &Path, asked: &Asked, into: &Path) -> Result<Described, Error> {
    let deb = super::read(&asked.package)?;
    let bill = bill(asked, &deb)?;
    let halves = crate::site::release::halves(workspace)?;
    let guide = super::guide::written(&super::guide::Release {
        version: &asked.version,
        commit: &asked.commit,
        built: &asked.built,
        halves: &halves,
    });
    let described = Described {
        bill: into.join(super::bill(&asked.version)),
        guide: into.join(super::GUIDE),
    };
    super::write_all(&[
        (&described.bill, bill.as_bytes()),
        (&described.guide, guide.as_bytes()),
    ])?;
    Ok(described)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Asked, bill, describe, epoch};
    use crate::release::tests::{self as fixture, BUILT, COMMIT, PINNED, VERSION};
    use crate::release::{Error, guide, sha256};

    /// What a release's build asks for the package at `directory`.
    fn asked(directory: &Path) -> Asked {
        Asked {
            package: directory.join(crate::release::package_file(VERSION)),
            version: VERSION.to_owned(),
            commit: COMMIT.to_owned(),
            built: BUILT.to_owned(),
        }
    }

    /// Requirement: the release's bill names every program of the release
    /// its package holds -- the command line, the programs beside it, the
    /// atomos Desktop's -- by the SHA-256 of the bytes the package holds and
    /// its place there, with the crates the list beside it names, and the
    /// package by its own SHA-256 (roadmap M0.345; docs/releases.md); and
    /// the guide is the release's. Technique: one package laid out as
    /// `ci/release-package.sh` makes it, of every program atomos's table
    /// names. Oracles: the package's own files, hashed here; atomos's one
    /// table of programs; the guide as its writer writes it for the
    /// workspace's published key.
    #[test]
    fn the_bill_names_every_program_the_package_holds_by_its_bytes_and_crates() {
        let directory = tempfile::tempdir().expect("a directory");
        let files = fixture::files();
        let deb = fixture::deb(&files);
        let asked = asked(directory.path());
        std::fs::write(&asked.package, &deb).expect("written");
        let described = describe(fixture::workspace().path(), &asked, directory.path())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            described.bill,
            directory
                .path()
                .join("atomos-0.1.0-nightly.20261213.cdx.json")
        );
        let document: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&described.bill).expect("read")).expect("JSON");
        assert_eq!(
            document["metadata"]["component"]["hashes"][0]["content"],
            sha256(&deb)
        );
        assert_eq!(document["metadata"]["timestamp"], BUILT);
        let components = document["components"].as_array().expect("components");
        let programs: Vec<(String, String, String)> = components
            .iter()
            .map(|component| {
                (
                    component["name"].as_str().expect("name").to_owned(),
                    component["properties"][1]["value"]
                        .as_str()
                        .expect("path")
                        .to_owned(),
                    component["hashes"][0]["content"]
                        .as_str()
                        .expect("hash")
                        .to_owned(),
                )
            })
            .collect();
        let expected: Vec<(String, String, String)> = files
            .iter()
            .filter(|(place, _)| !place.starts_with("usr/lib/atomos/crates/"))
            .map(|(place, bytes)| {
                let name = place.rsplit('/').next().expect("a name").to_owned();
                (name, format!("/{place}"), sha256(bytes))
            })
            .collect();
        assert_eq!(programs, expected);
        assert_eq!(
            programs.len(),
            1 + atomos_programs::beside().len() + atomos_programs::desktop().len()
        );
        // The command line's crates, from its list, in name order; every
        // other program's list names none.
        let crates = components[0]["components"].as_array().expect("crates");
        let named: Vec<(&str, &str, &str)> = crates
            .iter()
            .map(|component| {
                (
                    component["purl"].as_str().expect("purl"),
                    component["scope"].as_str().expect("scope"),
                    component["hashes"][0]["content"].as_str().expect("hash"),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("pkg:cargo/libc@0.2.177", "required", PINNED),
                ("pkg:cargo/thiserror-impl@2.0.17", "excluded", PINNED),
            ]
        );
        assert!(
            components[1..]
                .iter()
                .all(|component| component.get("components").is_none())
        );
        // The guide, the release's, for the workspace's published key.
        let halves =
            crate::site::release::halves(fixture::workspace().path()).expect("the published key");
        assert_eq!(
            std::fs::read_to_string(&described.guide).expect("read"),
            guide::written(&guide::Release {
                version: VERSION,
                commit: COMMIT,
                built: BUILT,
                halves: &halves,
            })
        );
        // The same package, the same bill.
        assert_eq!(
            bill(&asked, &deb).expect("described"),
            std::fs::read_to_string(&described.bill).expect("read")
        );
    }

    /// The refusal of a bill of the package `files` make, named as a
    /// release's package is.
    fn refused(files: &[(String, Vec<u8>)], asked: &Asked) -> String {
        let deb = fixture::deb(files);
        match bill(asked, &deb) {
            Ok(_) => panic!("described"),
            Err(error) => atomos_error::said(&error),
        }
    }

    /// Requirement: a package that holds less than the release ships, or
    /// other programs, is never described -- a bill that left a program
    /// out, named its crates as unknown or named another commit would say
    /// less than the release (roadmap M0.345, decision 0068). Technique: a
    /// breaker for each rule, against the package of the test above.
    /// Oracle: the refusal names the file or the rule, written by hand.
    #[test]
    fn a_package_without_a_program_its_list_or_its_commit_is_refused_by_name() {
        let asked = asked(Path::new("/release"));
        let files = fixture::files();
        let without = |place: &str| -> Vec<(String, Vec<u8>)> {
            files
                .iter()
                .filter(|(file, _)| file != place)
                .cloned()
                .collect()
        };
        let said = refused(&without("usr/lib/atomos/atomos-init"), &asked);
        assert!(
            said.ends_with("it holds no /usr/lib/atomos/atomos-init, a program of the release"),
            "{said}"
        );
        let said = refused(&without("usr/lib/atomos/crates/atomos-init"), &asked);
        assert!(
            said.ends_with(
                "it holds no /usr/lib/atomos/crates/atomos-init, the list of the crates a \
                 program is built from"
            ),
            "{said}"
        );
        let mut broken = files.clone();
        broken.retain(|(place, _)| place != "usr/lib/atomos/crates/atomos-time");
        broken.push((
            "usr/lib/atomos/crates/atomos-time".to_owned(),
            b"libc 0.2.177 required\n".to_vec(),
        ));
        let said = refused(&broken, &asked);
        assert!(
            said.contains("/usr/lib/atomos/crates/atomos-time")
                && said.contains("line 1 is no crate's name, version, SHA-256 and scope"),
            "{said}"
        );
        let mut other = files.clone();
        other[0].1 = b"\x7fELF atomos built from another commit\n".to_vec();
        let said = refused(&other, &asked);
        assert!(
            said.ends_with(&format!(
                "its /usr/lib/atomos/atomos was not built from {COMMIT}: it says another commit \
                 (decision 0068)"
            )),
            "{said}"
        );
        // A package named as no release of the version is.
        let misnamed = Asked {
            package: PathBuf::from("/release/atomos_0.1.0-1_amd64.deb"),
            ..asked.clone()
        };
        let said = refused(&files, &misnamed);
        assert!(
            said.ends_with(
                "a release of 0.1.0-nightly.20261213 is the package \
                 atomos_0.1.0~nightly.20261213-1_amd64.deb"
            ),
            "{said}"
        );
        // And bytes that are no package, and a package whose data is no
        // tar.
        let error = bill(&asked, b"!<arch>\n").expect_err("no package");
        assert!(
            matches!(error, Error::Package { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let error = bill(&asked, &fixture::ar(vec![b'x'; 1024])).expect_err("no tar");
        assert!(
            matches!(error, Error::Contents { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Requirement: what cannot be read or written is said by its file,
    /// and nothing is described from a package that is not there.
    /// Technique: a package that is missing, and a directory to write into
    /// that is missing. Oracle: the refusal's kind and file.
    #[test]
    fn a_package_not_there_or_a_directory_not_there_is_said_by_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        let asked = asked(directory.path());
        let error =
            describe(fixture::workspace().path(), &asked, directory.path()).expect_err("none");
        assert!(
            matches!(&error, Error::File { path, doing: "read", .. } if *path == asked.package),
            "{}",
            atomos_error::said(&error)
        );
        std::fs::write(&asked.package, fixture::deb(&fixture::files())).expect("written");
        let nowhere = directory.path().join("nowhere");
        let error =
            describe(fixture::workspace().path(), &asked, &nowhere).expect_err("not written");
        assert!(
            matches!(
                &error,
                Error::File { path, doing: "written", .. } if path.starts_with(&nowhere)
            ),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Requirement: `describe` writes the bill and the guide together or
    /// leaves neither (docs/ci.md, "What a release says of itself"), so
    /// that no release's build lists a bill without its guide. Technique:
    /// the guide's place taken by a directory, so that the guide alone
    /// cannot be put there once both are written. Oracle: the directory's
    /// listing -- the package and the obstacle, and nothing of `describe`'s.
    #[test]
    fn a_bill_whose_guide_cannot_be_written_is_not_left_behind() {
        let directory = tempfile::tempdir().expect("a directory");
        let asked = asked(directory.path());
        std::fs::write(&asked.package, fixture::deb(&fixture::files())).expect("written");
        std::fs::create_dir(directory.path().join(crate::release::GUIDE)).expect("made");
        let error = describe(fixture::workspace().path(), &asked, directory.path())
            .expect_err("the guide's place is taken");
        assert!(
            matches!(
                &error,
                Error::File { path, doing: "written", .. }
                    if path.ends_with(crate::release::GUIDE)
            ),
            "{}",
            atomos_error::said(&error)
        );
        let mut left: Vec<String> = std::fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                crate::release::GUIDE.to_owned(),
                crate::release::package_file(VERSION)
            ]
        );
    }

    /// Requirement: the bill is dated by `SOURCE_DATE_EPOCH`, as
    /// reproducible-builds.org defines it -- whole seconds since the epoch,
    /// in decimal digits -- and by nothing else. Technique: equivalence
    /// classes and boundaries. Oracle: the specification's definition, and
    /// `date -u -d @1797156000`'s answer, 2026-12-13 10:00:00 UTC.
    #[test]
    fn the_time_is_source_date_epoch_s_and_refused_where_it_is_none() {
        assert_eq!(epoch(Some("1797156000")), Ok(BUILT.to_owned()));
        assert_eq!(epoch(Some("0")), Ok("1970-01-01T00:00:00Z".to_owned()));
        for (stated, said) in [
            (
                None,
                "SOURCE_DATE_EPOCH is not set: a release is described at its commit's time",
            ),
            (
                Some(""),
                "SOURCE_DATE_EPOCH is \"\", not a number of seconds since the epoch",
            ),
            (
                Some("-1"),
                "SOURCE_DATE_EPOCH is \"-1\", not a number of seconds since the epoch",
            ),
            (
                Some("+1"),
                "SOURCE_DATE_EPOCH is \"+1\", not a number of seconds since the epoch",
            ),
            (
                Some("1e9"),
                "SOURCE_DATE_EPOCH is \"1e9\", not a number of seconds since the epoch",
            ),
        ] {
            assert_eq!(epoch(stated), Err(said.to_owned()), "{stated:?}");
        }
    }
}
