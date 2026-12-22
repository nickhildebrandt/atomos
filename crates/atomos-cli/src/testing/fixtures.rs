// SPDX-License-Identifier: Apache-2.0

//! The files a machine's operator's tests place (roadmap M3.151, decision
//! 0277 §4), read from the project for the test's layer.
//!
//! The image says which test places what, where, with which mode and for
//! whom -- its world's `fixture` lines -- and never where a file comes from
//! or what it holds (Q-146): the build reads no such file, so none can be in
//! what ships. The test takes each source from the configuration its build
//! has just read ([`TestSource`]), reads it from the directory of the file
//! that names the test, by the reader the `files` block's copies are read
//! with, and hands it to the test's layer with its mode: the test's, or
//! Git's, which the source's executable bit decides. An image tested
//! without its project has no source to read: each such file is said not
//! handed, and the daemon fails its test, saying why.

use anyhow::{Context as _, Error, bail};
use atomos_config::expectations::wire::Fixture;
use atomos_config::inputs::TestSource;
use atomos_modulekit::sources::{self, Source};

/// The daemon a test image is made with, and the files its tests place, as
/// read for its layer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Daemon<'a> {
    /// The daemon's program.
    program: &'a [u8],
    /// The files the image's tests place.
    fixtures: &'a [Laid],
}

impl<'a> Daemon<'a> {
    /// The daemon `program`, and the files `fixtures` an image's tests place.
    pub(crate) fn of(program: &'a [u8], fixtures: &'a [Laid]) -> Self {
        Self { program, fixtures }
    }

    /// The same daemon, for another image whose tests place `fixtures`.
    pub(crate) fn with(self, fixtures: &'a [Laid]) -> Self {
        Self { fixtures, ..self }
    }

    /// As the test's layer takes it.
    pub(crate) fn engine(self) -> atomos_engine::deliver::Daemon<'a> {
        atomos_engine::deliver::Daemon {
            program: self.program,
            fixtures: self.fixtures.iter().map(Laid::part).collect(),
        }
    }

    /// A name for it, short and the same for the same daemon and files: what
    /// a test image made with it is kept in the cache under, beside the
    /// image's own digest.
    pub(crate) fn named(self) -> String {
        let daemon = hex::encode(&atomos_engine::keys::digest(self.program)[..8]);
        named(self.fixtures).map_or(daemon.clone(), |placed| format!("{daemon}-{placed}"))
    }
}

/// A file a test places, read: where it goes, with which mode, and what it
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Laid {
    /// The test's claim.
    pub(crate) claim: String,
    /// The path on the machine it is placed at.
    pub(crate) to: String,
    /// The mode it is placed with.
    pub(crate) mode: u32,
    /// Its owner, by name.
    pub(crate) owner: String,
    /// Its source, as the file that names it writes it.
    pub(crate) from: String,
    /// What it holds.
    pub(crate) content: Vec<u8>,
}

impl Laid {
    /// As the test's layer takes it.
    pub(crate) fn part(&self) -> atomos_engine::deliver::Fixture<'_> {
        atomos_engine::deliver::Fixture {
            to: &self.to,
            mode: self.mode,
            content: &self.content,
        }
    }

    /// What a run says of it.
    pub(crate) fn said(&self) -> String {
        format!(
            "{} places {} ({:04o}, owned by {}), from {}",
            self.claim, self.to, self.mode, self.owner, self.from
        )
    }
}

/// Every file the world `world` names, read where `sources` -- the
/// configuration's, as its build read it -- says -- and, of each that could
/// not be, being no project's, what a run says of it.
///
/// # Errors
///
/// A world that does not read; a file the configuration names no source
/// for; and a source that is no regular file or cannot be read: the inputs'
/// check refuses both before a build, and the project may have changed
/// since.
pub(crate) fn laid(
    world: &str,
    sources: Option<&[TestSource]>,
) -> Result<(Vec<Laid>, Vec<String>), Error> {
    let read = atomos_config::expectations::wire::world_read(world)
        .context("reading the files the image's tests place")?;
    let Some(sources) = sources else {
        let unhanded = read
            .fixtures
            .iter()
            .map(|fixture| {
                format!(
                    "{}: {} is not handed to the test, which reads a test's files from the \
                     project that names them: test the project, not its image",
                    fixture.claim, fixture.to
                )
            })
            .collect();
        return Ok((Vec::new(), unhanded));
    };
    let laid = read
        .fixtures
        .iter()
        .map(|fixture| one(fixture, sources))
        .collect::<Result<_, Error>>()?;
    Ok((laid, Vec::new()))
}

/// Every file the world `world` names, read from `sources` as [`laid`] reads
/// them, and said on `output` as a note of the machine called `display`:
/// each read, with its mode, owner and source, and each not handed.
///
/// # Errors
///
/// As [`laid`].
pub(crate) fn noted(
    world: &str,
    sources: Option<&[TestSource]>,
    (display, output): (&str, &atomos_output::Output),
) -> Result<Vec<Laid>, Error> {
    let (laid, unhanded) = laid(world, sources)?;
    for said in laid.iter().map(Laid::said).chain(unhanded) {
        output.note(&format!("{display}: {said}"));
    }
    Ok(laid)
}

/// Every file the world `world` names, read where `sources` says: a
/// neighbour's, whose own build read them.
///
/// # Errors
///
/// As [`laid`].
pub(crate) fn beside(world: &str, sources: &[TestSource]) -> Result<Vec<Laid>, Error> {
    laid(world, Some(sources)).map(|(laid, _)| laid)
}

/// `fixture`, read where the one of `sources` for its test and place says.
fn one(fixture: &Fixture, sources: &[TestSource]) -> Result<Laid, Error> {
    let Some(at) = sources
        .iter()
        .find(|source| source.claim == fixture.claim && source.to == fixture.to)
    else {
        bail!(
            "{}: the image places {}, which its configuration names no source for: an image \
             built from another configuration than the one read",
            fixture.claim,
            fixture.to
        );
    };
    let source = sources::Sources::new(&at.directory)
        .read(&at.from)
        .with_context(|| {
            format!(
                "{}: reading {}, which it places at {}",
                fixture.claim, at.from, fixture.to
            )
        })?;
    let Source::File {
        contents,
        executable,
    } = source
    else {
        bail!(
            "{}: {} is no regular file, and a test places one file at {}",
            fixture.claim,
            at.from,
            fixture.to
        );
    };
    Ok(Laid {
        claim: fixture.claim.clone(),
        to: fixture.to.clone(),
        mode: fixture
            .mode
            .unwrap_or_else(|| sources::file_mode(executable)),
        owner: fixture.owner.clone(),
        from: at.from.clone(),
        content: contents,
    })
}

/// A name for what `laid` holds, short and the same for the same files: what
/// a test image made with them is kept in the cache under, beside the
/// image's own digest -- none where there are none.
fn named(laid: &[Laid]) -> Option<String> {
    if laid.is_empty() {
        return None;
    }
    let mut all = Vec::new();
    for one in laid {
        for part in [one.to.as_bytes(), &one.mode.to_be_bytes(), &one.content] {
            all.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            all.extend_from_slice(part);
        }
    }
    Some(hex::encode(&atomos_engine::keys::digest(&all)[..8]))
}

#[cfg(test)]
mod tests {
    //! Reading a test's files for its layer (roadmap M3.151): each source
    //! where the configuration names it, relative to the file that names
    //! the test, its mode the test's or Git's. Technique: equivalence
    //! partitions of where a file is named and how its mode is had; the
    //! oracle is decision 0277 §4 and the `files` block's documented rule
    //! for a mode not written (Git's: 0644, or 0755 where the source's owner
    //! may execute it).

    use std::path::Path;

    use atomos_config::inputs::TestSource;

    use super::{Daemon, Laid, beside, laid, named, noted};

    /// A project of the test's own: its file, a machine's file in a
    /// directory below it, and a source beside each.
    fn project() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a project");
        let at = directory.path();
        std::fs::create_dir_all(at.join("machines/tests")).expect("made");
        std::fs::create_dir_all(at.join("tests")).expect("made");
        std::fs::write(at.join("atomos.project.yaml"), "").expect("the project");
        std::fs::write(at.join("machines/gw.atomos.yaml"), "").expect("the machine");
        std::fs::write(at.join("machines/tests/readings.csv"), b"the machine's").expect("written");
        std::fs::write(at.join("tests/readings.csv"), b"the project's").expect("written");
        atomos_testkit::executable::write(at.join("tests/import.sh"), b"#!/bin/sh\n", 0o700);
        directory
    }

    /// The world's line of a file `claim`'s test places at `to`, with
    /// `mode`, for root.
    fn line(claim: &str, to: &str, mode: &str) -> String {
        atomos_test_world::written(atomos_test_world::Kind::Fixture, &[claim, to, mode, "root"])
    }

    /// Where the configuration says the file `claim`'s test places at `to`
    /// is read: `from`, relative to `directory`.
    fn source(claim: &str, to: &str, directory: &Path, from: &str) -> TestSource {
        TestSource {
            claim: claim.to_owned(),
            to: to.to_owned(),
            directory: directory.to_owned(),
            from: from.to_owned(),
        }
    }

    #[test]
    fn each_file_is_read_where_its_configuration_names_it_with_its_mode() {
        let directory = project();
        let at = directory.path();
        let machines = at.join("machines");
        let world = [
            line("tests:own", "/srv/a.csv", "-"),
            line("tests:shared", "/srv/b.csv", "0600"),
            line("tests:run", "/srv/import.sh", "-"),
        ]
        .concat();
        let sources = [
            source("tests:run", "/srv/import.sh", at, "tests/import.sh"),
            source("tests:own", "/srv/a.csv", &machines, "./tests/readings.csv"),
            source("tests:shared", "/srv/b.csv", at, "tests/readings.csv"),
        ];
        let (read, unhanded) =
            laid(&format!("resolver\t9.9.9.9\t-\n{world}"), Some(&sources)).expect("read");
        assert_eq!(unhanded, [] as [String; 0]);
        let summary: Vec<(&str, u32, &[u8])> = read
            .iter()
            .map(|laid| (laid.to.as_str(), laid.mode, laid.content.as_slice()))
            .collect();
        assert_eq!(
            summary,
            [
                ("/srv/a.csv", 0o644, &b"the machine's"[..]),
                ("/srv/b.csv", 0o600, &b"the project's"[..]),
                ("/srv/import.sh", 0o755, &b"#!/bin/sh\n"[..]),
            ],
            "Git's mode where none is written: 0644, or 0755 for an executable source"
        );
        assert_eq!(
            read[0].said(),
            "tests:own places /srv/a.csv (0644, owned by root), from ./tests/readings.csv"
        );
        let part = read[1].part();
        assert_eq!(
            (part.to, part.mode, part.content),
            ("/srv/b.csv", 0o600, &b"the project's"[..])
        );
    }

    #[test]
    fn an_image_tested_without_its_project_says_each_file_not_handed() {
        let world = line("tests:own", "/srv/a.csv", "-");
        let (read, unhanded) = laid(&world, None).expect("read");
        assert_eq!(read, []);
        assert_eq!(
            unhanded,
            [
                "tests:own: /srv/a.csv is not handed to the test, which reads a test's files from \
              the project that names them: test the project, not its image"
            ]
        );
    }

    #[test]
    fn a_source_that_is_gone_no_file_or_named_nowhere_is_refused_naming_the_test() {
        let directory = project();
        let at = directory.path();
        for (from, said) in [
            ("tests", "is no regular file"),
            (
                "missing.csv",
                "reading missing.csv, which it places at /srv/a",
            ),
        ] {
            let sources = [source("tests:own", "/srv/a", at, from)];
            let refused =
                laid(&line("tests:own", "/srv/a", "-"), Some(&sources)).expect_err("refused");
            let why = atomos_error::said(refused.as_ref());
            assert!(why.contains(said), "{from}: {why}");
        }
        // A place, or a test, the configuration names no source for.
        let sources = [source("tests:own", "/srv/a", at, "tests/readings.csv")];
        for world in [
            line("tests:own", "/srv/b", "-"),
            line("tests:other", "/srv/a", "-"),
        ] {
            let refused = laid(&world, Some(&sources)).expect_err("refused");
            let why = atomos_error::said(refused.as_ref());
            assert!(
                why.contains("which its configuration names no source for"),
                "{world}: {why}"
            );
        }
        assert!(
            laid("weather\tsunny\n", Some(&sources)).is_err(),
            "no world"
        );
    }

    #[test]
    fn the_name_a_test_image_is_kept_under_is_the_same_for_the_same_files_alone() {
        let one = |to: &str, mode: u32, content: &[u8]| Laid {
            claim: "tests:own".to_owned(),
            to: to.to_owned(),
            mode,
            owner: "root".to_owned(),
            from: "a".to_owned(),
            content: content.to_vec(),
        };
        assert_eq!(named(&[]), None, "no files, the name of before");
        let first = named(&[one("/srv/a", 0o644, b"x")]).expect("a name");
        assert_eq!(first.len(), 16);
        assert_eq!(named(&[one("/srv/a", 0o644, b"x")]), Some(first.clone()));
        for other in [
            one("/srv/b", 0o644, b"x"),
            one("/srv/a", 0o600, b"x"),
            one("/srv/a", 0o644, b"y"),
            // Where one field ends and the next begins is part of the name.
            one("/srv/a\0\0\0\0", 0o644, b"x"),
        ] {
            assert_ne!(named(&[other]), Some(first.clone()));
        }
    }

    #[test]
    fn a_daemon_is_named_by_its_program_and_the_files_its_image_s_tests_place() {
        // The cache's name of a test image: the daemon's digest alone where
        // nothing is placed -- the name of before -- and the files' after it.
        let laid = [Laid {
            claim: "tests:own".to_owned(),
            to: "/srv/a".to_owned(),
            mode: 0o640,
            owner: "root".to_owned(),
            from: "a".to_owned(),
            content: b"x".to_vec(),
        }];
        let alone = Daemon::of(b"the daemon", &[]);
        assert_eq!(
            alone.named(),
            hex::encode(&atomos_engine::keys::digest(b"the daemon")[..8])
        );
        let placing = alone.with(&laid);
        assert_eq!(
            placing.named(),
            format!("{}-{}", alone.named(), named(&laid).expect("a name"))
        );
        // As the test's layer takes it: the program, and each file's place,
        // mode and bytes.
        let engine = placing.engine();
        assert_eq!(engine.program, b"the daemon");
        assert_eq!(
            engine.fixtures,
            [atomos_engine::deliver::Fixture {
                to: "/srv/a",
                mode: 0o640,
                content: b"x",
            }]
        );
    }

    #[test]
    fn a_neighbour_s_files_and_a_machine_s_noted_ones_are_read_as_laid_reads_them() {
        let directory = project();
        let at = directory.path();
        let world = line("tests:own", "/srv/a.csv", "-");
        let sources = [source(
            "tests:own",
            "/srv/a.csv",
            &at.join("machines"),
            "tests/readings.csv",
        )];
        let read = beside(&world, &sources).expect("read");
        assert_eq!(read[0].content, b"the machine's");
        let output = atomos_output::Output::new(false);
        assert_eq!(
            noted(&world, Some(&sources), ("gw", &output)).expect("read"),
            read
        );
        assert_eq!(noted(&world, None, ("gw", &output)).expect("read"), []);
    }
}
