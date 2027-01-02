// SPDX-License-Identifier: Apache-2.0

//! Where atomos finds what it lays into an image of its own making: the
//! programs a release puts beside it, the trees they carry, the atomos
//! Manual, the atomos Desktop and the list of the crates each program is
//! built from -- all in one
//! directory ([`Directory`]): the one `--programs` names, or the one this
//! program is in, where a release puts them (the Debian package's
//! `/usr/lib/atomos`, Q-042, decision 0069). One place, found one way, for
//! every command that builds an image (Q-501, M3.41).
//!
//! Each is read where a machine needs it, and nothing else of the directory
//! is: a working copy's `target/release` holds every program the workspace
//! builds and cargo's own files beside these, and a release's directory
//! holds `atomos` itself.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
// What a release calls the atomos Manual's HTML and the atomos Desktop's
// tree in the directory: the names the one build of the programs lays them
// under, named once for it and for this program.
use atomos_programs::{DATA, DESKTOP, MANUAL, Program};

/// The directory atomos's own programs for the images are in: the one
/// `--programs` names, or the one this program is in, where a release puts
/// them. Read lazily: what a machine does not carry is never looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Directory<'a> {
    /// The directory `--programs` names, where it names one.
    named: Option<&'a Path>,
}

impl<'a> Directory<'a> {
    /// The directory the command line's `--programs` names, or, where it
    /// names none, the one beside this program.
    pub(crate) fn of(arguments: &'a crate::command_line::arguments::Programs) -> Self {
        Self {
            named: arguments.directory.as_deref(),
        }
    }

    /// The directory `named`, as `--programs` names it.
    #[cfg(test)]
    pub(crate) const fn named(named: &'a Path) -> Self {
        Self { named: Some(named) }
    }

    /// Where it is: the directory named, or the one this program is in --
    /// its path, absolute as the kernel says it, without its last part.
    fn path(self) -> Result<PathBuf, Error> {
        if let Some(named) = self.named {
            return Ok(named.to_path_buf());
        }
        let mut beside = std::env::current_exe()
            .context("finding this program, to look for atomos's programs beside it")?;
        beside.pop();
        Ok(beside)
    }

    /// The program `program`, read whole and checked before it is used:
    /// the failure it would otherwise cause happens on somebody else's
    /// machine, at boot, with no shell, so a program for another machine,
    /// or not a program at all, is refused here. What it needs to start --
    /// the loader and the libraries it is linked against, Debian's
    /// (decision 0039) -- the build finds in the image. A link is read
    /// where it leads.
    pub(crate) fn program(self, program: &Program) -> Result<Vec<u8>, Error> {
        let directory = self.path()?;
        let Program { name, package, .. } = program;
        let path = directory.join(name);
        let binary = match std::fs::read(&path) {
            Ok(binary) => binary,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && path.symlink_metadata().is_err() =>
            {
                anyhow::bail!(
                    "{name} is not in {}, where this atomos takes its programs from \
                     (--programs, or beside it): {}",
                    directory.display(),
                    advice(&directory, name, Made::Built { package })
                );
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", path.display()));
            }
        };
        if let Err(error) = atomos_elf::read(&binary) {
            anyhow::bail!(
                "{} is not usable: {}. It runs on the machine the image is for -- {}",
                path.display(),
                atomos_error::said(&error),
                advice(&directory, name, Made::Built { package })
            );
        }
        Ok(binary)
    }

    /// The trees `programs` carry ([`Program::trees`]), read whole before
    /// anything is built from the directory the release gathers them into
    /// ([`DATA`]), and refused where they are not this atomos's -- a tree
    /// missing, or a file below no place of any program's. Nothing is read
    /// where none of them carries a tree.
    pub(crate) fn trees(
        self,
        programs: &[&'static Program],
    ) -> Result<atomos_engine::places::Trees, Error> {
        if programs.iter().all(|program| program.trees().is_empty()) {
            return Ok(atomos_engine::places::Trees::default());
        }
        let directory = self.path()?;
        let path = directory.join(DATA);
        atomos_engine::places::Trees::read(&path, programs).with_context(|| {
            format!(
                "cannot read the trees of the programs at {}, where this atomos takes its \
                 programs from (--programs, or beside it): {}",
                path.display(),
                advice(&directory, DATA, Made::ByTheBuild)
            )
        })
    }

    /// What each of `programs` is built from, by its name: the list the
    /// release that built it wrote into the directory, named as its file is
    /// ([`atomos_engine::sbom::crates`]) -- none for one without, as a
    /// working copy's build of its programs writes none until `release_lay`
    /// lays it.
    pub(crate) fn crates<'b>(
        self,
        programs: impl IntoIterator<Item = &'b str>,
    ) -> Result<atomos_engine::sbom::crates::Lists, Error> {
        let directory = self.path()?;
        let mut lists = atomos_engine::sbom::crates::Lists::new();
        for program in programs {
            if let Some(list) = listed(&atomos_engine::sbom::crates::list(&directory, program))? {
                lists.insert(program.to_owned(), list);
            }
        }
        Ok(lists)
    }

    /// The atomos Manual's HTML a machine with a desktop session carries
    /// (M12.16), read whole before anything is built, and refused where it
    /// is not this atomos's -- where a page every app's Help opens is
    /// missing.
    pub(crate) fn manual(self) -> Result<atomos_engine::manual::Manual, Error> {
        let directory = self.path()?;
        let path = directory.join(MANUAL);
        atomos_engine::manual::Manual::read(&path).with_context(|| {
            format!(
                "cannot read the atomos Manual at {}, where this atomos takes its programs from \
                 (--programs, or beside it): {}",
                path.display(),
                advice(&directory, MANUAL, Made::ByTheBuild)
            )
        })
    }

    /// The atomos Desktop a machine with a desktop session carries (M12.1),
    /// read whole before anything is built, and refused where it is not
    /// this atomos's -- where a program, an app's desktop entry or its
    /// settings schema is missing, or a file lies where no part of the
    /// desktop goes.
    pub(crate) fn desktop(self) -> Result<atomos_engine::desktop::Desktop, Error> {
        let directory = self.path()?;
        let path = directory.join(DESKTOP);
        atomos_engine::desktop::Desktop::read(&path).with_context(|| {
            format!(
                "cannot read the atomos Desktop at {}, where this atomos takes its programs from \
                 (--programs, or beside it): {}",
                path.display(),
                advice(&directory, DESKTOP, Made::ByTheBuild)
            )
        })
    }
}

/// The programs the Debian package lays beside `atomos` for images, by its
/// assets (the one list of them, decision 0069): each file of
/// `target/release` it puts into `/usr/lib/atomos/` as data, mode 0644.
#[cfg(test)]
pub(crate) fn released_for_images() -> Vec<String> {
    include_str!("../Cargo.toml")
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("[\"target/release/")?
                .strip_suffix("\", \"usr/lib/atomos/\", \"644\"],")
                .map(str::to_owned)
        })
        .collect()
}

/// How a working copy makes a file atomos takes from the directory of its
/// programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made<'a> {
    /// A program the package `package` builds.
    Built {
        /// The package, as `cargo build -p` names it.
        package: &'a str,
    },
    /// The atomos Desktop's tree, the atomos Manual and the trees the
    /// programs carry, which the one build of the programs lays beside them
    /// ([`atomos_programs::BUILT_BY`]), always into the target's `release`.
    ByTheBuild,
}

/// What a working copy does to put `file` into `directory`, said where it is
/// not there or no program: what cargo builds lands in the target's profile
/// directory, so a directory named `debug` is built into without
/// `--release`, one named `release` with it, and for any other the build is
/// said with where its file belongs -- never advice that builds into a
/// directory atomos does not read, and the same refusal again.
fn advice(directory: &Path, file: &str, made: Made<'_>) -> String {
    let profile = directory.file_name().and_then(std::ffi::OsStr::to_str);
    let into = directory.display();
    match (made, profile) {
        (Made::Built { package }, Some("debug")) => {
            format!(
                "a working copy builds it into its target/debug with `cargo build -p {package}`"
            )
        }
        (Made::Built { .. } | Made::ByTheBuild, Some("release")) => format!(
            "a working copy builds it into its target/release with `{}`",
            atomos_programs::BUILT_BY
        ),
        (Made::Built { .. } | Made::ByTheBuild, _) => format!(
            "a working copy builds it with `{}`, and target/release/{file} belongs into {into}",
            atomos_programs::BUILT_BY
        ),
    }
}

/// The list of crates at `path`: none where nothing is there -- a working
/// copy's build of its programs writes none until `release_lay` lays it,
/// and the bill of materials then says the program's crates are not known -- and a refusal where what is there
/// is no list a release writes.
fn listed(path: &Path) -> Result<Option<Vec<atomos_engine::manifest::Crate>>, Error> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    atomos_engine::sbom::crates::read(&text)
        .map(Some)
        .with_context(|| {
            format!(
                "{} is no list of the crates a program is built from as a release writes one \
                 (ci/release-flags.sh's release_crates)",
                path.display()
            )
        })
}

#[cfg(test)]
mod tests {
    //! The directory atomos's programs are read from, partitioned over what
    //! it holds; and the one option that names it.

    use std::path::Path;

    use atomos_programs::{AOSH, DESKTOP, INIT, MANUAL, Program, TESTD, TIME};

    use super::{Directory, Made, advice};

    /// A directory in `at` holding each of `programs` as a link to
    /// `/bin/true`, a program of this machine's, which stands for each.
    fn laid(at: &Path, programs: &[&Program]) -> std::path::PathBuf {
        atomos_testkit::programs::laid(
            &at.join("programs"),
            programs
                .iter()
                .map(|program| (program.name, Path::new("/bin/true"))),
        )
    }

    /// Requirement: the manual says how a working copy builds the programs
    /// as the advice does, by the one entry point (decision 0318).
    /// Technique: the paragraph that says where the programs come from.
    /// Oracle: `atomos_programs::BUILT_BY`.
    #[test]
    fn the_manual_builds_the_programs_by_the_command_the_advice_names() {
        let page = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../manual/src/concepts/what-a-build-delivers.md"
        ))
        .expect("the manual's page");
        let paragraph = page
            .split("\n\n")
            .find(|paragraph| paragraph.starts_with("An image carries programs of atomos's own"))
            .expect("where the programs come from");
        assert!(
            paragraph.contains(&format!("`{}`", atomos_programs::BUILT_BY)),
            "{paragraph}"
        );
    }

    #[test]
    fn the_advice_puts_a_file_into_the_directory_it_was_looked_for_in() {
        // Requirement: the advice where a file is not there puts it where
        // atomos looks -- a debug build into `debug`, a release build into
        // `release`, and for any other directory the build and where its
        // file belongs (foldw, in use: `--release` advised for
        // target/debug refused again). Technique: equivalence classes of the
        // directory's name, for a program, for the Desktop's tree and for
        // the Manual. Oracle: where each command writes its file.
        let program = Made::Built {
            package: "atomos-time",
        };
        assert_eq!(
            advice(Path::new("/w/target/debug"), "atomos-time", program),
            "a working copy builds it into its target/debug with `cargo build -p atomos-time`"
        );
        // A release's program, the Desktop's tree and the Manual are
        // built by the one entry point, with every program of the release
        // (decision 0318), and only into target/release: nothing else is
        // to be run (readmebuild, 2026-12-29: a second command once named
        // here was what a person following the README had not run).
        let built = atomos_programs::BUILT_BY;
        for (file, made) in [
            ("atomos-time", program),
            (DESKTOP, Made::ByTheBuild),
            (MANUAL, Made::ByTheBuild),
        ] {
            assert_eq!(
                advice(Path::new("/w/target/release"), file, made),
                format!("a working copy builds it into its target/release with `{built}`")
            );
            assert_eq!(
                advice(Path::new("/srv/programs"), file, made),
                format!(
                    "a working copy builds it with `{built}`, and target/release/{file} \
                     belongs into /srv/programs"
                )
            );
        }
        assert_eq!(
            advice(Path::new("/w/target/debug"), MANUAL, Made::ByTheBuild),
            format!(
                "a working copy builds it with `{built}`, and target/release/{MANUAL} belongs \
                 into /w/target/debug"
            )
        );
    }

    #[test]
    fn every_program_of_a_complete_directory_is_read_whole_through_its_link() {
        // Requirement: each program is read from the one directory named,
        // under the name a release gives it, a link read where it leads
        // (M3.41). Technique: partition -- the directory complete, each
        // program a link. Oracle: the Debian package's assets, an
        // independent list, and the bytes of the file each link leads to.
        let every = atomos_programs::beside();
        // But the atomos Shell, which no Debian package carries: the
        // packages go, and none is written anew for one (D-20261225-0926-6;
        // the coordinator's ruling of 2026-12-31 for roadmap M24.47).
        let mut names: Vec<&str> = every
            .iter()
            .map(|program| program.name)
            .filter(|name| *name != atomos_programs::AOSH.name)
            .collect();
        names.sort_unstable();
        let mut packaged = super::released_for_images();
        packaged.sort();
        assert_eq!(
            names, packaged,
            "every program the package lays, and no other"
        );
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = laid(at.path(), &every);
        let programs = Directory::named(&directory);
        let read = std::fs::read("/bin/true").expect("a program");
        for program in every {
            assert_eq!(
                programs.program(program).unwrap_or_else(|error| panic!(
                    "{}: {}",
                    program.name,
                    atomos_error::said(error.as_ref())
                )),
                read,
                "{}",
                program.name
            );
        }
    }

    #[test]
    fn a_program_missing_from_the_directory_is_refused_by_its_name_the_directory_and_its_build() {
        // Requirement: a program missing there is one sentence with its
        // name, the directory and the command that builds it. Technique:
        // partition -- the directory missing one. Oracle: the sentence.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = laid(at.path(), &[&TIME]);
        let said = format!(
            "{:#}",
            Directory::named(&directory)
                .program(&INIT)
                .expect_err("not there")
        );
        assert_eq!(
            said,
            format!(
                "atomos-init is not in {0}, where this atomos takes its programs from \
                 (--programs, or beside it): a working copy builds it with `{1}`, and \
                 target/release/atomos-init belongs into {0}",
                directory.display(),
                atomos_programs::BUILT_BY
            )
        );
        // A directory that is not there lacks every program alike.
        let nowhere = at.path().join("nowhere");
        let said = format!(
            "{:#}",
            Directory::named(&nowhere)
                .program(&TIME)
                .expect_err("no directory")
        );
        assert!(
            said.starts_with(&format!("atomos-time is not in {}, ", nowhere.display())),
            "{said}"
        );
    }

    /// Requirement: the trees the programs a machine runs carry are read
    /// from beside them, and a directory without them is refused with what
    /// builds them; nothing is read for programs that carry none (roadmap
    /// M24.47). Technique: equivalence classes -- the Shell laid with its
    /// trees, the Shell without them, programs with no tree in no
    /// directory. Oracle: the files laid, and the sentence.
    #[test]
    fn the_trees_of_the_programs_are_read_beside_them_or_refused_with_their_build() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = laid(at.path(), &[&AOSH]);
        let trees = Directory::named(&directory)
            .trees(&[&AOSH, &TIME])
            .expect("read");
        assert_eq!(format!("{trees:?}"), "Trees(2 files, 36 bytes)");
        let bare = at.path().join("bare");
        std::fs::create_dir_all(&bare).expect("made");
        let said = format!(
            "{:#}",
            Directory::named(&bare)
                .trees(&[&AOSH])
                .expect_err("no trees")
        );
        assert!(
            said.starts_with(&format!(
                "cannot read the trees of the programs at {0}/data, where this atomos takes its \
                 programs from (--programs, or beside it): a working copy builds it with `{1}`, \
                 and target/release/data belongs into {0}",
                bare.display(),
                atomos_programs::BUILT_BY
            )),
            "{said}"
        );
        // Programs that carry no tree read nothing, wherever they are.
        let nowhere = Directory::named(Path::new("/nonexistent"))
            .trees(&[&TIME, &INIT])
            .expect("nothing to read");
        assert_eq!(nowhere, atomos_engine::places::Trees::default());
    }

    #[test]
    fn what_a_directory_holds_beside_the_programs_is_never_read() {
        // Requirement: a program is read where a machine needs it, and
        // nothing else of the directory: a working copy's target/release
        // holds every program the workspace builds and cargo's own files,
        // and a release's holds `atomos` itself. Technique: partition --
        // one entry too many, which no read of it could pass: a file no one
        // may read. Oracle: the program read as it is.
        use std::os::unix::fs::PermissionsExt as _;

        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = laid(at.path(), &[&INIT]);
        let other = directory.join("atomos-other");
        std::fs::write(&other, b"not a program").expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the file it just wrote"
        )]
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        assert_eq!(
            Directory::named(&directory).program(&INIT).expect("read"),
            std::fs::read("/bin/true").expect("a program")
        );
    }

    #[test]
    fn a_program_without_its_executable_bit_is_taken_and_a_file_that_is_no_program_refused() {
        // Requirement: what is checked is that the file is a program for
        // the machine the image is for -- the Debian package lays every one
        // of mode 0644, as data for the images -- and a file that is no
        // program is refused, saying how one is built. Technique:
        // partition -- a copy without its executable bit, and a script.
        // Oracle: the bytes, and the refusal's words.
        use std::os::unix::fs::PermissionsExt as _;

        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = at.path().join("programs");
        std::fs::create_dir(&directory).expect("made");
        // Its bytes as data, never started: no executable bit to give.
        let program = std::fs::read("/bin/true").expect("a program");
        let copy = directory.join(INIT.name);
        std::fs::write(&copy, &program).expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives the copy it just wrote the mode of data"
        )]
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).expect("data");
        let programs = Directory::named(&directory);
        assert_eq!(programs.program(&INIT).expect("taken"), program);
        let script = directory.join(TESTD.name);
        std::fs::write(&script, "#!/bin/sh\necho testd\n").expect("a script");
        let said = format!("{:#}", programs.program(&TESTD).expect_err("refused"));
        assert_eq!(
            said,
            format!(
                "{} is not usable: it is not an ELF binary. It runs on the machine the image is \
                 for -- a working copy builds it with `{}`, and \
                 target/release/atomos-testd belongs into {}",
                script.display(),
                atomos_programs::BUILT_BY,
                directory.display()
            )
        );
    }

    #[test]
    fn a_link_that_leads_nowhere_is_refused_as_unreadable_and_not_as_missing() {
        // Requirement: a link is read where it leads; one that leads
        // nowhere is there, and says why it cannot be read. Technique:
        // partition -- a dangling link. Oracle: the refusal names the link.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let directory = atomos_testkit::programs::laid(
            &at.path().join("programs"),
            [(INIT.name, at.path().join("gone").as_path())],
        );
        let said = format!(
            "{:#}",
            Directory::named(&directory)
                .program(&INIT)
                .expect_err("leads nowhere")
        );
        assert!(
            said.starts_with(&format!(
                "cannot read {}: ",
                directory.join(INIT.name).display()
            )),
            "{said}"
        );
    }

    #[test]
    fn a_directory_named_by_nobody_is_the_one_this_program_is_in() {
        // Requirement: where `--programs` names none, the programs are
        // looked for beside this program, where a release puts them.
        // Technique: one example, the test's own binary, beside which no
        // release lies. Oracle: the directory the refusal names, this
        // binary's.
        let beside = std::env::current_exe()
            .expect("this test's own program")
            .parent()
            .expect("a directory")
            .to_path_buf();
        let said = format!(
            "{:#}",
            Directory::default()
                .program(&INIT)
                .expect_err("not beside a test")
        );
        assert!(
            said.starts_with(&format!("atomos-init is not in {}, ", beside.display())),
            "{said}"
        );
        let of = crate::command_line::arguments::Programs::default();
        assert_eq!(Directory::of(&of), Directory::default());
        let named = crate::command_line::arguments::Programs {
            directory: Some(beside.clone()),
        };
        assert_eq!(Directory::of(&named), Directory::named(&beside));
    }

    /// Verifies: CLI-075, CLI-035.
    #[test]
    fn programs_is_one_option_of_every_command_that_builds_an_image_under_the_development_heading()
    {
        // Requirement: CLI-075 -- `--programs`, as every option under
        // "Development options", stands there hidden from `-h` and shown by
        // `--help`; CLI-035 -- one definition wherever it is (Q-501, M3.41).
        // Technique: exhaustive over the grammar's commands and their
        // options. Oracle: the commands that build an image, by the
        // standard's words, and clap's own help texts.
        use crate::command_line::arguments::DEVELOPMENT;

        let mut grammar = crate::command_line::command();
        grammar.build();
        let mut taking = Vec::new();
        let mut waiting = vec![(String::from("atomos"), grammar)];
        while let Some((words, command)) = waiting.pop() {
            for sub in command.get_subcommands() {
                waiting.push((format!("{words} {}", sub.get_name()), sub.clone()));
            }
            for developing in command
                .get_arguments()
                .filter(|argument| argument.get_help_heading() == Some(DEVELOPMENT))
            {
                assert!(
                    developing.is_hide_short_help_set(),
                    "{words} {:?}: hidden from -h",
                    developing.get_long()
                );
            }
            let Some(argument) = command
                .get_arguments()
                .find(|argument| argument.get_long() == Some("programs"))
            else {
                continue;
            };
            assert_eq!(argument.get_help_heading(), Some(DEVELOPMENT), "{words}");
            assert!(argument.is_hide_short_help_set(), "{words}");
            assert_eq!(
                argument
                    .get_value_names()
                    .map(|names| names.iter().map(ToString::to_string).collect::<Vec<_>>()),
                Some(vec!["DIRECTORY".to_owned()]),
                "{words}"
            );
            let short = command.clone().render_help().to_string();
            let long = command.clone().render_long_help().to_string();
            assert!(!short.contains("--programs"), "{words}: {short}");
            assert!(
                long.contains(&format!("{DEVELOPMENT}:\n      --programs <DIRECTORY>")),
                "{words}: {long}"
            );
            taking.push(words);
        }
        taking.sort();
        assert_eq!(
            taking,
            [
                "atomos build",
                "atomos install",
                "atomos lock update",
                "atomos publish",
                "atomos test"
            ]
        );
    }
}
