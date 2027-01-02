// SPDX-License-Identifier: Apache-2.0

//! The trees the programs a release ships beside the command line carry,
//! each laid whole with its program ([`atomos_programs::Program::trees`]):
//! the atomos Shell's own data, `/usr/share/aosh`, and its configuration of
//! the whole system, `/etc/aosh` (roadmap M24.47; the coordinator's ruling
//! 7 of 2026-12-29: the Shell's places by its own name).
//!
//! They are atomos's own, as its programs are, and reach an image as the
//! programs do: the release step gathers them into a directory beside
//! `atomos` ([`atomos_programs::DATA`]), which the command line reads, or
//! the one it is told, for the programs a machine's modules run, and hands
//! to the build, which writes each tree with its program
//! ([`crate::build`]). No module lays them, as none compiles a program
//! (decision 0070).
//!
//! The directory is a tree rooted where the image is: what is in it is
//! where it goes. So that a directory handed to the build can put nothing
//! anywhere else -- over a file of a package's, say -- every file in it lies
//! below a place one of the programs' facts names, or the directory is
//! refused; and each place of theirs holds a file, or it is refused as no
//! directory this atomos gathered.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_modulekit::rootfs::Rootfs;
use atomos_programs::Program;

/// The trees of the programs a machine's modules run, read: each file by
/// its path under the image's root, without the leading `/`, in path order.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Trees {
    files: BTreeMap<String, Vec<u8>>,
}

impl std::fmt::Debug for Trees {
    /// By how much it is, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Trees({} files, {} bytes)",
            self.files.len(),
            self.files.values().map(Vec::len).sum::<usize>()
        )
    }
}

/// Why the trees could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The directory could not be read as a release lays it out.
    #[error(transparent)]
    Tree(#[from] crate::tree::Unread),
    /// A file below no place of the programs' trees.
    #[error("{} has {file}, which lies in no tree of {programs}: it holds the trees of the programs beside atomos, each below its place, and nothing else", directory.display())]
    Elsewhere {
        /// The directory.
        directory: PathBuf,
        /// The file, by its path under the image's root.
        file: String,
        /// The programs that carry trees, those asked for and the table's,
        /// by name.
        programs: String,
    },
    /// A place of a program's tree that holds nothing: the directory is
    /// not this atomos's, or not whole.
    #[error("{} has nothing below {place}, the tree {program} carries: it is no directory of trees this atomos gathered", directory.display())]
    Missing {
        /// The directory.
        directory: PathBuf,
        /// The program.
        program: &'static str,
        /// The place, under the image's root.
        place: String,
    },
}

/// `place`, an absolute path, under the image's root: without its leading
/// `/`, with the `/` a file below it starts with.
fn below(place: &str) -> String {
    format!("{}/", place.trim_start_matches('/'))
}

/// Whether `file`, a path under the image's root, lies in a tree of
/// `program`'s.
fn of_program(program: &Program, file: &str) -> bool {
    program
        .trees()
        .iter()
        .any(|(_, place)| file.starts_with(&below(place)))
}

impl Trees {
    /// The trees of `programs` in `directory`, as the release step gathered
    /// them (`tree::whole`, dot files among them): every file below a place
    /// of a program's of the table or of `programs`, and each place of
    /// `programs`' holding one. The release gathers the trees of every
    /// program of the table, so a directory holds those of programs the
    /// machine does not run as well; only `programs`' are laid.
    ///
    /// # Errors
    ///
    /// [`Unread`]: what could not be read, a file below no place of any
    /// program's, or the first place of `programs`' that holds nothing.
    pub fn read(directory: &Path, programs: &[&'static Program]) -> Result<Self, Unread> {
        let files = crate::tree::whole(directory)?;
        // Those asked for first, each in the form it was asked in.
        let mut known: Vec<&Program> = programs.to_vec();
        for program in atomos_programs::PROGRAMS {
            if !programs.iter().any(|asked| asked.name == program.name) {
                known.push(program);
            }
        }
        known.retain(|program| !program.trees().is_empty());
        if let Some(file) = files
            .keys()
            .find(|file| !known.iter().any(|program| of_program(program, file)))
        {
            return Err(Unread::Elsewhere {
                directory: directory.to_owned(),
                file: file.clone(),
                programs: known
                    .iter()
                    .map(|program| program.name)
                    .collect::<Vec<_>>()
                    .join(", "),
            });
        }
        if let Some((program, place)) = programs
            .iter()
            .flat_map(|program| {
                program
                    .trees()
                    .into_iter()
                    .map(move |(_, place)| (program.name, place))
            })
            .find(|(_, place)| {
                let below = below(place);
                !files.keys().any(|file| file.starts_with(&below))
            })
        {
            return Err(Unread::Missing {
                directory: directory.to_owned(),
                program,
                place,
            });
        }
        Ok(Self { files })
    }

    /// Each file of `program`'s trees, by its path under the image's root
    /// without the leading `/`, in path order, with its bytes.
    pub(crate) fn of<'a>(
        &'a self,
        program: &'a Program,
    ) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a {
        self.files
            .iter()
            .filter(move |(file, _)| of_program(program, file))
            .map(|(file, contents)| (file.as_str(), contents.as_slice()))
    }
}

/// Why a program's trees could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// A module runs `program`, which carries trees, and the build was
    /// handed nothing of the one below `place`: the caller's mistake.
    #[error(
        "the configuration runs {program}, which carries {place}, and the build was handed nothing of it"
    )]
    Unhanded {
        /// The program.
        program: &'static str,
        /// The place of its tree.
        place: String,
    },
    /// A file of a tree could not be put where it goes.
    #[error("putting {file} of {program} into the image: {why}")]
    Unput {
        /// The program.
        program: &'static str,
        /// The file, by its path under the image's root.
        file: String,
        /// What the tree said.
        why: Box<atomos_modulekit::rootfs::Error>,
    },
}

/// `program`'s trees of `trees` written into `rootfs`, every file root's
/// and everyone's to read, as a package's data and configuration are
/// (`0644`): nothing for a program that carries none.
///
/// # Errors
///
/// [`Unlaid`]: a tree of the program that `trees` holds nothing of, or a
/// file whose place is held by something else.
pub(crate) fn written(rootfs: &mut Rootfs, program: &Program, trees: &Trees) -> Result<(), Unlaid> {
    for (_, place) in program.trees() {
        let below = below(&place);
        let mut laid = false;
        for (file, contents) in trees
            .of(program)
            .filter(|(file, _)| file.starts_with(&below))
        {
            rootfs
                .write(&format!("/{file}"), contents, 0o644)
                .map_err(|why| Unlaid::Unput {
                    program: program.name,
                    file: file.to_owned(),
                    why: Box::new(why),
                })?;
            laid = true;
        }
        if !laid {
            return Err(Unlaid::Unhanded {
                program: program.name,
                place,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_programs::{AOSH, Datum, Program, Role};

    use super::{Trees, Unlaid, Unread, written};

    /// A command of the test's own that carries its configuration alone.
    const CONFIGURED: Program = Program {
        name: "atomos-a",
        path: "/usr/bin/atomos-a",
        data: &[Datum::Configuration],
        role: Role::Command,
        ..AOSH
    };

    /// A directory laid out with `files`, each a path under it and its
    /// contents, as the release step gathers one.
    fn gathered(files: &[(&str, &str)]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory");
        for (path, contents) in files {
            let path = directory.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, contents).expect("written");
        }
        directory
    }

    /// Requirement: a program's trees are laid where its facts place them,
    /// every file root's and everyone's to read, and nothing of another
    /// program's (roadmap M24.47). Technique: equivalence classes -- the
    /// Shell's two trees, a program with one, a program with none.
    /// Oracle: the Filesystem Hierarchy Standard 3.0's `/usr/share` and
    /// `/etc` places (§4.11, §3.7) of the program's name.
    #[test]
    fn each_tree_is_laid_below_its_place_with_its_program_and_nothing_else() {
        let directory = gathered(&[
            (
                "usr/share/aosh/functions/fish_prompt.fish",
                "function fish_prompt\nend\n",
            ),
            ("usr/share/aosh/config.fish", "# the language's\n"),
            // A dot file is the tree's too: the completion of `.`.
            ("usr/share/aosh/completions/..fish", "complete -c .\n"),
            ("etc/aosh/config.fish", "# the system's\n"),
            ("etc/atomos-a/a.conf", "a\n"),
        ]);
        let trees = Trees::read(directory.path(), &[&AOSH, &CONFIGURED]).expect("read");
        assert_eq!(format!("{trees:?}"), "Trees(5 files, 73 bytes)");
        let mut rootfs = Rootfs::new();
        written(&mut rootfs, &AOSH, &trees).expect("laid");
        let laid: Vec<(&str, u32)> = rootfs
            .entries()
            .iter()
            .filter(|(_, entry)| matches!(entry.content, Content::File(_)))
            .map(|(path, entry)| (path.as_str(), entry.mode))
            .collect();
        assert_eq!(
            laid,
            [
                ("etc/aosh/config.fish", 0o644),
                ("usr/share/aosh/completions/..fish", 0o644),
                ("usr/share/aosh/config.fish", 0o644),
                ("usr/share/aosh/functions/fish_prompt.fish", 0o644),
            ]
        );
        assert_eq!(
            rootfs.read("/etc/aosh/config.fish"),
            Some(&b"# the system's\n"[..])
        );
        // A program that carries no tree lays nothing.
        let mut untouched = Rootfs::new();
        written(&mut untouched, &atomos_programs::TIME, &trees).expect("nothing");
        assert!(untouched.entries().is_empty());
    }

    /// Requirement: a directory handed to the build puts nothing outside
    /// the programs' places, and is whole (the release step gathers every
    /// tree). Technique: one breaker a refusal -- a file beside the places,
    /// a file of a place's name that lies beside it, a place with nothing,
    /// no directory. Oracle: the trees the programs' facts name.
    #[test]
    fn a_directory_with_a_file_elsewhere_or_a_tree_missing_is_refused() {
        for elsewhere in ["usr/bin/aosh", "etc/aoshrc", "usr/share/aosh-other/x"] {
            let directory = gathered(&[
                ("usr/share/aosh/config.fish", "x"),
                ("etc/aosh/config.fish", "x"),
                (elsewhere, "x"),
            ]);
            let refused = Trees::read(directory.path(), &[&AOSH]).expect_err("elsewhere");
            assert!(
                matches!(&refused, Unread::Elsewhere { file, programs, .. }
                    if file == elsewhere && programs == "aosh"),
                "{}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(said.contains("lies in no tree of aosh"), "{said}");
        }
        let directory = gathered(&[("usr/share/aosh/config.fish", "x")]);
        let refused = Trees::read(directory.path(), &[&AOSH]).expect_err("no etc");
        assert!(
            matches!(&refused, Unread::Missing { program: "aosh", place, .. } if place == "/etc/aosh"),
            "{}",
            atomos_error::said(&refused)
        );
        let said = atomos_error::said(&refused);
        assert!(said.contains("has nothing below /etc/aosh"), "{said}");
        let gone = directory.path().join("gone");
        let unread = Trees::read(&gone, &[&AOSH]).expect_err("no directory");
        assert!(
            matches!(unread, Unread::Tree(_)),
            "{}",
            atomos_error::said(&unread)
        );
    }

    /// Requirement: the release gathers the trees of every program of the
    /// table, so a machine that runs another program than the Shell reads
    /// the directory, lays its own program's tree and nothing of the
    /// Shell's, and is not refused for a place it does not ask for (the
    /// review of the block, finding 6). Technique: equivalence classes -- a
    /// directory with a program of the table's trees, read for a program
    /// that is not it. Oracle: the programs' trees as their facts name them.
    #[test]
    fn a_tree_of_a_program_the_machine_does_not_run_is_read_and_not_laid() {
        let directory = gathered(&[
            ("usr/share/aosh/config.fish", "x"),
            ("etc/aosh/config.fish", "x"),
            ("etc/atomos-a/a.conf", "a\n"),
        ]);
        let trees = Trees::read(directory.path(), &[&CONFIGURED]).expect("read");
        let mut rootfs = Rootfs::new();
        written(&mut rootfs, &CONFIGURED, &trees).expect("laid");
        let laid: Vec<&str> = rootfs
            .entries()
            .iter()
            .filter(|(_, entry)| matches!(entry.content, Content::File(_)))
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(laid, ["etc/atomos-a/a.conf"]);
        let elsewhere = gathered(&[("etc/atomos-a/a.conf", "a\n"), ("etc/other/b", "b")]);
        let refused = Trees::read(elsewhere.path(), &[&CONFIGURED]).expect_err("elsewhere");
        assert!(
            matches!(&refused, Unread::Elsewhere { file, programs, .. }
                if file == "etc/other/b" && programs == "atomos-a, aosh"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: the build lays every tree of a program its modules run,
    /// or says which it was not handed, and never over a file of another
    /// kind's. Technique: equivalence classes -- the trees handed without
    /// the program's, a place taken by a file. Oracle: the caller's
    /// contract as `written` states it.
    #[test]
    fn a_tree_not_handed_or_a_place_held_is_said() {
        let unhanded = written(&mut Rootfs::new(), &AOSH, &Trees::default()).expect_err("none");
        assert!(
            matches!(&unhanded, Unlaid::Unhanded { program: "aosh", place } if place == "/usr/share/aosh"),
            "{}",
            atomos_error::said(&unhanded)
        );
        let directory = gathered(&[
            ("usr/share/aosh/config.fish", "x"),
            ("etc/aosh/config.fish", "x"),
        ]);
        let trees = Trees::read(directory.path(), &[&AOSH]).expect("read");
        let mut rootfs = Rootfs::new();
        rootfs.write("/etc/aosh", b"a file", 0o644).expect("a file");
        let unput = written(&mut rootfs, &AOSH, &trees).expect_err("held");
        assert!(
            matches!(&unput, Unlaid::Unput { program: "aosh", file, .. } if file == "etc/aosh/config.fish"),
            "{}",
            atomos_error::said(&unput)
        );
    }
}
