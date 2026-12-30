// SPDX-License-Identifier: Apache-2.0

//! The words the one command that builds every program takes after it
//! ([`crate::BUILT_BY`], decision 0318): its flags declared once, as every
//! command line of atomos declares its flags, and read by the one reader of
//! command lines, atomos-arguments -- in the CI's driver, whose tree takes
//! them beneath `build programs`, and in the README's test, which holds
//! every such command a new machine runs to them ([`read`]), so that a word
//! the command refuses is refused where the README shows it.

use std::ffi::OsString;
use std::path::PathBuf;

use atomos_arguments::{
    Argument, Asked, Command, Environment, Flag, Invocation, Kind, Program, Unreadable,
};

/// `--measured`: a build for measuring.
pub static MEASURED: Flag = Flag::long(
    "measured",
    "keep the source paths, and take the caller's flags and wrapper, which instrument the build",
);

/// `--unchanged`: nothing compiled anew.
pub static UNCHANGED: Flag = Flag::long(
    "unchanged",
    "fail where cargo compiles anything anew: the release step's build of what was tested",
);

/// `--tested`: the programs a machine's test alone runs.
pub static TESTED: Flag = Flag::long(
    "tested",
    "build the programs a machine's test alone runs, in place of the release set",
);

/// `--target`: the target directory cargo builds in.
pub static TARGET: Flag = Flag::long(
    "target",
    "build in the target directory DIRECTORY, where not cargo's own choice",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--messages`: where cargo's JSON messages are added.
pub static MESSAGES: Flag = Flag::long("messages", "add cargo's JSON messages to FILE")
    .takes(Argument::new("FILE", Kind::Path));

/// Every flag the command takes, in the order its help says them: the
/// driver's command of its tree names these, and [`read`] reads by them.
pub static FLAGS: [&Flag; 5] = [&MEASURED, &UNCHANGED, &TESTED, &TARGET, &MESSAGES];

/// The words after `programs` as a command of their own, for a reader that
/// has not the driver's tree: its flags, and nothing beneath it.
static PROGRAMS: Command = Command {
    flags: &FLAGS,
    ..Command::named("programs", "Build every program a release carries")
};

/// [`PROGRAMS`] as a program, for the reader: its usage status is the
/// driver's, 3 (decision 0424).
static ALONE: Program = Program {
    root: &PROGRAMS,
    usage: 3,
    exits: &[],
};

/// What a build is asked besides the set: `--measured`, `--unchanged`,
/// `--tested`, `--target` and `--messages`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// The source paths kept, for measuring.
    pub measured: bool,
    /// Nothing compiled anew.
    pub unchanged: bool,
    /// The programs a machine's test alone runs, in place of the set.
    pub tested: bool,
    /// Where cargo builds, where not cargo's own choice.
    pub target: Option<PathBuf>,
    /// Where cargo's JSON messages are added.
    pub messages: Option<PathBuf>,
}

/// What `invocation`, a command whose flags are [`FLAGS`], asks besides the
/// set.
///
/// # Errors
///
/// A path its flag took that [`PathBuf`] does not read: a command that
/// declares another kind for [`TARGET`] or [`MESSAGES`] than theirs.
pub fn requested(invocation: &Invocation) -> Result<Request, Unreadable> {
    Ok(Request {
        measured: invocation.flag(&MEASURED),
        unchanged: invocation.flag(&UNCHANGED),
        tested: invocation.flag(&TESTED),
        target: invocation.value(&TARGET)?,
        messages: invocation.value(&MESSAGES)?,
    })
}

/// The words after `programs` read by the one reader of command lines, as
/// the driver reads them beneath `build programs`: none where they are not
/// the command's words, or ask its help or version, which builds nothing.
#[must_use]
pub fn read(words: &[String]) -> Option<Request> {
    let words: Vec<OsString> = words.iter().map(OsString::from).collect();
    match atomos_arguments::read(&ALONE, &words, &Environment::default()) {
        Ok(Asked::Run(invocation)) => requested(&invocation).ok(),
        Ok(Asked::Help(_) | Asked::Version) | Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Request, read};

    /// Verifies: REQ-CI-6191. Technique: partition, boundary. Oracle:
    /// specification (GNU's reading of long options, docs/cli/standard.md).
    ///
    /// The command takes each option of a build in any order -- a flag
    /// given again is taken once, its last argument the one, as every flag
    /// a command line of atomos reads --, and no `--list` (the shell's
    /// steps read the set's file, the coordinator's ruling of 2026-12-25),
    /// no `-p` (it builds the whole set, decision 0318), no operand, no
    /// flag without its argument, and no help in place of a build.
    #[test]
    fn its_words_are_each_option_of_a_build() {
        let words =
            |text: &[&str]| -> Vec<String> { text.iter().map(|word| (*word).to_owned()).collect() };
        assert_eq!(read(&[]), Some(Request::default()));
        assert_eq!(
            read(&words(&[
                "--messages",
                "/m",
                "--tested",
                "--unchanged",
                "--target=/t",
                "--measured"
            ])),
            Some(Request {
                measured: true,
                unchanged: true,
                tested: true,
                target: Some(PathBuf::from("/t")),
                messages: Some(PathBuf::from("/m")),
            })
        );
        assert_eq!(
            read(&words(&[
                "--measured",
                "--measured",
                "--target",
                "/a",
                "--target",
                "/b"
            ])),
            Some(Request {
                measured: true,
                target: Some(PathBuf::from("/b")),
                ..Request::default()
            })
        );
        for refused in [
            &["--list"][..],
            &["-p", "atomos-node"],
            &["--target"],
            &["--target-dir", "/t"],
            &["--messages"],
            &["--release"],
            &["programs"],
            &["--help"],
        ] {
            assert_eq!(read(&words(refused)), None, "{refused:?}");
        }
    }
}
