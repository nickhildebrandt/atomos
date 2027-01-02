// SPDX-License-Identifier: Apache-2.0

//! `opened-beneath <directory> <name>`: how the kernel answers the process
//! that runs it the two ways a directory beneath another is opened -- by
//! `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, the walk's way
//! before roadmap M22.741, and by `openat(2)` name by name with
//! `O_NOFOLLOW` ([`open_beneath`]), its way since -- each answer on a line
//! of its own, `opened` or the error number the call failed with.
//!
//! What the QEMU test of the person's search runs in a transient unit of
//! the person's service manager under the search unit's confinement, as
//! systemd holds it for that unit, and in one under the same confinement
//! but `RestrictSUIDSGID=`, whose seccomp filter answers `openat2` `ENOSYS`
//! as a whole (systemd.exec(5)): the breaker of the claim that the search
//! service walks the home under its unit's whole baseline. And in a
//! transient unit of the system's manager under the feed unit's
//! confinement, and of the person's under the Archive Manager's: the trace
//! of the filter each runs under. The command judges nothing; the test
//! reads the answers.

use std::os::fd::OwnedFd;

use atomos_syscall::fs::{CWD, Mode, OFlags, ResolveFlags, open_beneath, openat, openat2};
use atomos_syscall_process::Errno;

/// What kept both answers from being asked.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("opened-beneath <directory> <name>")]
    Usage,
    #[error("the directory {0} could not be opened")]
    Unopened(String, #[source] Errno),
}

/// `opened-beneath <directory> <name>`, run: both answers, on standard
/// output, or why they could not be asked, on standard error -- told by
/// `confinement`'s one writer of the harness's answers.
pub(crate) fn asked(arguments: &[String]) -> Result<(), String> {
    crate::confinement::told(answered(arguments))
}

/// [`asked`]: its answers.
fn answered(arguments: &[String]) -> Result<String, Error> {
    let [directory, name] = arguments else {
        return Err(Error::Usage);
    };
    let held = openat(
        CWD,
        directory.as_str(),
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .map_err(|errno| Error::Unopened(directory.clone(), errno))?;
    let wanted = OFlags::RDONLY | OFlags::DIRECTORY;
    Ok(said(
        &openat2(
            &held,
            name.as_str(),
            wanted,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        ),
        &open_beneath(&held, name.as_bytes(), wanted, Mode::empty()),
    ))
}

/// The answers to `openat2` (`whole`) and to the opener name by name
/// (`by_name`), each on a line of its own.
fn said(whole: &Result<OwnedFd, Errno>, by_name: &Result<OwnedFd, Errno>) -> String {
    format!("openat2: {}\nopenat: {}", answer(whole), answer(by_name))
}

/// `opened`, or the error number the call failed with.
fn answer(opened: &Result<OwnedFd, Errno>) -> String {
    match opened {
        Ok(_) => "opened".to_owned(),
        Err(errno) => format!("errno {}", errno.raw_os_error()),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_syscall_process::Errno;

    use super::Error;

    /// The command's arguments: `directory` and `name`.
    fn beneath_arguments(directory: &Path, name: &str) -> Vec<String> {
        vec![directory.display().to_string(), name.to_owned()]
    }

    /// What the command answers for `directory` and `name`, or its error.
    fn beneath_answered(directory: &Path, name: &str) -> Result<String, Error> {
        super::answered(&beneath_arguments(directory, name))
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// Each way's answer, as the kernel of the machine the test runs on
    /// gives it to a process under no filter of systemd's: a directory
    /// opened both ways, a link to one refused both ways -- `openat2`'s
    /// `ELOOP` and the opener's `ENOTDIR` (`O_NOFOLLOW | O_DIRECTORY`) --
    /// and `..` refused both ways, `EXDEV`. Inputs: equivalence
    /// partitioning over the name.
    #[test]
    fn each_way_s_answer_is_said_on_its_own_line() {
        let tree = tempfile::tempdir().expect("a tree");
        std::fs::create_dir(tree.path().join("held")).expect("a directory");
        std::os::unix::fs::symlink("held", tree.path().join("link")).expect("a link");
        let number = |errno: Errno| errno.raw_os_error();
        for (name, said) in [
            ("held", "openat2: opened\nopenat: opened".to_owned()),
            (
                "link",
                format!(
                    "openat2: errno {}\nopenat: errno {}",
                    number(Errno::LOOP),
                    number(Errno::NOTDIR)
                ),
            ),
            (
                "..",
                format!(
                    "openat2: errno {}\nopenat: errno {}",
                    number(Errno::XDEV),
                    number(Errno::XDEV)
                ),
            ),
        ] {
            assert_eq!(
                beneath_answered(tree.path(), name).expect("answered"),
                said,
                "{name}"
            );
        }
    }

    /// Verifies: R18.2. Technique: fault-injection. Oracle: specification.
    ///
    /// The refusal a unit's filter answers `openat2` with, injected: said as
    /// its number beside the opener's answer, which it does not change.
    #[test]
    fn a_refusal_of_openat2_is_said_beside_the_opener_s_answer() {
        let tree = tempfile::tempdir().expect("a tree");
        let opened = atomos_syscall::fs::openat(
            atomos_syscall::fs::CWD,
            tree.path(),
            atomos_syscall::fs::OFlags::PATH,
            atomos_syscall::fs::Mode::empty(),
        );
        assert_eq!(
            super::said(&Err(Errno::NOSYS), &opened),
            format!(
                "openat2: errno {}\nopenat: opened",
                Errno::NOSYS.raw_os_error()
            )
        );
    }

    /// Verifies: R18.2. Technique: partition. Oracle: specification.
    ///
    /// What keeps the answers from being asked, each said as what it is:
    /// arguments of no shape the command takes, and a directory not there.
    #[test]
    fn what_keeps_the_answers_from_being_said_is_said() {
        let tree = tempfile::tempdir().expect("a tree");
        for words in [&[][..], &["/"], &["/", "a", "b"]] {
            let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            assert!(matches!(super::answered(&words), Err(Error::Usage)));
        }
        assert_eq!(
            super::asked(&[]),
            Err("opened-beneath <directory> <name>".to_owned())
        );
        let none = tree.path().join("none");
        assert!(matches!(
            beneath_answered(&none, "held"),
            Err(Error::Unopened(named, Errno::NOENT)) if named == none.display().to_string()
        ));
        assert!(
            atomos_error::said(&Error::Unopened("/x".to_owned(), Errno::NOENT))
                .starts_with("the directory /x could not be opened")
        );
    }
}
