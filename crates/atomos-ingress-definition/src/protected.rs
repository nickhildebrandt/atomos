// SPDX-License-Identifier: Apache-2.0

//! The statement that the ingress program protects a network (decision
//! 0086).
//!
//! Each network's unit states, once the program protects the network, the
//! port it protects it on: `<interface>/port` in [`DIRECTORY`], the unit's
//! runtime directory, which systemd takes away with the unit -- the port's
//! index, one line, [`read`] reads it, and the afl target
//! `fuzz/targets/read_protection.rs` feeds it. The boot's assessment holds
//! each network to it (atomos-ingress's `assessment`): a statement naming a port the
//! network is on no more is a port made again since, which the program does
//! not run on yet.

use std::io::Write as _;
use std::path::Path;

use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// Where each network the program protects is stated, a directory of its
/// interface's name each: the runtime directories of the networks' units.
pub const DIRECTORY: &str = "/run/atomos-ingress/protected";

/// The file of a network's directory that states the port.
pub const FILE: &str = "port";

/// A statement that is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not one line ending in a line break.
    #[error("a statement is the port's index and a line break, and this is {0:?}")]
    Unended(String),
    /// A line that is no interface's index.
    #[error("`{0}` is no interface's index: one from 1 to 4294967295")]
    Index(String),
}

/// The port a network's statement names: its index, written as
/// [`written`] writes it.
///
/// # Errors
///
/// [`Error`] where it is not one line, or no index, as the kernel gives
/// them from 1.
pub fn read(text: &str) -> Result<u32, Error> {
    let Some(line) = text.strip_suffix('\n').filter(|line| !line.contains('\n')) else {
        return Err(Error::Unended(text.to_owned()));
    };
    line.parse::<u32>()
        .ok()
        .filter(|index| *index > 0 && index.to_string() == line)
        .ok_or_else(|| Error::Index(line.to_owned()))
}

/// The statement of the port `port`.
#[must_use]
pub fn written(port: u32) -> String {
    format!("{port}\n")
}

/// The statement that the program protects the network of `interface` on
/// the port `port`, written whole into its directory under `directory`
/// ([`atomos_syscall_process::replacement::replace`]): readable by everybody (0644),
/// whatever the umask -- it says nothing but an index the kernel shows
/// everybody.
///
/// # Errors
///
/// Where the directory is not there or not written.
pub fn state(directory: &Path, interface: &str, port: u32) -> Result<(), std::io::Error> {
    let path = directory.join(interface).join(FILE);
    replace(
        &path,
        Attributes::mode(STATED),
        Existing::Replaced,
        |mut file| file.write_all(written(port).as_bytes()),
    )
}

/// The mode a statement is written with.
const STATED: u32 = 0o644;

/// The statement of the network of `interface` taken away: one not there is
/// no failure.
///
/// # Errors
///
/// Where it stays.
pub fn withdraw(directory: &Path, interface: &str) -> Result<(), std::io::Error> {
    match std::fs::remove_file(directory.join(interface).join(FILE)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read, state, withdraw, written};

    #[test]
    fn a_statement_is_the_port_s_index_and_a_line_break() {
        assert_eq!(read("3\n"), Ok(3));
        assert_eq!(read(&written(u32::MAX)), Ok(u32::MAX));
        for text in ["3", "3\n\n", "", "\n3\n"] {
            assert_eq!(read(text), Err(Error::Unended(text.to_owned())), "{text:?}");
        }
        for line in ["0", "03", "+3", "three", "", "4294967296", " 3"] {
            assert_eq!(
                read(&format!("{line}\n")),
                Err(Error::Index(line.to_owned())),
                "{line:?}"
            );
        }
        assert_eq!(
            Error::Unended("3".to_owned()).to_string(),
            "a statement is the port's index and a line break, and this is \"3\""
        );
        assert_eq!(
            Error::Index("0".to_owned()).to_string(),
            "`0` is no interface's index: one from 1 to 4294967295"
        );
    }

    #[test]
    fn a_statement_is_written_whole_for_everybody_and_withdrawn() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("protected");
        std::fs::create_dir_all(directory.join("lan")).expect("a runtime directory");
        state(&directory, "lan", 3).expect("stated");
        let path = directory.join("lan").join(super::FILE);
        assert_eq!(std::fs::read_to_string(&path).expect("stated"), "3\n");
        let mode = std::fs::metadata(&path).expect("stated").permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o7777,
            0o644
        );
        // Nothing beside it: the statement was written where no name
        // reached it until it was whole.
        let beside: Vec<_> = std::fs::read_dir(directory.join("lan"))
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(beside, [super::FILE]);
        // Withdrawn, and withdrawn again: nothing is there to take away.
        withdraw(&directory, "lan").expect("withdrawn");
        withdraw(&directory, "lan").expect("withdrawn again");
        assert!(!path.exists());
        // A directory where the statement would be stays, and says so.
        std::fs::create_dir_all(directory.join("dir").join(super::FILE)).expect("a directory");
        assert!(withdraw(&directory, "dir").is_err());
        assert!(state(&directory, "none", 3).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reader_takes_any_input_without_a_panic(text in "\\PC{0,24}") {
            let _ = read(&text);
        }

        #[test]
        fn a_statement_written_is_read_back_as_its_port(port in 1..=u32::MAX) {
            prop_assert_eq!(read(&written(port)), Ok(port));
        }
    }
}
