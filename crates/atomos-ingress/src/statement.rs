// SPDX-License-Identifier: Apache-2.0

//! The statement that the ingress program protects a network, written and
//! withdrawn by the network's unit (decision 0086): its place and its form
//! are the definition's ([`atomos_ingress_definition::protected`]), which
//! the boot's assessment reads it by; writing it is this program's alone.

use std::io::Write as _;
use std::path::Path;

use atomos_ingress_definition::protected::{FILE, written};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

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
    use atomos_ingress_definition::protected::FILE;

    use super::{state, withdraw};

    #[test]
    fn a_statement_is_written_whole_for_everybody_and_withdrawn() {
        let root = tempfile::tempdir().expect("a directory");
        let directory = root.path().join("protected");
        std::fs::create_dir_all(directory.join("lan")).expect("a runtime directory");
        state(&directory, "lan", 3).expect("stated");
        let path = directory.join("lan").join(FILE);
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
        assert_eq!(beside, [FILE]);
        // Withdrawn, and withdrawn again: nothing is there to take away.
        withdraw(&directory, "lan").expect("withdrawn");
        withdraw(&directory, "lan").expect("withdrawn again");
        assert!(!path.exists());
        // A directory where the statement would be stays, and says so.
        std::fs::create_dir_all(directory.join("dir").join(FILE)).expect("a directory");
        assert!(withdraw(&directory, "dir").is_err());
        assert!(state(&directory, "none", 3).is_err());
    }
}
