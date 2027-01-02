// SPDX-License-Identifier: Apache-2.0

//! `capture kept`: files made on the machine by other means -- QA's
//! snapshots and counts of the battery run, a guard's journal, a capture
//! taken by hand -- held to the privacy check before any of them is
//! archived or committed (the coordinator's ruling of 2026-12-31 on the
//! battery run of 2027-01-01, decision 0263 amended 2026-12-31): never
//! scrubbed by hand, each file is a member that the check keeps whole or
//! withholds whole, its record naming each one withheld and the kind of
//! identifier found in it.
//!
//! The files are those laid, as root, directly in [`DIRECTORY`]; the topic
//! reads them as they are and changes nothing on the machine. A directory
//! among them is passed over, and a file that does not read is said.

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// Where the files to be held to the check are laid.
pub const DIRECTORY: &str = "/run/atomos-hardware-harness-kept";

/// The archive's directory the files are kept in, each by its name.
pub const MEMBERS: &str = "kept";

/// The most bytes a file laid is read to: a larger one is said and passed
/// over, as the journal's export is kept to as much.
pub const MOST_BYTES: u64 = 64 << 20;

/// The files laid in [`DIRECTORY`] on `machine`, each a member of its name,
/// as it is. Regular files alone, each of [`MOST_BYTES`] or fewer: a link,
/// a pipe or a device is passed over and said -- a link could lead to a
/// file the check does not know to be secret, a pipe would never end.
/// The record counts the files and says one passed over by its number
/// among them, never its name, which can hold an identifier: the members
/// kept are named in the archive, and one withheld is said as every topic
/// says it.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let names = machine.names(DIRECTORY);
    let count = names.len();
    let mut archive = Archive::default();
    let mut passed_over = Vec::new();
    for (number, name) in names.iter().enumerate() {
        match laid(&machine.path(&format!("{DIRECTORY}/{name}"))) {
            Ok(Some(bytes)) => archive.put(format!("{MEMBERS}/{name}"), bytes),
            Ok(None) => {}
            Err(why) => passed_over.push(format!(
                "file {} of {count}: {}",
                number + 1,
                atomos_error::said(&why)
            )),
        }
    }
    let mut evidence = vec![format!(
        "{} of the {count} entries laid in {DIRECTORY} read, {} bytes",
        archive.len(),
        archive
            .members()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>(),
    )];
    if !passed_over.is_empty() {
        evidence.push(format!(
            "{} passed over: {}",
            passed_over.len(),
            passed_over.join("; ")
        ));
    }
    let unmet = archive
        .is_empty()
        .then(|| format!("no file to hold to the check is laid in {DIRECTORY}"));
    Captured {
        archive,
        evidence,
        unmet,
    }
}

/// Why a file laid is passed over.
#[derive(Debug, thiserror::Error)]
pub enum PassedOver {
    /// A link, a pipe, a device: what it leads to or gives is not known.
    #[error("no regular file")]
    Irregular,
    /// More bytes than [`MOST_BYTES`].
    #[error("{bytes} bytes, more than {MOST_BYTES}")]
    Large {
        /// How many it holds.
        bytes: u64,
    },
    /// It did not read.
    #[error("it does not read")]
    Unread(#[source] std::io::Error),
}

/// The bytes of the regular file at `path`; none for a directory.
///
/// # Errors
///
/// Why it is passed over: anything else, too large, or unread.
fn laid(path: &std::path::Path) -> Result<Option<Vec<u8>>, PassedOver> {
    let metadata = std::fs::symlink_metadata(path).map_err(PassedOver::Unread)?;
    if metadata.is_dir() {
        return Ok(None);
    }
    if !metadata.is_file() {
        return Err(PassedOver::Irregular);
    }
    if metadata.len() > MOST_BYTES {
        return Err(PassedOver::Large {
            bytes: metadata.len(),
        });
    }
    std::fs::read(path).map(Some).map_err(PassedOver::Unread)
}

#[cfg(test)]
mod tests {
    use super::{DIRECTORY, MOST_BYTES, captured};
    use crate::machine::Machine;

    #[test]
    fn each_file_laid_is_a_member_as_it_is_and_one_that_does_not_read_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path(&format!("{DIRECTORY}/below"))).expect("laid out");
        machine
            .write(
                &format!("{DIRECTORY}/power_supply.txt"),
                "POWER_SUPPLY_CAPACITY=50\n",
            )
            .expect("written");
        machine
            .write(&format!("{DIRECTORY}/below/hidden.txt"), "below\n")
            .expect("written");
        std::os::unix::fs::symlink("gone.log", machine.path(&format!("{DIRECTORY}/gone.log")))
            .expect("linked");
        std::fs::File::create(machine.path(&format!("{DIRECTORY}/zz-large.log")))
            .and_then(|file| file.set_len(MOST_BYTES + 1))
            .expect("laid out");
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        assert_eq!(
            captured.archive.members().collect::<Vec<_>>(),
            [("kept/power_supply.txt", &b"POWER_SUPPLY_CAPACITY=50\n"[..])]
        );
        assert_eq!(
            captured.evidence,
            [
                "1 of the 4 entries laid in /run/atomos-hardware-harness-kept read, 25 bytes",
                "2 passed over: file 2 of 4: no regular file; file 4 of 4: 67108865 bytes, more than 67108864",
            ]
        );
        // A file that is gone between its listing and its reading.
        assert!(super::laid(&machine.path(&format!("{DIRECTORY}/gone"))).is_err());
        assert!(super::laid(&machine.path(&format!("{DIRECTORY}/below/hidden.txt/x"))).is_err());
    }

    #[test]
    fn nothing_laid_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        assert_eq!(
            captured(&Machine::under(directory.path())).unmet.as_deref(),
            Some("no file to hold to the check is laid in /run/atomos-hardware-harness-kept")
        );
    }
}
