// SPDX-License-Identifier: Apache-2.0

//! The record of the partitions atomos laid out on the machine's disks
//! (roadmap M7.92): written by the installer onto every disk's ESP, beside
//! the list of the pools' members, as `atomos_image::disk::laid_list`
//! writes it -- a line per partition, its GUID as the kernel says it, each
//! line ended by its end. A disk every partition of which the record or
//! the list names is one atomos holds whole ([`crate::held`]); a disk with
//! another partition holds another system's too.
//!
//! A line that is no GUID, or a GUID twice, makes the whole record
//! unreadable: nothing is guessed, and no disk is taken for held whole by
//! it.

/// Where the running machine finds the record: on the ESP `atomos-init`
/// mounts at `/efi`, beside the list of the pools' members.
pub const FILE: &str = "/efi/EFI/atomos/laid.id";

/// Why the record does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// A line that is no partition's GUID, or one not ended.
    #[error("its line {line} is no partition's GUID ended by a line's end")]
    NoGuid {
        /// The line, counted from one.
        line: usize,
    },
    /// A GUID on two lines.
    #[error("its line {line} names a partition an earlier line names")]
    Twice {
        /// The line, counted from one.
        line: usize,
    },
}

/// The partitions the record `text` names, each by its GUID in the order a
/// table stores it, in the record's order.
///
/// # Errors
///
/// A line that is no GUID ended by a line's end, or a GUID twice.
pub fn read(text: &str) -> Result<Vec<[u8; 16]>, Unreadable> {
    let mut out: Vec<[u8; 16]> = Vec::new();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let line_number = index + 1;
        let guid = line
            .strip_suffix('\n')
            .filter(|guid| {
                guid.len() == 36
                    && guid
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
            })
            .and_then(atomos_init::esp::guid)
            .ok_or(Unreadable::NoGuid { line: line_number })?;
        if out.contains(&guid) {
            return Err(Unreadable::Twice { line: line_number });
        }
        out.push(guid);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{FILE, Unreadable, read};

    // Requirement: the record names the partitions atomos laid out, a GUID
    // a line, and is read whole or not at all (roadmap M7.92, the review's
    // finding 6). Technique: partition -- a record, an empty one, a line
    // that is no GUID, one unended, a GUID twice. Oracle: the GUID as the
    // kernel writes it (`atomos_init::esp::guid`).
    #[test]
    fn the_record_is_read_whole_or_not_at_all() {
        let one = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
        let other = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709";
        let read_whole = read(&format!("{one}\n{other}\n")).expect("a record");
        assert_eq!(
            read_whole,
            [
                atomos_init::esp::guid(one).expect("a GUID"),
                atomos_init::esp::guid(other).expect("a GUID"),
            ]
        );
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(
            read(&format!("{one}\nno GUID\n")),
            Err(Unreadable::NoGuid { line: 2 })
        );
        assert_eq!(read(one), Err(Unreadable::NoGuid { line: 1 }));
        // A sign the number reader takes is no digit of a GUID.
        assert_eq!(
            read("+c12a732-f81f-11d2-ba4b-00a0c93ec93b\n"),
            Err(Unreadable::NoGuid { line: 1 })
        );
        assert_eq!(
            read(&format!(" {one}\n")),
            Err(Unreadable::NoGuid { line: 1 })
        );
        assert_eq!(
            read(&format!("{one}\n{other}\n{one}\n")),
            Err(Unreadable::Twice { line: 3 })
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Requirement: the record is read whole or not at all, whatever the
        // ESP holds (§7: a reader held to any input). Technique: property --
        // any text read without a panic; any set of GUIDs written a line
        // each, as the installer writes them, read back in its order.
        // Oracle: the GUIDs written.
        #[test]
        fn any_record_is_read_without_a_panic_and_a_written_one_back(
            text in "(?s).{0,400}",
            written in proptest::collection::hash_set(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                0..12,
            ),
        ) {
            let _ = read(&text);
            let written: Vec<String> = written.into_iter().collect();
            let record: String = written.iter().flat_map(|guid| [guid.as_str(), "\n"]).collect();
            let guids: Vec<[u8; 16]> = written
                .iter()
                .map(|guid| atomos_init::esp::guid(guid).expect("a GUID"))
                .collect();
            proptest::prop_assert_eq!(read(&record), Ok(guids));
        }
    }

    // Requirement: the record is beside the machine's ID and the members'
    // list on the ESP. Technique: example. Oracle: the path `atomos-init`
    // gives the ESP and the ID on it.
    #[test]
    fn the_record_is_on_the_esp_beside_the_machine_s_id() {
        let (directory, _) = atomos_init::esp::ID_FILE
            .rsplit_once('/')
            .expect("a directory");
        assert_eq!(
            FILE,
            format!("{}/{directory}/laid.id", atomos_init::esp::RUNNING_AT)
        );
    }
}
