// SPDX-License-Identifier: Apache-2.0

//! The machine's host ID (decision 0054): `atomos-pools hostid`, which the
//! unit `atomos-zfs-hostid` runs at every start, before any pool is created
//! or imported.
//!
//! OpenZFS writes the host ID into every label of a pool it creates or
//! imports, and holds the next import to it: a pool another host ID had last
//! is another machine's, and atomos never imports it with `-f`. A root in
//! memory keeps no host ID of its own, so it is made at every start of what
//! the machine keeps -- its machine ID, kept on the ESP (Q-130) and in
//! `/etc/machine-id` by the time any unit runs -- the same at every boot.
//!
//! It is written to [`FILE`], `/etc/hostid`, four bytes in the machine's own
//! order, as `sethostid(3)` writes it: the one place every reader of it
//! reads. OpenZFS's module reads it where its parameter `spl_hostid` holds
//! none (`zone_get_hostid`), and its programs read the module's answer in
//! `/proc/sys/kernel/spl/hostid` -- or, where they are not shown `/proc/sys`,
//! as no unit of atomos's that runs `zpool` is (`ProcSubset=pid`), the file
//! itself (`get_system_hostid`). Given to the parameter alone, the host ID
//! was the module's and not those programs': a pool created under it was
//! said to be another system's by `zpool status` at once, and refused by the
//! import at the next start (QEMU, 2026-12-25). The image lays the file
//! empty -- no host ID to OpenZFS, which reads four bytes or none, while the
//! C library's `gethostid(3)` makes one of the host's address instead -- so
//! that the unit may write that one file and nothing else of `/etc`.

use std::path::{Path, PathBuf};

/// Where the machine's ID is, as `machine-id(5)` places it.
pub const MACHINE_ID: &str = "/etc/machine-id";

/// Where the host ID is, as `gethostid(3)` and OpenZFS read it.
pub const FILE: &str = "/etc/hostid";

/// The machine's host ID, out of its machine ID `id`: the last eight of its
/// thirty-two digits, or of the four groups of eight the last that is not
/// all noughts -- a host ID of nought is none to OpenZFS. The last, because
/// in an ID made as systemd makes one, a version 4 UUID, those are random
/// throughout, and none of them is among the first digits a class's host
/// name shows. None where `id` is not an ID `machine-id(5)` takes.
#[must_use]
pub fn of(id: &str) -> Option<u32> {
    let valid = id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !valid {
        return None;
    }
    id.as_bytes()
        .rchunks(8)
        .filter_map(|group| std::str::from_utf8(group).ok())
        .filter_map(|group| u32::from_str_radix(group, 16).ok())
        .find(|group| *group != 0)
}

/// The host ID in the file at `path`, as `gethostid(3)` reads it: four
/// bytes in the machine's own order. None for a file that is not there, not
/// four bytes -- the empty one the image lays among them -- or nought.
#[must_use]
pub fn held(path: &Path) -> Option<u32> {
    let bytes: [u8; 4] = std::fs::read(path).ok()?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes)).filter(|hostid| *hostid != 0)
}

/// The host ID written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Given(pub u32);

impl std::fmt::Display for Given {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the host ID is {:08x}, of the machine ID",
            self.0
        )
    }
}

/// Why no host ID was written: OpenZFS imports no pool another host ID had
/// last, and `atomos-pools` creates none.
#[derive(Debug, thiserror::Error)]
pub enum Unhosted {
    /// The machine ID could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The file holds no machine ID.
    #[error("{} holds no machine ID", path.display())]
    NotAnId {
        /// The file.
        path: PathBuf,
    },
    /// The host ID's file could not be written.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// The host ID [`of`] the machine ID in the file at `machine_id`, a line as
/// `machine-id(5)` writes it, written to the file at `file` as `sethostid(3)`
/// writes it.
///
/// # Errors
///
/// [`Unhosted`]: the machine ID unread or none, or the file unwritten.
pub fn given(machine_id: &Path, file: &Path) -> Result<Given, Unhosted> {
    let written = std::fs::read_to_string(machine_id).map_err(|source| Unhosted::Unread {
        path: machine_id.to_owned(),
        source,
    })?;
    let hostid = written
        .strip_suffix('\n')
        .and_then(of)
        .ok_or_else(|| Unhosted::NotAnId {
            path: machine_id.to_owned(),
        })?;
    std::fs::write(file, hostid.to_ne_bytes()).map_err(|source| Unhosted::Unwritten {
        path: file.to_owned(),
        source,
    })?;
    Ok(Given(hostid))
}

#[cfg(test)]
mod tests {
    use proptest::strategy::Strategy as _;

    use super::{Given, Unhosted, given, held, of};

    const ID: &str = "4f1c2a9be07d4c56a1b2c3d4e5f60718";

    /// Verifies: REQ-BOOT-205. Technique: partition. Oracle: specification.
    #[test]
    fn the_host_id_is_the_last_eight_digits_of_the_machine_s_id() {
        assert_eq!(of(ID), Some(0xe5f6_0718));
    }

    /// Verifies: REQ-BOOT-205. Technique: boundary. Oracle: specification.
    #[test]
    fn a_host_id_of_nought_is_never_given_and_the_group_before_is_taken() {
        assert_eq!(of("4f1c2a9be07d4c56a1b2c3d400000000"), Some(0xa1b2_c3d4));
        assert_eq!(of("00000001000000000000000000000000"), Some(1));
        // All noughts is no machine ID, and gives no host ID.
        assert_eq!(of("00000000000000000000000000000000"), None);
    }

    /// Verifies: REQ-BOOT-205. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_no_machine_id_gives_no_host_id() {
        for id in [
            "",
            "4f1c2a9be07d4c56a1b2c3d4e5f6071",
            "4f1c2a9be07d4c56a1b2c3d4e5f607189",
            "4F1C2A9BE07D4C56A1B2C3D4E5F60718",
            "4f1c2a9be07d4c56a1b2c3d4e5f6071g",
            "4f1c2a9b-e07d-4c56-a1b2-c3d4e5f6",
        ] {
            assert_eq!(of(id), None, "{id:?}");
        }
    }

    /// Verifies: REQ-BOOT-205. Technique: partition. Oracle: specification.
    ///
    /// `gethostid(3)`'s file is four bytes in the machine's order; the empty
    /// file the image lays, three bytes, five and nought are none to OpenZFS.
    #[test]
    fn the_host_id_is_written_as_the_c_library_reads_it_and_read_back() {
        let at = tempfile::tempdir().expect("a directory");
        let (machine_id, file) = (at.path().join("machine-id"), at.path().join("hostid"));
        std::fs::write(&machine_id, format!("{ID}\n")).expect("written");
        std::fs::write(&file, b"").expect("written");
        assert_eq!(held(&file), None, "the empty file is no host ID");
        let given = given(&machine_id, &file).expect("given");
        assert_eq!(given, Given(0xe5f6_0718));
        assert_eq!(
            given.to_string(),
            "the host ID is e5f60718, of the machine ID"
        );
        assert_eq!(
            std::fs::read(&file).expect("read"),
            0xe5f6_0718_u32.to_ne_bytes()
        );
        assert_eq!(held(&file), Some(0xe5f6_0718));
        // Nought, three bytes, five, and no file: none.
        for none in [&[0_u8; 4][..], &[1, 2, 3], &[1, 2, 3, 4, 5]] {
            std::fs::write(&file, none).expect("written");
            assert_eq!(held(&file), None, "{none:?}");
        }
        assert_eq!(held(&at.path().join("absent")), None);
    }

    /// Verifies: REQ-BOOT-206. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_host_id_that_is_not_given_says_which_file_and_why() {
        let at = tempfile::tempdir().expect("a directory");
        let machine_id = at.path().join("machine-id");
        let file = at.path().join("etc/hostid");
        let said = || atomos_error::said(&given(&machine_id, &file).expect_err("no host ID given"));
        // No machine ID.
        assert!(
            said().starts_with(&format!("{} could not be read: ", machine_id.display())),
            "{}",
            said()
        );
        // A file that holds none: what systemd writes before an ID is
        // committed, an ID without its line's end, and an ID of noughts.
        for none in [
            "uninitialized\n".to_owned(),
            ID.to_owned(),
            format!("{}\n", "0".repeat(32)),
        ] {
            std::fs::write(&machine_id, &none).expect("written");
            let refused = given(&machine_id, &file).expect_err("no ID");
            assert!(matches!(refused, Unhosted::NotAnId { .. }), "{none:?}");
            assert_eq!(
                said(),
                format!("{} holds no machine ID", machine_id.display())
            );
        }
        // No directory to write the host ID's file in.
        std::fs::write(&machine_id, format!("{ID}\n")).expect("written");
        assert!(
            said().starts_with(&format!("{} could not be written: ", file.display())),
            "{}",
            said()
        );
    }

    /// Verifies: REQ-BOOT-205. Technique: partition. Oracle: specification.
    #[test]
    fn the_host_id_s_unit_asks_for_it_by_one_word() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(at.path());
        let asked = |words: &[&str]| {
            let arguments: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            crate::answered(&arguments, &machine)
        };
        assert_eq!(crate::HOSTID, "hostid");
        assert!(
            matches!(asked(&["hostid"]), Err(crate::Unanswered::Hostid(_))),
            "the one word asks for the host ID"
        );
        for refused in [&["hostid", "e5f60718"][..], &["HOSTID"]] {
            assert!(
                matches!(asked(refused), Err(crate::Unanswered::Unasked(_))),
                "{refused:?}"
            );
        }
    }

    /// The machine of a test's own, every file of it in `directory`.
    fn machine(directory: &std::path::Path) -> crate::Machine {
        let on = |name: &str| directory.join(name);
        crate::Machine {
            places: crate::Places {
                block: on("sys"),
                dev: on("dev"),
                members: on("members.id"),
                laid: on("laid.id"),
                started_from: on("started-from"),
            },
            hostid: on("hostid"),
            machine_id: on("machine-id"),
            record: on("pools.id"),
            arc_share: on("zfs-arc-share"),
            arc_parameter: on("zfs_arc_max"),
        }
    }

    /// Verifies: REQ-BOOT-205, REQ-BOOT-206. Technique: state-transition. Oracle: specification.
    ///
    /// None to written, through the program's own answer to its unit.
    #[test]
    fn the_host_id_s_unit_writes_it_or_says_why_not() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(at.path());
        let asked = [crate::HOSTID.to_owned()];
        let answered = || crate::answered(&asked, &machine);
        std::fs::write(&machine.hostid, b"").expect("written");
        // No machine ID: none written, said.
        let unread = atomos_error::said(&answered().expect_err("none"));
        assert!(
            unread.starts_with(&format!(
                "no host ID is written, so OpenZFS imports no pool another host ID had last: {} \
                 could not be read",
                machine.machine_id.display()
            )),
            "{unread}"
        );
        assert_eq!(held(&machine.hostid), None);
        std::fs::write(&machine.machine_id, format!("{ID}\n")).expect("written");
        assert_eq!(
            answered().expect("written"),
            "the host ID is e5f60718, of the machine ID"
        );
        assert_eq!(held(&machine.hostid), Some(0xe5f6_0718));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-205. Technique: property. Oracle: invariant.
        ///
        /// Every machine ID gives one host ID, never nought, the same each
        /// time -- one of its groups of eight -- and its file says it back.
        #[test]
        fn every_machine_id_gives_one_host_id_that_is_never_nought(
            id in "[0-9a-f]{32}".prop_filter("not all noughts", |id| id.bytes().any(|byte| byte != b'0'))
        ) {
            let hostid = of(&id).expect("a host ID");
            proptest::prop_assert_ne!(hostid, 0);
            proptest::prop_assert_eq!(of(&id), Some(hostid));
            let digits = format!("{hostid:08x}");
            proptest::prop_assert!(id.contains(&digits));
            let at = tempfile::tempdir().expect("a directory");
            let (machine_id, file) = (at.path().join("machine-id"), at.path().join("hostid"));
            std::fs::write(&machine_id, format!("{id}\n")).expect("written");
            proptest::prop_assert_eq!(given(&machine_id, &file).expect("given"), Given(hostid));
            proptest::prop_assert_eq!(held(&file), Some(hostid));
        }
    }
}
