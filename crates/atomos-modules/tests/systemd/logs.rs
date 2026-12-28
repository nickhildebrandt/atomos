// SPDX-License-Identifier: Apache-2.0

//! A service's directory of logs (decision 0352): a part of the unit
//! rendering's tests (`systemd.rs`), apart by its seam.

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Changed};

use crate::{changed, keygen_changed};

/// Verifies: decision 0352 (the review's finding 2). Technique:
/// equivalence-partitioning: one name, a path, a name of upper case,
/// nothing. Oracle: systemd.exec(5)'s `LogsDirectory=`, whose empty
/// assignment empties the list.
///
/// A change of its directory of logs alone writes a service part that
/// empties the package's list and names the one directory with its mode,
/// which the emptied list would take back to systemd's; a directory
/// that is no one name under `/var/log` is refused, and nothing written.
#[test]
fn a_change_of_its_directory_of_logs_empties_the_package_s_and_names_one() {
    let written = changed(&Changed {
        slice: None,
        description: None,
        requires: &[],
        after: &[],
        bound_to: &[],
        wants: &[],
        part_of: &[],
        start_before: &[],
        start: &[],
        then: &[],
        credentials: &[],
        environment: &[],
        groups: &[],
        reloaded: &[],
        logs: Some(("atomos-record", 0o2755)),
        ..keygen_changed()
    });
    assert!(
        written.ends_with(
            "[Service]\nLogsDirectory=\nLogsDirectory=atomos-record\nLogsDirectoryMode=2755\n"
        ),
        "{written}"
    );
    for logs in ["journal/atomos-record", "Record", ""] {
        let mut rootfs = Rootfs::new();
        let said = systemd::change(
            &mut rootfs,
            &Changed {
                logs: Some((logs, 0o755)),
                reloaded: &[],
                ..keygen_changed()
            },
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains("is not one name under /var/log"),
            "{logs:?}: {said}"
        );
        assert!(rootfs.entries().is_empty(), "{logs:?}");
    }
}
