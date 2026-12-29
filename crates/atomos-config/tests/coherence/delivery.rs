// SPDX-License-Identifier: Apache-2.0

//! What the build delivers against what the machine declares: the UKI and
//! its system, of every target, and nothing a file writes (decision 0141).

use atomos_config::error::Error;

use super::{VM, accepts};
use crate::common::projects::alone;

#[test]
fn an_installation_with_pools_is_accepted() {
    // Its UKI follows from the target; its disks and its installer medium
    // are the installer's (decision 0133).
    accepts(concat!(
        "target: installation\n",
        "pools:\n",
        "  - name: data\n",
        "    disks: 2\n",
        "    datasets:\n",
        "      - name: srv\n",
        "        path: /srv\n",
    ));
}

#[test]
fn outputs_is_no_field_of_either_target() {
    // A virtual machine's disk format is told by the file the installer
    // writes it into, never by its configuration (decision 0141): no field
    // says what a build writes, and none is kept as a former spelling
    // before 1.0.
    for source in [
        format!("{VM}outputs: [qcow2]\n"),
        "target: vm\noutputs: [raw]\n".to_owned(),
        "target: installation\noutputs: [uki]\n".to_owned(),
    ] {
        let error = alone(&source).expect_err("no such field");
        assert!(
            matches!(error, Error::Parse { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let said = atomos_error::said(&error);
        assert!(said.contains("unknown field `outputs`"), "{said}");
    }
}
