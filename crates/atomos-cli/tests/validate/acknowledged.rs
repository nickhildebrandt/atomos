// SPDX-License-Identifier: Apache-2.0

//! The office's acknowledgement copied with its file into a project of
//! another name, where it answers nothing (REQ-VAULT-340), a seam of its
//! own.

use super::{office_changed, refused};

/// Verifies: REQ-VAULT-340. Technique: equivalence partitioning, end to
/// end. Oracle: the coordinator's rule of 2026-12-26 (fix round 1 of
/// keyrefusal) -- a finding raised at a line of the project's file names
/// the project among its facts, so the office's acknowledgement, copied
/// with its file into a project of another name, answers nothing there:
/// the finding holds it again, its facts said to have changed.
pub(super) fn the_office_s_acknowledgement_copied_into_another_project_answers_nothing_there() {
    let (_at, project) = office_changed("copied-elsewhere", |text| {
        text.replacen("\nname: office\n", "\nname: elsewhere\n", 1)
    });
    let said = refused(&project);
    for words in [
        "warning[unlock-key-without-escrow] holds the build until it is acknowledged",
        "the facts it was given for have changed",
    ] {
        assert!(said.contains(words), "{words}:\n{said}");
    }
}
