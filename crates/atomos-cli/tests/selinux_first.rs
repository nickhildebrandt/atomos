// SPDX-License-Identifier: Apache-2.0

//! The policy a test image with `SELinux` first loads, held to the oracle's
//! compile of its text without booting a machine (roadmap M4.327, M24.103;
//! `tests/common/selinux_first.rs`): a change of the base that moves its
//! golden and leaves the QEMU test's fixtures behind fails here, in every
//! stage, not first in the QEMU run of a build machine.

#[expect(
    dead_code,
    reason = "the policy a test image with SELinux first loads alone: this target boots nothing"
)]
mod common;

use common::selinux_first::the_policy_laid;

/// Verifies: M4.327, M24.103. Technique: differential against the recorded
/// answers. Oracle: reference -- what `secilc` 3.12.2 wrote in the guest,
/// by the SHA-256 it read of each file.
///
/// The files each case lays are the guest's compile of that case's text:
/// the text held to the base's print with the test's changes, and the
/// binary policy and file contexts each held to the digest the guest read
/// of it, so that a policy of another case or of an older print is never
/// laid -- without booting a machine.
#[test]
fn each_case_lays_the_oracle_s_compile_of_its_own_text() {
    for case in ["booted", "without-initial-context"] {
        let laid = the_policy_laid(case);
        assert_eq!(laid.len(), 6, "{case}");
    }
}
