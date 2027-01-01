// SPDX-License-Identifier: Apache-2.0

//! A version an administrator whose key the admission register suspended
//! signed, pushed to a machine of a project without a plane (decisions 0379
//! and 0415, as amended 2026-12-31): the command line compiles the
//! project's table of standing from its register as it builds the image,
//! the suspended key in its one list of locked keys; the image the machine
//! runs carries the table and its start installs it; and the machine
//! refuses the publication before a byte is written, nothing started again:
//! its update receiver judges the administrator's client certificate by
//! that table and ends the handshake with TLS's `certificate_revoked`
//! (decision 0415 item 5), before the velocity brake, which refuses a
//! version signed by a locked key by the same table, reads the version.

use atomos_testkit::qemu::{plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::slots::{Started, Update, starting, until_said, updated, writes_said};

/// Verifies: REQ-REVOCATION-20, REQ-REVOCATION-35. Technique: scenario on a
/// booted machine -- the version installed built with the publishing
/// administrator's key suspended in the project's register, then a version
/// after it published by that administrator. Oracle: specification (0379 item 9 as amended
/// 2026-12-31: no act of a key the register holds suspended, removed or
/// locked counts, read from the machine's one table of standing; 0415
/// item 5: a revoked chain ends the handshake with `certificate_revoked`),
/// what the publication says the machine answered, the console's count of
/// versions written, and the machine running on.
#[test]
fn a_version_a_suspended_administrator_signed_is_refused_before_anything_is_written() {
    let at = workspace();
    let update = updated(&at, Update::Suspended);
    let Started { machine, port } = update.started(&at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let (published, publication) = update.publishing(port).ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(publication.contains("certificate revoked"), "{publication}");
    let again = starting(&update.before);
    let later = plain(
        &machine
            .try_waiting_for(Timeout::Answer.duration(), |said| {
                let said = plain(said);
                writes_said(&said) > 0 || said.matches(&again).count() > 1
            })
            .unwrap_or_else(|unheard| unheard.said),
    );
    assert_eq!(writes_said(&later), 0, "{}", tail(&later));
    assert_eq!(later.matches(&again).count(), 1, "{}", tail(&later));
}
