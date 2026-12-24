// SPDX-License-Identifier: Apache-2.0

//! The service's notification as its bytes: the call it sends the
//! notification server for work that waits for the person, held to the
//! vector the server's own tests take as the call they show
//! (`atomos-operations-interface`, CONTRIBUTING §5d rule 4).

use std::num::NonZeroU32;
use std::path::PathBuf;

use atomos_operations::journal::Owner;
use atomos_operations::service::notification;
use atomos_operations::work::{Conflict, Copy, Kind, Words, Work};
use atomos_operations_interface::NOTIFICATION;

/// Verifies: REQ-OPS-15. Technique: example, the work the vector's
/// documentation describes. Oracle: the recorded vector, which the
/// notification server's tests show and invoke.
#[test]
fn the_notification_of_work_that_waits_for_the_person_is_the_recorded_call_byte_for_byte() {
    let work = Work {
        kind: Kind::Copy(Copy {
            sources: vec![PathBuf::from("/home/ada/src/album")],
            destination: PathBuf::from("/home/ada/Pictures"),
            conflict: Conflict::Refuse,
        }),
        words: Words {
            title: "Copying to Pictures".to_owned(),
            interrupted: "Copying to Pictures was interrupted".to_owned(),
            resume: "Resume".to_owned(),
            discard: "Discard".to_owned(),
        },
    };
    let owner = Owner::App("de.ts13.atomos.Files".to_owned());
    let sent = notification("00000000000000ab", &owner, &work)
        .expect("a notification")
        .encode(NonZeroU32::MIN)
        .expect("encoded");
    // Compared as a byte string's text, which says where they differ.
    assert_eq!(
        sent.escape_ascii().to_string(),
        NOTIFICATION.escape_ascii().to_string()
    );
}
