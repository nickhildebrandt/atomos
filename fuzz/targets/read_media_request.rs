// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PERIPHERAL-138. Technique: fuzz, property. Oracle: invariant.
//! A record on the media service's mounter's socket, as the mounter --
//! root, `CAP_SYS_ADMIN` -- reads it (`atomos_media_interface::protocol`),
//! and an answer as the service reads it, the first byte choosing
//! (CONTRIBUTING.md 7: every parser boundary). What is checked: each reads
//! or refuses, never panics; what reads is written again as the very bytes
//! read; every text read is within its bound, UTF-8 and holds no NUL.
//!
//! Checksums: none.

use atomos_media_interface::protocol::{Answer, LONGEST, LONGEST_PLACE, Request};

/// One run.
fn exercise(data: &[u8]) {
    let Some((&choice, record)) = data.split_first() else {
        return;
    };
    if choice % 2 == 0 {
        let Ok(request) = Request::read(record) else {
            return;
        };
        assert_eq!(request.encoded(), record, "written again otherwise");
        match &request {
            Request::Mount { device, person, .. } => {
                assert!(device.len() <= LONGEST && person.len() <= LONGEST);
                assert!(!device.contains('\0') && !person.contains('\0'));
            }
            Request::Unmount { place, .. } => {
                assert!(place.len() <= LONGEST_PLACE && !place.contains('\0'));
            }
            Request::PowerOff { disk } => {
                assert!(disk.len() <= LONGEST && !disk.contains('\0'));
            }
        }
    } else {
        let Ok(answer) = Answer::read(record) else {
            return;
        };
        assert_eq!(answer.encoded(), record, "written again otherwise");
        if let Answer::Mounted(text) | Answer::Refused(text) = &answer {
            assert!(text.len() <= LONGEST_PLACE && !text.contains('\0'));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
