// SPDX-License-Identifier: Apache-2.0

//! The work the tests hand over, in an app's words.

use std::path::PathBuf;

use atomos_operations::work::{Conflict, Copy, Kind, Words, Work};

/// The words an app says a copy with.
pub(crate) fn words() -> Words {
    Words {
        title: "Copying to Pictures".to_owned(),
        interrupted: "Copying to Pictures was interrupted".to_owned(),
        resume: "Resume".to_owned(),
        discard: "Discard".to_owned(),
    }
}

/// A copy of `sources` into `destination`, as `conflict` says.
pub(crate) fn copy(sources: &[PathBuf], destination: PathBuf, conflict: Conflict) -> Work {
    Work {
        kind: Kind::Copy(Copy {
            sources: sources.to_vec(),
            destination,
            conflict,
        }),
        words: words(),
    }
}
