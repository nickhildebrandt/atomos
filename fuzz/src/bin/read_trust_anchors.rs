// SPDX-License-Identifier: Apache-2.0

//! The trust anchors of signatures as an image ships them and the
//! validator reads them at run time (decision 0321): the header, the list
//! of the lists' issue, the territories, providers and services, their
//! certificates, periods and qualifications, the territories missing, and
//! the organisation's certificates. Reading
//! ends in anchors or a refusal, never in a panic, and anchors read are
//! written as a file that reads as the same anchors. The input is the
//! image's file, as a disk holds it.
//!
//! Checksums: none.

use atomos_trusted_list::anchors::Anchors;

/// One run: the text read, and anchors read written and read again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(anchors) = Anchors::read(text) else {
        return;
    };
    assert_eq!(
        Anchors::read(&anchors.written()),
        Ok(anchors),
        "anchors written read as themselves"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
