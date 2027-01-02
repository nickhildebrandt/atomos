// SPDX-License-Identifier: Apache-2.0

//! An OpenRaster project file, read by `atomos-openraster` from a file a
//! person opens -- a message's, a web page's, a USB stick's (§7: every
//! parser boundary): the ZIP container, its `mimetype`, its layer stack,
//! every name it refers to and every picture's framing. The reading ends
//! in a project or a refusal, never in a panic; a project read is one the
//! writer writes -- or one whose documents, written, outgrow what a reader
//! opens, which the writer refuses by design (decision 0248) -- and written
//! it reads back the same.
//!
//! Checksums: the CRC32 of each ZIP entry's data, held before `stack.xml`
//! and the layers are read, and the CRC32 of each layer's PNG chunks.

use atomos_openraster::{Error, limits::Limits};

/// What a reading may hold: what a run can afford beside the fuzzer's own,
/// so that the budget refuses an input before the process's memory does.
const LIMITS: Limits = Limits::new(256 << 20);

/// One run: the bytes read, and a project read written and read again.
fn exercise(data: &[u8]) {
    let Ok(loaded) = atomos_openraster::read(data, &LIMITS) else {
        return;
    };
    let written = match atomos_openraster::write(&loaded.project, &LIMITS) {
        Ok(written) => written,
        // Its text escaped as XML escapes it -- an apostrophe six bytes
        // where it was one -- a document grows past what the reader opens;
        // and every entry stored, the file a project read near the budget
        // is written as, or what its archive says it holds, may pass it.
        Err(Error::Unreadable(cause))
            if matches!(
                *cause,
                Error::Document { .. }
                    | Error::Documents { .. }
                    | Error::Large(_)
                    | Error::Memory { .. }
                    | Error::Archive(
                        atomos_archive_read::zip::Error::Expanded { .. }
                            | atomos_archive_read::zip::Error::Large { .. }
                    )
            ) =>
        {
            return;
        }
        Err(error) => panic!("a project read is written: {}", atomos_error::said(&error)),
    };
    let again = atomos_openraster::read(&written, &LIMITS).unwrap_or_else(|error| {
        panic!("a project written is read: {}", atomos_error::said(&error))
    });
    assert_eq!(
        again.project, loaded.project,
        "a project written back reads the same"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
