// SPDX-License-Identifier: Apache-2.0

//! The settings file: written by the installer on the target machine, read at
//! every boot and by the tools that check it (§7: every parser boundary).
//!
//! The oracle is the round trip through the writer: whatever the reader takes
//! is written by `Settings::written` as a file the reader takes again as the
//! same settings, and that file written once more is the same bytes -- the
//! writer is idempotent over everything the reader accepts (R19-12).
//!
//! Checksums: none.

use atomos_settings::Settings;

/// One run: read the file; where it reads, write it and read it again.
fn exercise(data: &[u8]) {
    let Ok(written) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(read) = Settings::read(written) else {
        return;
    };
    let again = read.written();
    match Settings::read(&again) {
        Ok(reread) => {
            assert_eq!(reread, read, "read back otherwise:\n{again}");
            assert_eq!(reread.written(), again, "written otherwise the second time");
        }
        Err(error) => panic!("the writer's own file is refused: {error}\n{again}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
