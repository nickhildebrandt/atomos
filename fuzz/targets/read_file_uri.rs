// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-246, REQ-FORMAT-247, REQ-FORMAT-248. Technique: property. Oracle: relation, invariant.
//! A `file` URI as atomos reads it (decision 0366) -- a terminal's
//! working directory, a location a person types, a search result's
//! identifier: any text is read or refused at the byte that fails it,
//! never a panic -- a `%` for an escape, a `?` or `#` for a query or a
//! fragment, a zero byte or the `%` of its escape, the byte where `file:`
//! is not, the host after `file://`, the byte where a path is not
//! absolute -- and a path read is absolute, holds no zero byte, and
//! written again reads back as the same path.

use atomos_uri::file::{self, Error};

/// One run: the input read as a URI, and the path read written again.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let at = |offset: usize| text.as_bytes().get(offset).copied();
    match file::read(text) {
        Ok(uri) => {
            let bytes = std::os::unix::ffi::OsStrExt::as_bytes(uri.path.as_os_str());
            assert!(bytes.starts_with(b"/") && !bytes.contains(&0));
            let written = file::write(&uri.path).expect("a path read is absolute");
            let again = file::read(&written);
            assert_eq!(again.map(|read| read.path), Ok(uri.path));
        }
        Err(Error::Escape { offset } | Error::Slash { offset }) => {
            assert_eq!(at(offset), Some(b'%'));
        }
        Err(Error::Zero { offset }) => assert!(matches!(at(offset), Some(b'%' | 0))),
        Err(Error::Delimiter { offset }) => assert!(matches!(at(offset), Some(b'?' | b'#'))),
        Err(Error::Scheme { offset }) => {
            let differs =
                at(offset).is_none_or(|byte| !byte.eq_ignore_ascii_case(&b"file:"[offset.min(4)]));
            assert!(offset < 5 && differs);
        }
        Err(Error::Relative { offset }) => {
            assert!(offset <= text.len() && at(offset) != Some(b'/'));
        }
        Err(Error::Host { offset }) => assert_eq!(offset, "file://".len()),
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_file_uri: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
