// SPDX-License-Identifier: Apache-2.0

//! An answer's body read by `atomos-https`'s one bounded read
//! (`atomos_https::Reading`, CONTRIBUTING.md §5d rule 38): whatever a server
//! sends, however its transfers fall, a body no longer than its bound is
//! read whole and one longer is refused as longer -- never more of it read
//! than the bound, and what was read its first bytes.

use std::io::Read as _;
use std::time::Duration;

use atomos_https::{Bound, Reading, Unread};

/// The body handed in transfers of at most `piece` bytes, as a connection
/// hands them.
struct Pieces<'bytes> {
    bytes: &'bytes [u8],
    piece: usize,
}

impl std::io::Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let length = self.piece.min(buffer.len()).min(self.bytes.len());
        buffer[..length].copy_from_slice(&self.bytes[..length]);
        self.bytes = &self.bytes[length..];
        Ok(length)
    }
}

/// One run: the first byte is the bound in bytes, the second how long each
/// transfer is (its low six bits, plus one), the rest the body.
fn exercise(data: &[u8]) {
    let [most, piece, body @ ..] = data else {
        return;
    };
    let most = u64::from(*most);
    let piece = usize::from(piece & 0x3f) + 1;
    let mut taken = Vec::new();
    let read = Reading::new(
        Pieces { bytes: body, piece },
        Bound::new(most, Duration::from_secs(1)),
    )
    .read_to_end(&mut taken);
    let length = u64::try_from(body.len()).unwrap_or(u64::MAX);
    if length <= most {
        assert_eq!(read.ok(), Some(body.len()), "a body within its bound");
        assert_eq!(taken, body);
    } else {
        let Err(error) = read else {
            panic!("{length} bytes read within a bound of {most}");
        };
        assert!(
            matches!(Unread::from(error), Unread::Oversized { most: said } if said == most),
            "a body past its bound"
        );
        assert_eq!(u64::try_from(taken.len()).ok(), Some(most));
        assert_eq!(taken, body[..taken.len()]);
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_bounded_body: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
