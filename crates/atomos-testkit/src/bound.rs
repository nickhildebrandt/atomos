// SPDX-License-Identifier: Apache-2.0

//! The one shape of a test of a fetcher's body bound (CONTRIBUTING.md §5d
//! rule 38, roadmap M3.239): the fetcher asked with an answer exactly as
//! long as the bound it states is read whole, and with one byte more is
//! refused, and said refused for its length -- a boundary pair, the bound
//! and the byte past it, which a fetcher wired to another bound fails on
//! one side or the other.
//!
//! Each fetcher's test hands [`holds`] what it alone knows: how to stand
//! up an answer of a length and ask it the fetcher's way, and how its
//! error says an answer was too long.
//!
//! Every fetcher's bound is held by it but those of six, each for its
//! reason:
//!
//! - `atomos scan`'s feed as it arrives (512 MiB), an eSCL page (2 GiB), a
//!   source of the lists of compromised passwords the CI's driver fetches
//!   (1 GiB) and a file of the bench's copy of Debian's archive (4 GiB):
//!   an answer that long, stood up twice in a test's memory and sent over
//!   TLS on the loopback, is more than a test of the suite may take; the
//!   one read the bound is handed to holds any bound by its own table and
//!   property (`atomos_http_agent::Reading`), and the driver's one fetch,
//!   `atomos_ci::fetch`, by this shape at a bound of its test's.
//! - `atomos-node`'s shipping: a receiver's answer longer than its bound is
//!   no failure, but judged by its status alone -- its pair, the bound and
//!   a byte past it, is a test of its own.
//! - `atomos-node`'s look at the cluster: it reads no body, only whether
//!   an answer came.

use std::error::Error;
use std::fmt::Debug;

/// What `fetched` makes of an answer `most` bytes long -- read, whatever
/// the fetcher made of it -- after asserting that an answer one byte
/// longer is refused, as `oversized` says of its error.
///
/// # Panics
///
/// Where the answer as long as the bound is refused, or the one a byte
/// longer is taken or refused for another reason: the test's failure,
/// said with the error whole.
pub fn holds<T: Debug, E: Error>(
    most: u64,
    mut fetched: impl FnMut(u64) -> Result<T, E>,
    oversized: impl Fn(&E) -> bool,
) -> T {
    let read = fetched(most).unwrap_or_else(|error| {
        panic!(
            "an answer of {most} bytes, its bound, is refused: {}",
            atomos_error::said(&error)
        )
    });
    let longer = most + 1;
    match fetched(longer) {
        Err(error) if oversized(&error) => read,
        Err(error) => panic!(
            "an answer of {longer} bytes is refused, but not for its length: {}",
            atomos_error::said(&error)
        ),
        Ok(taken) => panic!("an answer of {longer} bytes is taken: {taken:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::holds;

    /// The one error of the stand-in fetcher.
    #[derive(Debug, thiserror::Error)]
    enum Refused {
        #[error("too long")]
        Oversized,
        #[error("unread")]
        Other,
    }

    /// The shape's own boundaries (the bound, a byte past it): a fetcher
    /// whose bound is the one stated passes, one wired a byte short or a
    /// byte long fails, and so does one that refuses for another reason.
    #[test]
    fn a_bound_holds_where_its_length_is_read_and_a_byte_more_refused() {
        let bounded = |bound: u64| {
            move |length: u64| {
                if length <= bound {
                    Ok(length)
                } else {
                    Err(Refused::Oversized)
                }
            }
        };
        let oversized = |error: &Refused| matches!(error, Refused::Oversized);
        assert_eq!(holds(8, bounded(8), oversized), 8);
        for wrong in [7, 9] {
            let held = std::panic::catch_unwind(|| holds(8, bounded(wrong), oversized));
            assert!(held.is_err(), "a fetcher bounded at {wrong} passed");
        }
        let otherwise = std::panic::catch_unwind(|| {
            holds(
                8,
                |length| {
                    if length <= 8 {
                        Ok(length)
                    } else {
                        Err(Refused::Other)
                    }
                },
                oversized,
            )
        });
        assert!(otherwise.is_err(), "a refusal of another kind passed");
    }
}
