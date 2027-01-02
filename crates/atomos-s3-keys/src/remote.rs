// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The reader's signer: each claim asked of the holder at the other end of
//! a socket pair, as one record of the seam, and its verdict read from the
//! one record answered.

use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_s3::signature::seam::{Answer, LONGEST};
use atomos_s3::signature::{Claim, Signer, Unjudged, Verdict};
use atomos_signer::session::Records;

/// How long the reader waits for the holder's answer to one claim: five
/// seconds. The holder derives a scope's key and makes one signature for
/// each claim -- five HMAC-SHA-256s, microseconds -- and answers one reader,
/// claim after claim, so that a holder that has not answered in five
/// seconds is gone or stuck; the request is then refused as S3's
/// `InternalError`, and the reader asks nothing more of the pair.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// Every record of the seam is one the pair carries.
const _: () = assert!(LONGEST <= atomos_signer::protocol::LARGEST);

/// The reader's signer: its end of the socket pair whose other end the
/// holder serves ([`crate::hold`]).
#[derive(Debug)]
pub struct Remote {
    /// The pair's records, to the holder and back: no request of the
    /// signer's protocol is asked on it.
    records: Records,
}

impl Remote {
    /// The signer over `connection`, the reader's end of a connected
    /// `SOCK_SEQPACKET` pair.
    #[must_use]
    pub fn new(connection: OwnedFd) -> Self {
        Self {
            records: Records::within(connection, PATIENCE),
        }
    }
}

impl Signer for Remote {
    /// The claim's record sent, and the verdict the holder answered.
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        let answered = self
            .records
            .exchange(&claim.encoded())
            .map_err(Unjudged::Unasked)?;
        match Answer::read(&answered).map_err(Unjudged::Unread)? {
            Answer::Judged(verdict) => Ok(verdict),
            Answer::Refused(why) => Err(Unjudged::Refused(why)),
        }
    }
}
