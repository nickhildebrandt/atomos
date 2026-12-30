// SPDX-License-Identifier: Apache-2.0

//! The revocation source the checks over the world's servers hand their
//! client: they ask what a server agrees, not whether its certificate is
//! revoked.

use std::time::SystemTime;

use atomos_cryptography::tls::revocation::{
    Description, Digest, Judgement, Reason, Revocation, Verdict,
};

/// A source that holds no list and answers every chain not known.
pub(crate) struct NoList;

impl Revocation for NoList {
    fn judge(&self, _: &Description, _: SystemTime) -> Judgement {
        self.standing_of(&[0; 32], SystemTime::now())
    }

    fn standing_of(&self, _: &Digest, _: SystemTime) -> Judgement {
        Judgement {
            verdict: Verdict::Unknown {
                reason: Reason::NoList,
            },
            late: None,
        }
    }
}
