// SPDX-License-Identifier: Apache-2.0

//! The revocation source the TLS targets' clients and servers judge by
//! (decision 0415 item 5), so that the check runs in every handshake the
//! input drives: each chain OpenSSL found valid is described by it -- its
//! certificates' hashes, the leaf's serial and the timestamps it embeds,
//! read by OpenSSL from whatever the input presented -- and asked of this
//! source, which answers it not known, as for want of a list, so that the
//! handshake goes on to what the input drives next. Its refusal is held by
//! atomos-cryptography's own tests; a source that refused here would end
//! every recorded handshake of the corpus at the certificate.

use std::sync::Arc;
use std::time::SystemTime;

use atomos_cryptography::tls::revocation::{
    Checked, Description, Digest, Judgement, Reason, Revocation, Verdict,
};

/// Every chain and key not known, for want of a list.
#[derive(Debug)]
struct Unlisted;

impl Revocation for Unlisted {
    fn judge(&self, _: &Description, now: SystemTime) -> Judgement {
        self.standing_of(&[0; 32], now)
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

/// The source the targets' ends are made with.
#[must_use]
pub fn checked() -> Checked {
    Checked::By(Arc::new(Unlisted))
}
