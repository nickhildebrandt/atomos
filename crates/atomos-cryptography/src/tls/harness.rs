// SPDX-License-Identifier: Apache-2.0

//! The fuzz targets' look at OpenSSL's error queue (archreview-r62 R62-1;
//! REQ-CRYPTO-276): whether a call of a TLS session that answered done left
//! an error on the thread's queue, which the next call of OpenSSL's that
//! reads the queue -- `SSL_get_error` -- would take for its own (the
//! fault archreview-r75 R75-1 found). Behind the feature `harness`, which
//! the crate's manifest names `fuzzing-only` and no build of the main
//! workspace turns on (C-CRYPTO-3, the `deps` stage's), the fuzz targets'
//! alone: the queue is the binding's, which no other crate may name
//! (C-CRYPTO-1), and what leaves here is a yes or no.

use atomos_openssl::error::ErrorStack;

/// Whether this thread's error queue of OpenSSL's is empty: read, and so
/// emptied, as a look at it must (`ERR_get_error_all`).
#[must_use]
pub fn queue_is_empty() -> bool {
    ErrorStack::get().is_empty()
}

#[cfg(test)]
mod tests {
    use super::queue_is_empty;
    use crate::tls::NtsServer;
    use crate::tls::nts::tests::chain;

    #[test]
    fn the_queue_is_empty_after_a_server_is_made_and_after_a_refusal() {
        let (_, presented, key) = chain();
        assert!(queue_is_empty());
        assert!(NtsServer::presenting(&presented, &key).is_ok());
        assert!(queue_is_empty(), "nothing left by a call answered done");
        assert!(NtsServer::presenting(b"not a certificate", &key).is_err());
        assert!(queue_is_empty(), "a refusal takes its errors with it");
    }
}
