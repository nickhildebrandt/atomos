// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-134, REQ-TIME-59. Technique: fuzz. Oracle: invariant.
//!
//! An NTS key exchange client's request as `atomos-time serve` reads it
//! (RFC 8915 section 4): a request read whole is one the test for a whole
//! message finds whole at its very end; the answer to it is one a client
//! reads, with every cookie, or -- of no protocol or no algorithm both
//! speak -- reads as agreeing none; and a refusal is one a client reads as the
//! refusal of its code.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_ntp::key_exchange;
    use atomos_ntp::server::key_exchange::{COOKIES, Request, complete, read};

    let whole = complete(data);
    match read(data) {
        Ok(request) => {
            assert_eq!(whole.ok(), Some(Some(data.len())), "{request:?}");
            let answer = request
                .answer(&vec![vec![0x5A; 104]; COOKIES])
                .expect("an answer of cookies this short is written");
            match request {
                Request::Ntpv4(algorithm) => {
                    let response = key_exchange::read(&answer).expect("an answer reads");
                    assert_eq!(response.algorithm, algorithm);
                    assert_eq!(response.cookies.len(), COOKIES);
                }
                Request::Unspoken => {
                    assert!(matches!(
                        key_exchange::read(&answer),
                        Err(key_exchange::Error::Protocol { .. })
                    ));
                }
                Request::NoCommonAlgorithm => {
                    assert!(matches!(
                        key_exchange::read(&answer),
                        Err(key_exchange::Error::Algorithm { found }) if found.is_empty()
                    ));
                }
            }
        }
        Err(error) => {
            let code = error.code();
            assert!(matches!(
                key_exchange::read(&error.written()),
                Err(key_exchange::Error::Refused { code: said }) if said == code
            ));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
