// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SIGN-195. Technique: property. Oracle: invariant.
//!
//! A CMS `SignedData` as atomos-cryptography reads one (§7: every parser
//! boundary; decision 0368): bytes from outside, as a PDF's signature will
//! be once the PDF verifier reads them through it -- nothing else hands the
//! reader bytes yet; `atomos install` holds an Authenticode signature to
//! the bytes its own writer makes, and reads none. The reading ends in a
//! `SignedData` or a refusal at a byte inside the input, never in a panic;
//! what reads is asked everything a verifier asks of it, and each signer is
//! verified with the key of the certificate it carries -- a fuzz input's
//! own, trusted here only to drive the verifier -- which ends in a verdict,
//! never in a panic.

use atomos_cryptography::cms;

/// One run: the bytes as what was handed over.
fn exercise(data: &[u8]) {
    match cms::read(data) {
        Err(refused) => assert!(
            refused.at <= data.len(),
            "a refusal stands at a byte of the input: {refused}"
        ),
        Ok(signed) => {
            let _ = signed.content_type();
            let carried = signed.content().map(<[u8]>::to_vec);
            assert!(
                signed
                    .certificates()
                    .all(|certificate| !certificate.is_empty())
            );
            assert!(!signed.signers().is_empty(), "a SignedData has a signer");
            for (index, info) in signed.signers().iter().enumerate() {
                let _ = (info.identifier(), info.digest(), info.signature());
                assert!(
                    info.algorithm().digests().contains(&info.digest()),
                    "a signer's digest is one its algorithm is made with"
                );
                let detached = carried.is_none().then_some(&b"content"[..]);
                if let Some(key) = signed
                    .certificate(info)
                    .and_then(|certificate| certificate.public_key().ok())
                {
                    let _ = signed.verify(index, detached, cms::Verifying::Key(&key));
                }
            }
        }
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
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_cms: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
