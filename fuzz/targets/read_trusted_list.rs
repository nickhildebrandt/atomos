// SPDX-License-Identifier: Apache-2.0

//! A trusted list of ETSI TS 119 612 as the image build reads it (decision
//! 0321): its XML within the list's bounds, its scheme, its pointers, its
//! providers and services with their status histories and qualifications,
//! and its enveloped XAdES signature's structure held to the profile and
//! verified -- against the signers the Official Journal publishes, and
//! against the one the input itself carries, so that its digests and its
//! value are judged as well.
//! The reading ends in a list or a refusal, never in a panic; a list
//! believed is one signed by a pinned signer, and its services' periods are
//! in the order of their instants.

use atomos_trusted_list::list;
use atomos_trusted_list::signature::{self, Signers};
use atomos_xml::document::Document;

/// The SHA-256 of the first certificate `document`'s `ds:KeyInfo` carries:
/// the signer an attacker can name, a trusted signer's certificate being
/// public.
fn carried(document: &Document) -> Option<[u8; 32]> {
    let certificate = document.root.find(&|node| {
        node.name == "X509Certificate" && document.uri_of(node.namespace) == signature::DSIG
    })?;
    let packed: String = certificate.text().split_whitespace().collect();
    let der = atomos_cryptography::base64::decode(&packed).ok()?;
    Some(atomos_cryptography::digest::sha256(&der))
}

/// One run: the bytes read, the signature's structure held to the profile
/// whatever the list's type -- trusting no signer, and trusting the one it
/// carries, so that the digests and the signature value are judged too --
/// and a list believed held to its signers.
fn exercise(data: &[u8]) {
    if let Ok(document) = atomos_xml::document::read(data, &list::BOUNDS) {
        // No signer is trusted: the profile is read as far as the signer.
        let none = Signers(Vec::new());
        assert!(
            signature::verified(&document, &none).is_err(),
            "no list is believed from no signer"
        );
        if let Some(signer) = carried(&document)
            && let Ok(verified) = signature::verified(&document, &Signers(vec![signer]))
        {
            assert_eq!(
                atomos_cryptography::digest::sha256(verified.signer.der()),
                signer,
                "a signature believed is the trusted signer's"
            );
        }
    }
    let Ok(unverified) = list::read(data) else {
        return;
    };
    let Ok(verified) = unverified.verified_lotl() else {
        return;
    };
    let signer = atomos_cryptography::digest::sha256(verified.signature.signer.der());
    assert!(
        list::lotl_signers().0.contains(&signer),
        "a list believed is signed by a pinned signer"
    );
    for service in verified
        .territory
        .providers
        .iter()
        .flat_map(|provider| &provider.services)
    {
        assert!(
            service
                .periods
                .windows(2)
                .all(|pair| pair[0].since < pair[1].since)
        );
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
        eprintln!("read_trusted_list: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
