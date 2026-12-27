// SPDX-License-Identifier: Apache-2.0

//! An OpenVEX document as atomos reads every one (decision 0281, §7: every
//! parser boundary): its JSON, bounded; read as a third party's, whoever
//! it says wrote it; each statement's status and justification in CISA's
//! words, each product's and subcomponent's package URL, read within its
//! bounds of segments and qualifiers, and SHA-256. A
//! document is handed over by a supplier or a tool: the reading ends in a
//! document or in a message, never in a panic. And as a document attached
//! to a subject is read (roadmap M4.105): told apart by its content, and
//! read as its format's one reader reads it, CycloneDX's or OpenVEX's.

use atomos_security_documents::evidence::Writer;
use atomos_security_documents::{attachment, cyclonedx, openvex};

/// One run: the document, read, and what each of its statements names;
/// and the same bytes read as a subject's document.
fn exercise(data: &[u8]) {
    attached(data);
    let Ok(document) = openvex::read(data) else {
        return;
    };
    assert_eq!(document.origin.writer, Writer::ThirdParty);
    assert!(!document.statements.is_empty(), "a statement at least");
    for statement in &document.statements {
        assert!(!statement.products.is_empty(), "a product at least");
        let _ = statement.statement.status.word();
        let _ = statement
            .statement
            .justification
            .map(|justification| justification.word());
        for product in &statement.products {
            for identity in std::iter::once(&product.identity).chain(&product.subcomponents) {
                assert!(
                    identity.id.is_some()
                        || identity.purl.is_some()
                        || identity.cpe22.is_some()
                        || identity.cpe23.is_some(),
                    "named by something"
                );
                if let Some(purl) = &identity.purl {
                    assert!(
                        purl.namespace.len() <= atomos_security_documents::purl::SEGMENTS
                            && purl.qualifiers.len() <= atomos_security_documents::purl::QUALIFIERS,
                        "a package URL is read within its bounds"
                    );
                }
                if let Some(written) = identity
                    .hashes
                    .iter()
                    .find(|hash| hash.algorithm == openvex::Algorithm::Sha256)
                {
                    let digest = identity.sha256().expect("a SHA-256 read is a digest");
                    assert_eq!(digest.to_string(), written.content.to_ascii_lowercase());
                }
            }
        }
    }
}

/// `data` read as a document attached to a subject: what it is read as is
/// what its format's own reader reads of it, as a third party's.
fn attached(data: &[u8]) {
    match attachment::read(data) {
        Ok(attachment::Document::OpenVex(document)) => assert_eq!(
            openvex::read(data).ok().as_ref(),
            Some(&*document),
            "an attached document read otherwise than by OpenVEX's reader"
        ),
        Ok(attachment::Document::CycloneDx(document)) => assert_eq!(
            cyclonedx::read(data)
                .and_then(|read| read.attributed(Writer::ThirdParty))
                .ok()
                .as_ref(),
            Some(&*document),
            "an attached document read otherwise than by CycloneDX's reader"
        ),
        Err(_) => {}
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
        eprintln!("read_openvex_document: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
