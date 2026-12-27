// SPDX-License-Identifier: Apache-2.0

//! A CycloneDX document as atomos reads every one (decision 0281, §7:
//! every parser boundary): its JSON, bounded; attributed to atomos -- its
//! own namespace of properties read -- and to a third party, that
//! namespace stripped and every reference held to the document; each
//! component's package URL, read within its bounds of segments and
//! qualifiers, ancestors and statements; what a vulnerability
//! affects by a BOM-Link; and the source packages a scan matches in an
//! image's bill. A bill is handed over by whoever built the image, and a
//! document by a supplier or a tool: the reading ends in a document or in a
//! message, never in a panic.

use atomos_security_documents::cyclonedx;
use atomos_security_documents::evidence::Writer;

/// One run: the document, read and attributed both ways; the source
/// packages a bill of atomos's holds; and the bytes as one package URL and
/// one BOM-Link.
fn exercise(data: &[u8]) {
    for writer in [Writer::Atomos, Writer::ThirdParty] {
        if let Ok(read) = cyclonedx::read(data)
            && let Ok(document) = read.attributed(writer)
        {
            assert_eq!(document.origin.writer, writer);
            let _ = atomos_scan::matching::subjects(&document);
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(purl) = atomos_security_documents::purl::read(text) {
            assert!(
                purl.namespace.len() <= atomos_security_documents::purl::SEGMENTS
                    && purl.qualifiers.len() <= atomos_security_documents::purl::QUALIFIERS,
                "a package URL is read within its bounds"
            );
        }
        if let Ok(link) = text.parse::<cyclonedx::Link>() {
            assert_eq!(link.to_string(), text, "a link reads back as written");
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_cyclonedx_document: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
