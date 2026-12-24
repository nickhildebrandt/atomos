// SPDX-License-Identifier: Apache-2.0

//! A CycloneDX document as atomos reads every one (decision 0281, §7:
//! every parser boundary): its JSON, bounded; attributed to atomos -- its
//! own namespace of properties read -- and to a third party, that
//! namespace stripped and every reference held to the document; each
//! component's package URL, ancestors and statements; what a vulnerability
//! affects by a BOM-Link; and the source packages a scan matches in an
//! image's bill. A bill is handed over by whoever built the image, and a
//! document by a supplier or a tool: the reading ends in a document or in a
//! message, never in a panic.
//!
//! Checksums: none.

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
        let _ = atomos_security_documents::purl::read(text);
        if let Ok(link) = text.parse::<cyclonedx::Link>() {
            assert_eq!(link.to_string(), text, "a link reads back as written");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
