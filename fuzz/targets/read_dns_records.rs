// SPDX-License-Identifier: Apache-2.0

//! The records of EDNS and DNSSEC as atomos-dns reads them (CONTRIBUTING
//! section 7: every parser boundary; decision 0271): the bytes as an OPT's
//! data -- its attributes, each a code and a value after its length, and
//! the Extended DNS Errors among them (RFC 6891 section 6.1.2, RFC 8914 section 2) --
//! and as a DNSKEY's, an RRSIG's and an NSEC's data (RFC 4034 sections 2,
//! 3 and 4): a key's four fixed bytes, a signature's eighteen and its
//! signer never compressed, a proof's next name never compressed and its
//! type bitmap's windows each in order, one to 32 octets and never ending
//! in a zero octet. Each reading ends in a value or an error; what reads
//! writes back to the same bytes, and an Extended DNS Error read writes
//! back as its attribute.
//!
//! Checksums: none.

use atomos_dns::dnssec::{Key, NextSecure, RecordSignature};
use atomos_dns::edns::{EXTENDED_ERROR, Edns, Explanation};
use atomos_dns::message::{Data, Record, TYPE_OPT};
use atomos_dns::name::Name;

/// The bytes as an OPT's data: what reads is the record it was read from,
/// written again, and each Extended DNS Error its attribute.
fn as_options(data: &[u8]) {
    // A payload of 1232 and the TTL of extended code 1, version 0 and DO:
    // fields the record writes back as they were, its Z bits clear.
    let record = Record {
        name: Name::root(),
        class: 1232,
        ttl: 0x0100_8000,
        data: Data::Other {
            kind: TYPE_OPT,
            data: data.to_vec(),
        },
    };
    let Ok(read) = Edns::read(&record) else {
        return;
    };
    assert_eq!(
        read.record(),
        Ok(record),
        "an OPT read writes back as itself"
    );
    if let Ok(errors) = read.explanations() {
        let written: Vec<_> = errors.iter().map(Explanation::attribute).collect();
        let attributes: Vec<_> = read
            .attributes
            .into_iter()
            .filter(|attribute| attribute.code == EXTENDED_ERROR)
            .collect();
        assert_eq!(
            written, attributes,
            "an Extended DNS Error is its attribute"
        );
    }
}

/// One run: the bytes as the data of each record type.
fn exercise(data: &[u8]) {
    as_options(data);
    if let Ok(key) = Key::read(data) {
        assert_eq!(key.rdata(), data, "a key read writes back as itself");
        let _ = key.tag();
    }
    if let Ok(signature) = RecordSignature::read(data) {
        assert_eq!(
            signature.rdata(),
            data,
            "a signature read writes back as itself"
        );
    }
    if let Ok(proof) = NextSecure::read(data) {
        assert!(
            proof.kinds.windows(2).all(|pair| pair[0] < pair[1]),
            "a proof's types ascend, each once"
        );
        assert_eq!(proof.rdata(), data, "a proof read writes back as itself");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
