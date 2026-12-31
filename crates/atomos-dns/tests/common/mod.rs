// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};

use atomos_dns::message::{CLASS_IN, Data, Record};
use atomos_dns::name::Name;
use proptest::collection::vec;
use proptest::prelude::*;

/// `text` as a name, which it is.
pub(crate) fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

/// A record of `data` owned by `owner`, of class IN, kept a minute.
pub(crate) fn owned(owner: &str, data: Data) -> Record {
    Record {
        name: name(owner),
        class: CLASS_IN,
        ttl: 60,
        data,
    }
}

/// How `name` hashes.
pub(crate) fn hashed(name: &Name) -> u64 {
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}

/// The bytes `text` writes in hexadecimal, two digits a byte, white space
/// between them passed over.
pub(crate) fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII digits");
            u8::from_str_radix(pair, 16).expect("two hexadecimal digits")
        })
        .collect()
}

/// The public key of RFC 4034 section 2.3's DNSKEY of `example.com.` (flags
/// 256, protocol 3, algorithm 5): the section's base64, from
/// `AQPSKmynfzW4` to `aNvv4w==`, decoded by base64(1) -- atomos-dns has no
/// base64 of its own, nor a dev-dependency that has -- and written here in
/// hexadecimal.
pub(crate) fn rfc_4034_public_key() -> Vec<u8> {
    hex("\
        0103d22a6ca77f35b893206fd35e4c506d8378843709b97e041647e1bff43d8d\
        64c649af1e371973c9e891fce3df519a8c840a63ee42a6d2ebddbb97035d215a\
        a4e417b1fa45fa11a9741ea2098c1dfa5fb5feb332fd4bc8152089aef36ba644\
        cce2413b3b72be18cbef8da253f4e93d2103866d9234a2e28df529a67d5468db\
        efe3")
}

/// The signature of RFC 4034 section 3.3's RRSIG over the A set of
/// `host.example.com.`: the section's base64, from `oJB1W6WNGv+l` to
/// `Ap3o=`, decoded by base64(1) and written here in hexadecimal.
pub(crate) fn rfc_4034_signature() -> Vec<u8> {
    hex("\
        a090755ba58d1affa576f4375831b4310920e481218d18a9f164eb3d81afd3b8\
        75d3c75428631e0cf2a28d50875f70c329d7dbfafea807dc1fba1dc34c95d401\
        f23f334ce63bfcf3f1b5b44739e5f0eded18d6b33f040a911376d173d757a9f0\
        c1fa1798941bb0b36b2df9062790fa7f0166f2737eea907378341fb12dc0a77a")
}

/// The RDATA of RFC 4034 section 4.3's NSEC of `alfa.example.com.`, as
/// the section gives it octet by octet: the next name `host.example.com.`
/// and the bitmap of A, MX, RRSIG, NSEC and TYPE1234 in two windows.
pub(crate) fn rfc_4034_next_secure() -> Vec<u8> {
    let mut rdata = b"\x04host\x07example\x03com\x00".to_vec();
    rdata.extend_from_slice(&[0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03]);
    rdata.extend_from_slice(&[0x04, 0x1b]);
    rdata.extend_from_slice(&[0x00; 26]);
    rdata.push(0x20);
    rdata
}

/// The public key of the root zone's KSK-2017 (flags 257, protocol 3,
/// algorithm 8, tag 20326) as IANA publishes it, from `AwEAAaz/tAm8` to
/// `UTV74bU=`, decoded by base64(1) and written here in hexadecimal.
pub(crate) fn root_key_2017() -> Vec<u8> {
    hex("\
        03010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be432027390a4\
        ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98\
        bbcded25978272e1e3e079c5094d573f0e83c92f02b32d3513b1550b826929c8\
        0dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ecc5d232\
        c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3\
        778d6eebfba6bf9ea191be4ab0caea759e2f773a1f9029c73ecb8d5735b9321d\
        b085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c5466fb68\
        4cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451\
        357be1b5")
}

/// A label of any bytes: 1 to 63 of them, but few so that names stay
/// within 255 bytes.
pub(crate) fn label() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 1..=20)
}

/// A name of up to 8 such labels, at most 169 bytes on the wire; or of up
/// to 5 of a few labels, so that a message's names share suffixes for the
/// writer to compress, in two spellings of one label among them.
pub(crate) fn a_name() -> impl Strategy<Value = Name> {
    let few = prop::sample::select(vec![
        b"local".to_vec(),
        b"_tcp".to_vec(),
        b"_ipp".to_vec(),
        b"Laser".to_vec(),
        b"laser".to_vec(),
    ]);
    prop_oneof![vec(label(), 0..=8), vec(few, 0..=5),]
        .prop_map(|labels| Name::from_labels(labels).expect("within 255 bytes"))
}
