// SPDX-License-Identifier: Apache-2.0

//! The fixtures both test files read: the real lists, and the LOTL
//! verified against its pinned signers.

use atomos_trusted_list::list::{self, List, Unverified};

/// The fixtures' directory.
const LISTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lists");

/// The fixture `name`, its bytes.
pub(crate) fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{LISTS}/{name}.xml")).expect("the fixture")
}

/// The fixture `name`, its SHA-256 held to the one recorded.
pub(crate) fn pinned(name: &str, sha256: &str) -> Vec<u8> {
    let bytes = fixture(name);
    let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
    assert_eq!(digest, sha256, "{name} is the file recorded");
    bytes
}

/// The EU's list of the lists, sequence number 400, verified.
pub(crate) fn lotl() -> List {
    let bytes = pinned(
        "eu-lotl",
        "f515ce22fc3fda5710af4305c413ca92f0246cbd62545cd529df26d96e3cc8c6",
    );
    list::read(&bytes)
        .and_then(Unverified::verified_lotl)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}
