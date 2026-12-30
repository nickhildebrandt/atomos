// SPDX-License-Identifier: Apache-2.0

//! The engine held to the specifications' own vectors, the oracle of
//! RFC 9162's trees and proofs: transparency-dev/merkle's probes of every
//! inclusion and consistency proof, the honest and each way of forging one
//! (`tests/fixtures/rfc9162/probes`), and RFC 6962's reference tree of
//! eight leaves, whose every root a log of this crate must reach.

mod common;

use atomos_ledger::hash::{self, Hash};
use atomos_ledger::log::Log;
use atomos_ledger::proof::{verify_consistency, verify_inclusion};
use atomos_ledger::store::Directory;

/// One probe, as `make-fixtures.py` writes it.
struct Probe<'a> {
    kind: &'a str,
    first: u64,
    second: u64,
    hashes: [Option<Vec<u8>>; 2],
    proof: Vec<Vec<u8>>,
    holds: bool,
    description: String,
}

fn bytes(field: &str) -> Option<Vec<u8>> {
    (field != "-").then(|| atomos_hexadecimal::decode::<Vec<u8>>(field).expect("hexadecimal"))
}

fn probes(text: &str) -> Vec<Probe<'_>> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.splitn(8, ' ').collect();
            Probe {
                kind: fields[0],
                first: fields[1].parse().expect("a number"),
                second: fields[2].parse().expect("a number"),
                hashes: [bytes(fields[3]), bytes(fields[4])],
                proof: if fields[5] == "-" {
                    Vec::new()
                } else {
                    fields[5]
                        .split(',')
                        .map(|hash| match hash {
                            "~" => Vec::new(),
                            hash => {
                                atomos_hexadecimal::decode::<Vec<u8>>(hash).expect("hexadecimal")
                            }
                        })
                        .collect()
                },
                holds: fields[6] == "ok",
                description: fields[7].to_owned(),
            }
        })
        .collect()
}

/// `bytes` as a hash. A root or a proof's hash of another length than
/// SHA-256's -- a probe's placeholder ("don't care 1") or a hash with
/// garbage before or after it -- is taken as the SHA-256 of its bytes:
/// fields equal stay equal, and none becomes the hash a proof leads to, so
/// each probe asks the typed API what it asks transparency-dev/merkle's
/// untyped one.
fn hash_of(bytes: Option<&Vec<u8>>) -> Hash {
    let bytes = bytes.map_or(&[][..], Vec::as_slice);
    Hash::try_from(bytes).unwrap_or_else(|_| atomos_cryptography::digest::content(bytes))
}

#[test]
fn every_probe_of_transparency_dev_s_holds_where_it_should_and_fails_where_forged() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rfc9162/probes"),
    )
    .expect("the probes");
    let probes = probes(&text);
    assert_eq!(probes.len(), 196, "every probe of the fixture");
    let mut wrong = Vec::new();
    let (mut held, mut refused) = (0, 0);
    for probe in &probes {
        let proof: Vec<Hash> = probe.proof.iter().map(|hash| hash_of(Some(hash))).collect();
        let (one, two) = (
            hash_of(probe.hashes[0].as_ref()),
            hash_of(probe.hashes[1].as_ref()),
        );
        let verdict = match probe.kind {
            // A leaf's hash of another length is refused before any proof
            // is checked, as transparency-dev/merkle refuses it.
            "inclusion" => {
                probe.hashes[1]
                    .as_ref()
                    .is_some_and(|leaf| leaf.len() == 32)
                    && verify_inclusion(probe.first, probe.second, &two, &proof, &one).is_ok()
            }
            "consistency" => {
                verify_consistency(probe.first, probe.second, &one, &two, &proof).is_ok()
            }
            kind => panic!("a probe of no kind: {kind}"),
        };
        if verdict == probe.holds {
            if verdict {
                held += 1;
            } else {
                refused += 1;
            }
        } else {
            wrong.push(format!("{} {}: {}", probe.kind, probe.description, verdict));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!((held, refused), (12, 184));
}

/// RFC 6962's reference leaves and the root of each tree they make, as
/// transparency-dev/merkle's testonly/constants.go holds them; RFC 9162 hashes them alike.
const LEAVES: [&str; 8] = [
    "",
    "00",
    "10",
    "2021",
    "3031",
    "40414243",
    "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
];

const ROOTS: [&str; 9] = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

#[test]
fn a_log_of_rfc_6962_s_reference_leaves_reaches_every_reference_root() {
    let directory = tempfile::tempdir().expect("a directory");
    let store = Directory::open(&directory.path().join("log")).expect("a store");
    let mut log = Log::open(store, common::signer(), common::ORIGIN).expect("a log");
    assert_eq!(
        atomos_hexadecimal::encode(log.reader().checkpoint().root),
        ROOTS[0]
    );
    assert_eq!(log.reader().checkpoint().root, hash::EMPTY);
    let leaves: Vec<Vec<u8>> = LEAVES
        .iter()
        .map(|leaf| atomos_hexadecimal::decode::<Vec<u8>>(leaf).expect("hexadecimal"))
        .collect();
    // One leaf an append, then the roots of every size read back.
    for (size, leaf) in leaves.iter().enumerate() {
        let head = log.append(&[leaf], None).expect("appended");
        assert_eq!(
            atomos_hexadecimal::encode(head.root),
            ROOTS[size + 1],
            "{size}"
        );
    }
    for (size, root) in ROOTS.iter().enumerate() {
        let size = u64::try_from(size).expect("small");
        assert_eq!(
            atomos_hexadecimal::encode(log.reader().root(size).expect("a root")),
            *root
        );
    }
    // The same leaves in one append reach the same root.
    let directory = tempfile::tempdir().expect("a directory");
    let store = Directory::open(&directory.path().join("log")).expect("a store");
    let mut log = Log::open(store, common::signer(), common::ORIGIN).expect("a log");
    let borrowed: Vec<&[u8]> = leaves.iter().map(Vec::as_slice).collect();
    assert_eq!(
        atomos_hexadecimal::encode(log.append(&borrowed, None).expect("appended").root),
        ROOTS[8]
    );
}
