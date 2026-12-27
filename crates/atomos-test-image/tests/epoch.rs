// SPDX-License-Identifier: Apache-2.0

//! What names a kept test image: the epoch of the code that fits it,
//! derived by this crate's build script from the source (§13, decision
//! 0159), and nothing a person raises by hand.
//!
//! Oracles: the generated file, which says what went into the epoch, and
//! the engine's one naming of a kept test image, asked with that epoch and
//! with another.

/// The generated file: the epoch with what went into it.
const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/epoch.rs"));

/// What the generated file says went into the epoch under `part`:
/// `modules` or `crates`.
fn made_of(part: &str) -> Vec<&'static str> {
    let prefix = format!("// TESTED {part}: ");
    GENERATED
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no {part} of TESTED in:\n{GENERATED}"))
        .split(", ")
        .filter(|name| !name.is_empty())
        .collect()
}

/// The epoch itself, as the generated file writes it: thirty-two bytes
/// in hexadecimal (`atomos_epoch::literal`).
fn epoch() -> [u8; 32] {
    let literal = GENERATED
        .lines()
        .find_map(|line| line.strip_prefix("pub(crate) const TESTED: [u8; 32] = ["))
        .and_then(|rest| rest.strip_suffix("];"))
        .unwrap_or_else(|| panic!("no TESTED in:\n{GENERATED}"));
    let bytes: Vec<u8> = literal
        .split(", ")
        .map(|byte| {
            u8::from_str_radix(byte.strip_prefix("0x").expect("hexadecimal"), 16)
                .expect("hexadecimal")
        })
        .collect();
    bytes.try_into().expect("thirty-two bytes")
}

/// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: specification.
///
/// §13: the fitting and its layer, this crate's shared root, and every
/// crate the fitting reaches -- the engine's delivery that lays a test
/// image out among them -- go into the epoch a kept test image is named
/// by, so that a change to any of them is a test image made again.
#[test]
fn the_epoch_of_a_kept_test_image_is_made_of_the_fitting_and_all_it_reaches() {
    let modules = made_of("modules");
    for module in ["fitting", "layer"] {
        assert!(modules.contains(&module), "{module}: {modules:?}");
    }
    let crates = made_of("crates");
    for name in [
        "atomos-engine",
        "atomos-image",
        "atomos-image-names",
        "atomos-config",
        "atomos-test-world",
    ] {
        assert!(crates.contains(&name), "{name}: {crates:?}");
    }
}

/// Verifies: REQ-TESTIMAGE-3. Technique: partition. Oracle: relation.
///
/// A kept test image is named by this crate's epoch: the name
/// `atomos test` keeps one under is the engine's naming with this epoch,
/// and another epoch -- other fitting code -- names another image, so that
/// what the old code fitted is never served for the new.
#[test]
fn a_test_image_kept_by_other_fitting_code_is_never_the_one_reached() {
    let (shipped, testd) = (b"an image".as_slice(), b"a daemon".as_slice());
    let mut other = epoch();
    other[0] ^= 1;
    // With a stand-in for atomos Setup or without, handed the run's
    // certificates or none, and another run's (roadmap M8.51), holding its
    // copies to a record of their sources or to none (roadmap M3.227): each
    // its own name.
    let mut names = std::collections::BTreeSet::new();
    for setup in [None, Some(&b"the stand-in"[..])] {
        for signers in [None, Some("the run's certificates"), Some("another run's")] {
            for sources in [None, Some("a record")] {
                let kept = atomos_test_image::kept_as(shipped, testd, (setup, signers), sources);
                assert_eq!(
                    kept,
                    atomos_engine::store::test_image_name(
                        &epoch(),
                        shipped,
                        testd,
                        (setup, signers),
                        sources
                    )
                );
                assert_ne!(
                    kept,
                    atomos_engine::store::test_image_name(
                        &other,
                        shipped,
                        testd,
                        (setup, signers),
                        sources
                    )
                );
                assert!(names.insert(kept), "{setup:?} {signers:?} {sources:?}");
            }
        }
    }
}
