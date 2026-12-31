// SPDX-License-Identifier: Apache-2.0

//! A version of a machine of [`super`]'s published unlike as it was built:
//! spoiled past its parity ([`super::Update::Spoiled`]), or signed by
//! another project's db key and published as the project's
//! ([`super::Update::Foreign`]), what the machine admits not and never
//! writes (roadmap M8.51).

use std::path::Path;

use super::held_by_its_record;

/// The version published from `image` spoiled past its parity, its record
/// holding the spoiled system: what an administrator publishes and never
/// starts ([`super::Update::Spoiled`]).
pub(crate) fn spoiled_past_its_parity(image: &Path) {
    let system_at = image.with_extension("root.raw");
    let mut system = std::fs::read(&system_at).expect("the system");
    for byte in &mut system {
        *byte ^= 0xff;
    }
    std::fs::write(&system_at, &system).expect("the system spoiled");
    held_by_its_record(image, "root", &system);
}

/// The version `tested`, published at `image` from the project in `second`,
/// signed again by another project's db key ([`signed_again_by_another`]),
/// its record holding that one.
pub(super) fn published_foreign(image: &Path, tested: &[u8], second: &Path) {
    let foreign = signed_again_by_another(tested);
    std::fs::write(image, &foreign).expect("the UKI signed by another project");
    held_by_its_record(image, "uki", &foreign);
    // `atomos publish` holds a UKI and its boot loader to the db
    // certificates of the project's keys -- `atomos.project.keys/`, where
    // the db key lies once (roadmap M8.52) -- and pushes none another key
    // signed: here they name the other project's beside the project's
    // own, as a publisher that did not check would push it -- the
    // machine's own judgement is what is held.
    let certificates = second
        .join("atomos.project.keys")
        .join("secure-boot-db.crt");
    let own = std::fs::read_to_string(&certificates).expect("the project's certificate");
    std::fs::write(
        &certificates,
        own + &atomos_testkit_machines::secure_boot::ANOTHER.pem(),
    )
    .expect("the other project's certificate beside it");
}

/// `signed`, a UKI signed as atomos signs one -- its `SignedData` the
/// certificate table at its end, which its data directory's fifth entry
/// names (PE format, "The Attribute Certificate Table") -- signed instead by
/// another project's db key: its signature taken away as it was put there,
/// and the image signed again.
fn signed_again_by_another(signed: &[u8]) -> Vec<u8> {
    let word = |at: usize| {
        let bytes: [u8; 4] = signed[at..at + 4].try_into().expect("four bytes");
        usize::try_from(u32::from_le_bytes(bytes)).expect("in range")
    };
    let optional = word(0x3C) + 24;
    // PE32+'s data directories begin 112 bytes into its optional header.
    assert_eq!(
        signed[optional..optional + 2],
        [0x0B, 0x02],
        "a PE32+ image"
    );
    let entry = optional + 112 + 4 * 8;
    let mut unsigned = signed[..word(entry)].to_vec();
    unsigned[entry..entry + 8].fill(0);
    let another = &*atomos_testkit_machines::secure_boot::ANOTHER;
    atomos_image::signed_data::Signatory::of(&another.certificate)
        .and_then(|signatory| signatory.signed(unsigned, &another.key))
        .unwrap_or_else(|why| panic!("the UKI signed by another project: {why}"))
}
