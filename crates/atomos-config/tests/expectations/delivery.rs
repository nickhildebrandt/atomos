// SPDX-License-Identifier: Apache-2.0

//! What the build delivers: the id a machine keeps and the outputs.

use atomos_config::expectations::{Check, Level, derive};

use super::config;

#[test]
fn a_machine_booted_from_a_disk_claims_the_id_it_keeps_on_its_esp() {
    // Q-149: whatever the pools, a machine booted from a disk runs with the
    // ID atomos-init kept on its ESP -- asked at L3, of what atomos-init said.
    for source in [
        "name: gw\n",
        "name: gw\ntarget: installation\n",
        "name: runner\ntarget: vm\n",
    ] {
        let claims = derive(&config(source));
        let claim = claims
            .iter()
            .find(|expectation| expectation.id == "boot:machine_id_kept")
            .unwrap_or_else(|| panic!("no machine ID claim for {source:?}"));
        assert_eq!(claim.check, Check::MachineIdKept, "{source}");
        assert_eq!(claim.level, Level::Three);
        assert_eq!(claim.origin.field, "target");
    }
    // One booted over the network has no ESP to keep it on.
    assert!(
        !derive(&config("name: gw\ntarget: network_boot\n"))
            .iter()
            .any(|expectation| expectation.id == "boot:machine_id_kept")
    );
    // Nothing claims the first-boot unit any more: it never existed.
    assert!(
        !derive(&config("name: gw\n"))
            .iter()
            .any(|expectation| expectation.id.starts_with("first_boot:"))
    );
}

#[test]
fn the_default_output_is_claimed_as_a_default() {
    let expectations = derive(&config("name: gw\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "output:built/uki")
        .expect("the uki claim");
    assert_eq!(claim.origin.line, None, "nothing was written");
    assert!(matches!(claim.check, Check::ArtefactExists { .. }));

    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "output:built/live_installer"),
        "a claim must follow from a declaration"
    );
}

#[test]
fn a_declared_output_carries_its_line() {
    let expectations = derive(&config("name: gw\noutputs:\n  - live_installer\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "output:built/live_installer")
        .expect("the live installer claim");
    assert_eq!(claim.origin.line, Some(3));
}
