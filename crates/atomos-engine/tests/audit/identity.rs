// SPDX-License-Identifier: Apache-2.0

//! Who this machine is: an identity the build decided -- systemd's
//! machine ID, or D-Bus's -- is refused, an empty one is what an image is
//! supposed to have.

use atomos_engine::audit;

use super::holding;

#[test]
fn an_identity_the_build_decided_is_refused() {
    // Both files, because they are the same mistake in two places: systemd's,
    // which a maintainer script fills in the sandbox, and D-Bus's, which no
    // package owns and which `dbus-uuidgen --ensure` writes.
    for path in ["etc/machine-id", "var/lib/dbus/machine-id"] {
        let image = holding(path, "eb4a1f1bbd9c4f0e8b2e1d0c6a5b4c3d\n");
        let Err(audit::Carries::Identity { path: named, .. }) = audit::fit_to_ship(&image) else {
            panic!("{path} is an identity this image would carry");
        };
        assert_eq!(named, format!("/{path}"));
    }
}

#[test]
fn the_refusal_says_where_the_machine_writes_its_own() {
    let image = holding("var/lib/dbus/machine-id", "eb4a1f1bbd9c4f0e\n");
    let said = audit::fit_to_ship(&image)
        .expect_err("an identity")
        .to_string();
    assert!(said.contains("/etc/machine-id"), "{said}");
    assert!(said.contains("first boot"), "{said}");

    // And for systemd's own, not to point it at itself.
    let image = holding("etc/machine-id", "eb4a1f1bbd9c4f0e\n");
    let said = audit::fit_to_ship(&image)
        .expect_err("an identity")
        .to_string();
    assert!(!said.contains("point it at"), "{said}");
    assert!(said.contains("Empty it"), "{said}");
}

#[test]
fn an_empty_machine_id_is_what_an_image_is_supposed_to_have() {
    // Empty is systemd's own way of saying "make one on the first boot", so it
    // is not only allowed, it is what the identity module writes.
    assert!(audit::fit_to_ship(&holding("etc/machine-id", "")).is_ok());
    assert!(audit::fit_to_ship(&holding("etc/machine-id", "\n")).is_ok());
}
