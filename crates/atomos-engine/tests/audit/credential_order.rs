// SPDX-License-Identifier: Apache-2.0

//! An order after a keyring's gate (STD-SEC-77) stands whatever a drop-in
//! assigns after it: systemd only ever adds a dependency.

use atomos_engine::audit;

use super::{SHIPPED, unit_files};

/// Verifies: STD-SEC-77. Requirement: an order after the keyring's gate
/// stands, whatever a drop-in assigns after it. Technique: error guessing
/// -- an empty `After=` in a package's unit's drop-in that loads a
/// keyring's credential. Oracle: specification (systemd.unit(5): a
/// dependency is only ever added, never reset by an empty value).
#[test]
fn an_empty_after_in_a_drop_in_takes_no_order_back() {
    let keyring = "/run/atomos-keyring/give";
    let packaged = format!("{SHIPPED}/chrony.service");
    let drop_in = format!("{SHIPPED}/chrony.service.d/50-key.conf");
    let tree = unit_files(&[
        (
            packaged.as_str(),
            "[Unit]\nAfter=atomos-vault-opened.service\n[Service]\nExecStart=/usr/sbin/chronyd\n",
        ),
        (
            drop_in.as_str(),
            &format!("[Unit]\nAfter=\n[Service]\nLoadCredential=nts.key:{keyring}\n"),
        ),
    ]);
    assert!(audit::every_credential_after_its_giver(&tree).is_ok());
}
