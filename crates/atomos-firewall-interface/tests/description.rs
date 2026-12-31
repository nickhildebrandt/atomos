// SPDX-License-Identifier: Apache-2.0

//! The interface's description held to systemd's own reader of Varlink's
//! interface definition language, as an oracle.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// Verifies: REQ-FIREWALL-228. Technique: oracle. Oracle: systemd's
/// `varlinkctl validate-idl`, which reads the description as every Varlink
/// peer of systemd's would.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_owner_s_interface_description_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.Firewall.varlink");
    // The image's varlinkctl, Debian's pinned (decision 0077).
    let pinned = atomos_testkit_oracles::oracle::words("varlinkctl");
    let output = Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(["validate-idl", path.to_str().expect("a path")])
        .timeout(Timeout::Answer)
        .output()
        .expect("varlinkctl ran");
    assert!(output.status.success(), "{output:?}");
}
