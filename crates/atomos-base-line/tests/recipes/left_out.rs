// SPDX-License-Identifier: Apache-2.0

//! What a recipe leaves out of every image by its own statement, never a
//! patch: systemd's `home.conf`, whose lines set a persistent place again
//! at every start.

use atomos_recipe::reason::Reason;

use super::{HERE, recipe};

/// Verifies: REQ-PERM-279. Requirement: systemd's `home.conf`, whose two
/// lines make `/home` and `/srv` and set their mode again at every start
/// on whatever dataset or mount is there, is installed by the build and
/// laid by no image -- left out by the recipe's own statement, never a
/// patch (D-20261226-1701; the coordinator's ruling 6 (b) on the review of
/// tmpfilestyped). Technique: partition -- the parts of the recipe's
/// outputs: in none an image lays, among those left out. Oracle: meson's
/// install log of v263, which installs it whatever the switches.
#[test]
fn systemd_s_home_conf_is_installed_and_left_out() {
    const HOME_CONF: &str = "/usr/lib/tmpfiles.d/home.conf";
    let log = std::fs::read_to_string(
        std::path::Path::new(HERE).join("tests/fixtures/effective/systemd/meson-log.txt"),
    )
    .expect("the fixture");
    assert!(log.contains(&format!("install tag for {HOME_CONF}")));
    let systemd = recipe("systemd");
    assert!(
        systemd
            .outputs
            .all()
            .all(|output| output.path.to_string() != HOME_CONF),
        "an output of systemd's"
    );
    let left: Vec<String> = systemd
        .outputs
        .left_out
        .iter()
        .filter(|left| left.path.to_string() == HOME_CONF)
        .map(|left| match &left.reason {
            Reason::Decision(decision) => decision.as_str().to_owned(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(left, ["D-20261226-1701"]);
}
