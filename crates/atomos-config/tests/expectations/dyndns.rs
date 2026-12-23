// SPDX-License-Identifier: Apache-2.0

//! What the keeper of the instance's domain is claimed to say it read,
//! where `address_from` carries a token, which the field takes (its
//! service may ask one): the claims name the URL as atomos-uri shows one a
//! person wrote, and the keeper says it so (REQ-CONFIG-727).

use atomos_config::expectations::derive;
use atomos_test_world::claim::Check;

use crate::common::projects::on;

/// Verifies: REQ-CONFIG-727. Technique: example, an `address_from` with a
/// token in its query, which the field takes (the update URL takes none).
/// Oracle: approved (`tests/golden/address/dyndns-reads.txt`), the token
/// in no word of a claim.
#[test]
fn the_keeper_s_claims_name_its_address_from_without_its_token() {
    let config = on(
        "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n  dyndns2: \
         https://dyndns.example.net/nic/update\n  username: office\n  password: \
         vault:dyndns\n  address_from: https://checkip.example.net/?token=XYZZYTOKEN\n",
    )
    .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let claims = derive(&config);
    let every = format!("{claims:?}");
    assert!(!every.contains("XYZZY"), "{every}");
    let said: String = claims
        .iter()
        .filter(|claim| claim.id.starts_with("dyndns:reads/"))
        .map(|claim| match &claim.check {
            Check::CommandOutputContains { needle, .. } => format!("{}\t{needle:?}\n", claim.id),
            other => format!("{}\t{other:?}\n", claim.id),
        })
        .collect();
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/address/dyndns-reads.txt"),
        said,
    );
}
