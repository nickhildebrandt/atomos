// SPDX-License-Identifier: Apache-2.0

//! The places the agent answers at and reads from are the ones the build
//! writes into the image's units: one name each, on both sides, held equal
//! here -- the agent runs on the target, and links nothing of the build that
//! says where it is (§5).

use atomos_config::schema::vault;

#[test]
fn the_agent_answers_where_the_build_tells_units_it_does() {
    // What `LoadCredential=` names, and what a unit's condition asks.
    assert_eq!(atomos_agent::give::SOCKET, vault::GIVE);
    assert_eq!(atomos_agent::kept::MARKS, vault::KEPT);
}

#[test]
fn the_agent_reads_what_the_build_writes_where_it_writes_it() {
    assert_eq!(atomos_agent::VAULT, vault::CARRIED);
    assert_eq!(atomos_agent::credentials::TABLES, vault::CREDENTIAL_TABLES);
}
