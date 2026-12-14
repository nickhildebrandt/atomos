// SPDX-License-Identifier: Apache-2.0

//! A PostgreSQL client over a network: its range, domain, vault and name.

use super::accepts_on;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on, expect_invalid_on};

/// A project under a domain, with an inward network, `lan`, and a public
/// one, `wan`.
const PROJECT: &str = "domain: office.example.com\nnetworks:\n  - name: lan\n    \
                       range: 192.168.10.0/24\n    vlan: 10\n  - name: wan\n    \
                       internet: exposed\n";

/// A machine that runs `lan` and is on `wan`, with a vault, and `body`
/// after it.
fn served(body: &str) -> String {
    format!(
        "networks:\n  - network: lan\n    role: provider\n  - network: wan\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n{body}"
    )
}

#[test]
fn a_postgresql_client_over_a_network_is_nobody_else_and_comes_from_inward() {
    // Q-264: each a role of its own, which no account of the machine's is
    // -- the socket lets an account in as the role of its name -- using what
    // is declared, from an inward network whose range the image says, on a
    // machine with a CA to vouch for the server.
    let with = |client: &str, uses: &str, from: &str, more: &str| {
        served(&format!(
            "{more}postgres:\n  databases:\n    - name: notes\n  clients:\n    - name: {client}\n      \
             reachable_from: [{from}]\n      databases:\n        - database: {uses}\n          \
             access: read\nacknowledge:\n  - warning: databases-in-memory\n    because: a test \
             bench\n"
        ))
    };
    accepts_on(PROJECT, &with("reporting", "notes", "lan", ""));
    let keeper = "users:\n  - name: keeper\n    service: true\n";
    for (client, uses, from, more, field, said) in [
        (
            "reporting",
            "books",
            "lan",
            "",
            "postgres.clients.databases.database",
            "not declared",
        ),
        (
            "keeper",
            "notes",
            "lan",
            keeper,
            "postgres.clients.name",
            "reaches through the server's socket",
        ),
        (
            "www-data",
            "notes",
            "lan",
            "",
            "postgres.clients.name",
            "reaches through the server's socket",
        ),
        (
            "reporting",
            "notes",
            "office",
            "",
            "postgres.clients.reachable_from",
            "not declared",
        ),
    ] {
        let refused = expect_contradiction_on(PROJECT, &with(client, uses, from, more));
        assert_eq!(refused.primary.field, field, "{client} {from}");
        assert!(
            refused.problem.contains(said),
            "{client} {from}: {refused:?}"
        );
    }
    // From the internet, like any network (Q-336): the build warns.
    accepts_on(PROJECT, &with("reporting", "notes", "wan", ""));
    // On a machine with no network at all, it is told so.
    let nowhere = expect_contradiction(
        "postgres:\n  databases:\n    - name: notes\n  clients:\n    - name: \
         reporting\n      reachable_from: [lan]\n      databases:\n        - database: notes\n\
         acknowledge:\n  - warning: databases-in-memory\n    because: a test bench\n",
    );
    assert_eq!(nowhere.primary.field, "postgres.clients.reachable_from");
    assert!(
        nowhere.remedy.contains("no networks are declared at all"),
        "{nowhere:?}"
    );
}

#[test]
fn a_postgresql_client_needs_a_range_a_domain_and_a_vault_and_a_name_of_its_own() {
    // Q-264: the range it is let in from, said when the image is built; a
    // domain the internal CA vouches for the server under, and a vault it
    // issues from at boot; and never the superuser.
    let with = |client: &str, uses: &str, from: &str, more: &str| {
        served(&format!(
            "{more}postgres:\n  databases:\n    - name: notes\n  clients:\n    - name: {client}\n      \
             reachable_from: [{from}]\n      databases:\n        - database: {uses}\n          \
             access: read\nacknowledge:\n  - warning: databases-in-memory\n    because: a test \
             bench\n"
        ))
    };
    let given = with("reporting", "notes", "wan", "");
    let refused = expect_contradiction_on(
        &PROJECT.replace("internet: exposed", "internet: none"),
        &given,
    );
    assert!(
        refused
            .problem
            .contains("not known when the image is built")
            && refused.related[0].field == "networks.address",
        "{refused:?}"
    );
    // No domain to vouch under: on a machine that only joins its networks,
    // since one that serves a network has the domain anyway (Q-278).
    let joined = with("reporting", "notes", "lan", "")
        .replace("    role: provider\n", "")
        .replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", "");
    let refused = expect_contradiction_on(
        &PROJECT
            .replace("domain: office.example.com\n", "")
            .replace("vlan: 10\n", "vlan: 10\n    internet: none\n"),
        &joined,
    );
    assert_eq!(refused.primary.field, "postgres.clients.name");
    assert!(refused.problem.contains("no domain"), "{refused:?}");
    // No vault to issue from, or one opened only after the boot.
    for (from, to, said) in [
        (
            "vault:\n  unlock: passphrase\n",
            "",
            "no vault it opens at boot",
        ),
        (
            "unlock: passphrase",
            "unlock: tpm",
            "no vault it opens at boot",
        ),
    ] {
        let source = with("reporting", "notes", "lan", "").replace(from, to);
        let refused = expect_contradiction_on(PROJECT, &source);
        assert_eq!(refused.primary.field, "postgres.clients.name", "{to}");
        assert!(refused.problem.contains(said), "{to}: {refused:?}");
    }
    // And the block's own: never the superuser, from somewhere, using
    // something, each once.
    for (replaced, by, field) in [
        (
            "- name: reporting\n",
            "- name: postgres\n",
            "postgres.clients.name",
        ),
        (
            "      reachable_from: [lan]",
            "      reachable_from: []",
            "postgres.clients.reachable_from",
        ),
        (
            "      reachable_from: [lan]",
            "      reachable_from: [lan, lan]",
            "postgres.clients.reachable_from",
        ),
    ] {
        let source = with("reporting", "notes", "lan", "").replacen(replaced, by, 1);
        let refused = expect_invalid_on(PROJECT, &source);
        assert_eq!(refused.field, field, "{by}");
    }
}
