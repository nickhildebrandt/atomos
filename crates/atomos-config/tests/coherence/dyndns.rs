// SPDX-License-Identifier: Apache-2.0

//! Dynamic DNS (Q-135) against the domain, the public network and the
//! vault.

use indoc::indoc;

use super::accepts_on;
use crate::common::refusals::expect_contradiction_on;

/// The project: its domain, and the network the internet reaches into.
const PROJECT: &str = indoc! {"
    domain: office.example.com
    networks:
      - name: uplink
        internet: exposed
"};

const DYNDNS: &str = indoc! {"
    networks:
      - network: uplink
    vault:
      unlock: passphrase
    dyndns:
      dyndns2: https://dyndns.example.net/nic/update
      username: office
      password: vault:dyndns
"};

#[test]
fn dyndns_keeps_the_instance_s_domain_and_there_has_to_be_one() {
    let nameless =
        expect_contradiction_on(&PROJECT.replace("domain: office.example.com\n", ""), DYNDNS);
    assert!(nameless.problem.contains("has no domain"), "{nameless:?}");
    assert_eq!(nameless.primary.field, "dyndns.dyndns2");
}

#[test]
fn dyndns_needs_a_public_network_or_somewhere_to_ask() {
    let private = PROJECT.replace("internet: exposed", "internet: outbound");
    let nowhere = expect_contradiction_on(&private, DYNDNS);
    assert!(
        nowhere.problem.contains("nothing says where it comes from"),
        "{nowhere:?}"
    );
    // Behind somebody else's NAT, asking is enough.
    let asking = DYNDNS.replace(
        "  password: vault:dyndns\n",
        "  password: vault:dyndns\n  address_from: https://checkip.example.net\n",
    );
    accepts_on(&private, &asking);
}

#[test]
fn a_dyndns_block_that_holds_is_built() {
    accepts_on(PROJECT, DYNDNS);
    let keyed = DYNDNS
        .replace("dyndns2: ", "rfc2136: ")
        .replace(
            "https://dyndns.example.net/nic/update",
            "ns1.example.net:5353",
        )
        .replace(
            "  username: office\n  password: vault:dyndns\n",
            "  key_name: office-update.example.net\n  key: vault:tsig\n",
        );
    accepts_on(PROJECT, &keyed);
}

#[test]
fn a_dyndns_secret_s_vault_says_how_it_opens() {
    // Nothing written, nothing opens the vault the secret is in: refused at
    // the secret that needed it, the password or the key (Q-405).
    let unsaid = expect_contradiction_on(
        PROJECT,
        &DYNDNS.replace("vault:\n  unlock: passphrase\n", ""),
    );
    assert_eq!(unsaid.primary.field, "dyndns.password");
    assert!(
        unsaid.problem.contains("nothing says how the vault opens"),
        "{unsaid:?}"
    );
    let keyed = DYNDNS
        .replace(
            "vault:\n  unlock: passphrase\n",
            "target: vm\noutputs: [qcow2]\n",
        )
        .replace("dyndns2: ", "rfc2136: ")
        .replace("https://dyndns.example.net/nic/update", "ns1.example.net")
        .replace(
            "  username: office\n  password: vault:dyndns\n",
            "  key_name: office-update\n  key: vault:tsig\n",
        );
    let unsaid = expect_contradiction_on(PROJECT, &keyed);
    assert_eq!(unsaid.primary.field, "dyndns.key");
    // And said, by a TPM a virtual machine lacks: refused at the way.
    let sealed = expect_contradiction_on(PROJECT, &format!("{keyed}vault:\n  unlock: tpm\n"));
    assert_eq!(sealed.primary.field, "vault.unlock");
    accepts_on(PROJECT, &format!("{keyed}vault:\n  unlock: hypervisor\n"));
}
