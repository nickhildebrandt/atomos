// SPDX-License-Identifier: Apache-2.0

//! Dynamic DNS (Q-135) against the domain, the public network and the
//! vault.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

const DYNDNS: &str = indoc! {"
    name: gw
    domain: office.example.com
    networks:
      - name: uplink
        role: consumer
        address: dhcp
        internet: exposed
    vault:
      unlock: passphrase
    dyndns:
      dyndns2: https://dyndns.example.net/nic/update
      username: office
      password: vault:dyndns
"};

#[test]
fn dyndns_keeps_the_instance_s_domain_and_there_has_to_be_one() {
    let nameless = expect_contradiction(&DYNDNS.replace("domain: office.example.com\n", ""));
    assert!(nameless.problem.contains("has no domain"), "{nameless:?}");
    assert_eq!(nameless.primary.field, "dyndns.dyndns2");
}

#[test]
fn dyndns_needs_a_public_network_or_somewhere_to_ask() {
    let private = DYNDNS.replace("    internet: exposed\n", "");
    let nowhere = expect_contradiction(&private);
    assert!(
        nowhere.problem.contains("nothing says where it comes from"),
        "{nowhere:?}"
    );
    // Behind somebody else's NAT, asking is enough.
    let asking = private.replace(
        "  password: vault:dyndns\n",
        "  password: vault:dyndns\n  address_from: https://checkip.example.net\n",
    );
    accepts(&asking);
}

#[test]
fn a_dyndns_block_that_holds_is_built() {
    accepts(DYNDNS);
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
    accepts(&keyed);
}

#[test]
fn a_dyndns_secret_needs_a_vault_that_opens() {
    let unsaid = expect_contradiction(&DYNDNS.replace("vault:\n  unlock: passphrase\n", ""));
    assert_eq!(unsaid.primary.field, "dyndns.password");
    let keyed = DYNDNS
        .replace("vault:\n  unlock: passphrase\n", "")
        .replace("dyndns2: ", "rfc2136: ")
        .replace("https://dyndns.example.net/nic/update", "ns1.example.net")
        .replace(
            "  username: office\n  password: vault:dyndns\n",
            "  key_name: office-update\n  key: vault:tsig\n",
        );
    let unsaid = expect_contradiction(&keyed);
    assert_eq!(unsaid.primary.field, "dyndns.key");
}
