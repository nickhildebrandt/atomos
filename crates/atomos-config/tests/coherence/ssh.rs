// SPDX-License-Identifier: Apache-2.0

//! The ssh block against the networks and accounts it names, and how a
//! contradiction is said.

use atomos_config::error::Error;

use super::{accepts_on, gateway, providing};
use crate::common::projects::alone;
use crate::common::refusals::{expect_contradiction, expect_contradiction_on};

#[test]
fn ssh_cannot_answer_on_an_undeclared_network() {
    let c = expect_contradiction_on(
        &gateway(70),
        &providing(concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "ssh:\n",
            "  reachable_from: [guest]\n",
            "  users:\n",
            "    - user: nick\n",
            "      keys: [generate]\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    );
    assert_eq!(c.primary.field, "ssh.reachable_from");
    assert!(
        c.remedy.contains("private"),
        "it should say what does exist: {}",
        c.remedy
    );
    // Nothing near `guest` is declared: no name is offered as meant.
    assert!(!c.remedy.contains("did you mean"), "{}", c.remedy);
}

#[test]
fn ssh_cannot_grant_access_to_an_account_that_does_not_exist() {
    let c = expect_contradiction_on(
        &gateway(80),
        &providing(concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "ssh:\n",
            "  reachable_from: [private]\n",
            "  users:\n",
            "    - user: ops\n",
            "      keys: [generate]\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    );
    assert_eq!(c.primary.field, "ssh.users.user");
    assert!(
        c.remedy.contains("nick"),
        "it should list what exists: {}",
        c.remedy
    );
}

#[test]
fn root_logs_in_by_a_generated_key_or_by_a_key_of_its_own() {
    // Q-178, Q-250: root is every image's, with no entry under `users` -- its
    // keys are the ones the ssh block gives it, as everybody's are.
    let root = |keys: &str| {
        providing(&format!(
            "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [private]\n  users:\n    \
             - user: nick\n      keys: [generate]\n    - user: root\n      keys: {keys}\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\n"
        ))
    };
    accepts_on(&gateway(90), &root("[generate]"));
    accepts_on(
        &gateway(90),
        &root("[\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse root@desk\"]"),
    );
}

#[test]
fn an_ssh_block_reachable_from_nowhere_is_rejected() {
    // Level one, not level two: it is wrong on its own terms.
    let source = concat!(
        "users:\n",
        "  - name: nick\n",
        "    service: false\n",
        "ssh:\n",
        "  reachable_from: []\n",
        "  users:\n",
        "    - user: nick\n",
        "      keys: [generate]\n",
    );
    let error = alone(source).expect_err("rejected");
    assert!(
        matches!(error, Error::Invalid(_)),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_coherent_file_is_accepted() {
    accepts_on(
        &format!("{}  - name: external\n    internet: none\n", gateway(120)),
        concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "networks:\n",
            "  - network: private\n",
            "    role: provider\n",
            "  - network: external\n",
            "    pppoe:\n",
            "      username: ISP-user\n",
            "      password: vault:pppoe-isp\n",
            "  - network: wan\n",
            "ssh:\n",
            "  reachable_from: [private]\n",
            "  users:\n",
            "    - user: nick\n",
            "      keys:\n",
            "        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@ws\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    );
}

#[test]
fn a_contradiction_renders_every_line_it_involves() {
    let c = expect_contradiction_on(
        "networks:\n  - name: lan\n    vlan: 130\n  - name: wan\n    internet: exposed\n",
        concat!(
            "networks:\n",
            "  - network: lan\n",
            "    role: provider\n",
            "    address: dhcp\n",
            "  - network: wan\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
    );
    let rendered = c.to_string();
    assert!(rendered.starts_with("gw.atomos.yaml:3:11:"), "{rendered}");
    assert!(rendered.contains("line 3:"), "{rendered}");
    assert!(
        rendered.contains("line 4:"),
        "the second line must appear: {rendered}"
    );
}

#[test]
fn an_empty_file_says_so_rather_than_listing_nothing() {
    // The remedy has to be useful when there is nothing to list.
    let c = expect_contradiction(concat!(
        "users:\n",
        "  - name: nick\n",
        "    service: false\n",
        "ssh:\n",
        "  reachable_from: [private]\n",
        "  users:\n",
        "    - user: nick\n",
        "      keys: [generate]\n",
    ));
    assert!(
        c.remedy.contains("no networks are declared at all"),
        "{}",
        c.remedy
    );
}

#[test]
fn granting_access_with_no_accounts_at_all_says_so() {
    let c = expect_contradiction_on(
        &gateway(140),
        &providing(concat!(
            "ssh:\n",
            "  reachable_from: [private]\n",
            "  users:\n",
            "    - user: nick\n",
            "      keys: [generate]\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    );
    assert!(
        c.remedy.contains("no accounts are declared at all"),
        "{}",
        c.remedy
    );
}

#[test]
fn the_missing_account_is_reported_once_not_twice() {
    // Keys for an account that does not exist are reported as the missing
    // account, which is what the reader has to fix.
    let c = expect_contradiction_on(
        &gateway(150),
        &providing(concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "ssh:\n",
            "  reachable_from: [private]\n",
            "  users:\n",
            "    - user: ops\n",
            "      keys:\n",
            "        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ops@desk\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    );
    assert!(c.problem.contains("no account creates"), "{}", c.problem);
}

#[test]
fn ssh_reachable_from_the_internet_is_an_ordinary_setting() {
    // Q-336: the network the internet reaches into is named like any
    // other; the build warns, with the reason (`reached-from-the-internet`).
    accepts_on(
        &gateway(250),
        &providing(concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "ssh:\n",
            "  reachable_from: [wan]\n",
            "  users:\n",
            "    - user: nick\n",
            "      keys:\n",
            "        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    );
}

#[test]
fn ssh_on_an_inward_network_is_accepted_even_when_a_public_one_exists() {
    accepts_on(
        &gateway(260),
        &providing(concat!(
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "ssh:\n",
            "  reachable_from: [private]\n",
            "  users:\n",
            "    - user: nick\n",
            "      keys:\n",
            "        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    );
}
