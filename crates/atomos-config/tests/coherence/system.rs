// SPDX-License-Identifier: Apache-2.0

//! The hostname against the domain.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_hostname_carrying_its_own_domain_beside_a_domain_is_refused() {
    let c = expect_contradiction(indoc! {"
        name: gw
        domain: office.example.com
        system:
          hostname: gw.other.test
    "});
    assert_eq!(c.primary.field, "system.hostname");
    assert_eq!(c.related[0].field, "domain");
    assert!(
        c.remedy.contains("hostname: gw"),
        "the remedy names the label to keep: {}",
        c.remedy
    );
}

#[test]
fn a_bare_hostname_below_a_domain_is_the_normal_case() {
    accepts(indoc! {"
        name: gw
        domain: office.example.com
        system:
          hostname: gw
    "});
}

#[test]
fn a_hostname_with_dots_and_no_domain_is_its_own_fully_qualified_name() {
    // Nothing contradicts it: a machine that is not under an atomos-managed
    // domain may carry its full name here, and often does.
    accepts(indoc! {"
        name: gw
        system:
          hostname: gw.other.test
    "});
}

#[test]
fn a_system_block_that_sets_no_hostname_says_nothing_about_the_domain() {
    // The hostname then defaults to the build name, which is one label.
    accepts(indoc! {"
        name: gw
        domain: office.example.com
        system:
          timezone: Europe/Berlin
    "});
}
