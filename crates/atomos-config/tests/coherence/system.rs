// SPDX-License-Identifier: Apache-2.0

//! The machine's name against the domain and the clock its project gives
//! it.

use super::accepts_on;

#[test]
fn a_domain_and_a_site_s_clock_say_nothing_against_the_machine_s_name() {
    // The host name is the machine's name in the project, one label, below
    // the project's domain.
    let config = accepts_on(
        "domain: office.example.com\nsites:\n  - name: office\n    timezone: Europe/Berlin\n",
        "",
    );
    assert_eq!(config.hostname_or_default(), "gw");
}
