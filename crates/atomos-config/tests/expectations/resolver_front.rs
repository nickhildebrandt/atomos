// SPDX-License-Identifier: Apache-2.0

//! The resolver's front of DNS over TLS under its own profile, enforced
//! (Q-634, D-20270101-0213), apart from the standing hardening's claims.

use atomos_config::expectations::{Breaker, Check, Level, Origin};
use atomos_test_world::answer::Outcome;

use super::common::claims::claim;
use super::common::projects::alone;

/// A router whose links `subsystem` owns: it provides `lan` under the
/// project's domain, so that it serves its DNS there, over TLS as well
/// (Q-634), and the time, whose intermediate its front's certificate is
/// issued from (decision 0392 point 2, as amended 2027-01-01).
pub(super) fn a_router_serving_dns_over_tls(
    subsystem: atomos_config::machine::Subsystem,
) -> atomos_config::schema::Config {
    let mut config = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: wan\n    internet: exposed\n",
        "target: vm\nnetworks:\n  - network: lan\n    role: provider\n  - network: wan\n    \
         address: 198.51.100.20/24\n    gateway: 198.51.100.1\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: hypervisor\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    config.subsystem = subsystem;
    config
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, Q-634. Technique: partition --
/// a router that serves DNS over TLS, and a machine that serves no
/// network. Oracle: specification (D-20270101-0213: a profile built
/// before 2027-01-01 stays, enforced, never a row of `UNPROFILED`).
///
/// Where a router serves DNS over TLS, its front's profile is enforced --
/// claimed loaded and enforcing, broken by taking the profile away and
/// stopping the unit and mended by the one loader and a start, the unit
/// claimed after that loader -- and the front is no debt; where the
/// machine serves no network, it runs no front and enforces no profile of
/// one.
#[test]
fn the_resolver_s_front_runs_under_its_profile_enforced_where_dns_over_tls_is_served() {
    use atomos_config::expectations::{
        ENFORCED, PARSER_RUN_BY_THE_LOADER_ALONE, UNPROFILED, UnitHolding, enforced_on, holding,
        is_enforced, unprofiled_on,
    };
    use atomos_config::machine::Subsystem;
    use atomos_config::schema::dns::SERVED_UNIT;
    use atomos_config::schema::time::SYNCHRONISED_WAITER_UNIT;
    assert!(is_enforced(SERVED_UNIT), "{ENFORCED:?}");
    assert!(
        UNPROFILED.iter().all(|row| row.unit != SERVED_UNIT),
        "{SERVED_UNIT} is enforced and a debt row"
    );
    let served = a_router_serving_dns_over_tls(Subsystem::NetworkManager);
    assert!(
        atomos_config::schema::dns::served_names(&served).is_some(),
        "the router serves DNS over TLS"
    );
    // Beside the waiter of the clock synchronised, atomos's own authority
    // and the status agent, which every machine runs (decisions 0297 and
    // 0302).
    assert_eq!(
        enforced_on(&served),
        [
            SYNCHRONISED_WAITER_UNIT,
            "atomos-authority.service",
            atomos_config::schema::telemetry::STATUS_UNIT,
            SERVED_UNIT
        ]
    );
    let expectations = atomos_config::expectations::derive(&served);
    let enforced = claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-resolver-tls",
    );
    assert_eq!(
        enforced.check,
        Check::ProfileEnforced {
            profile: "atomos-resolver-tls".to_owned()
        }
    );
    assert_eq!(
        enforced.breaker,
        Breaker::Commands {
            breaks: "printf %s atomos-resolver-tls > /sys/kernel/security/apparmor/.remove && \
                     systemctl stop atomos-resolver-tls.service"
                .to_owned(),
            mends: "systemctl restart atomos-apparmor-profiles.service && systemctl \
                    reset-failed atomos-resolver-tls.service && systemctl restart \
                    atomos-resolver-tls.service"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let ordered = claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-resolver-tls.service",
    );
    assert!(
        matches!(&ordered.check, Check::CommandOutputContains { needle, .. }
            if needle == "atomos-apparmor-profiles.service"),
        "{:?}",
        ordered.check
    );
    for claim in [enforced, ordered] {
        assert_eq!(claim.level, Level::Two, "{}", claim.id);
        assert_eq!(claim.origin, Origin::defaulted("hardening"), "{}", claim.id);
    }
    claim(&expectations, PARSER_RUN_BY_THE_LOADER_ALONE);
    assert_eq!(
        holding(&served, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    assert!(
        unprofiled_on(&served).iter().all(|(pattern, _)| {
            !atomos_config::expectations::pattern_matches(pattern, SERVED_UNIT)
        }),
        "{SERVED_UNIT} is enforced and a debt row"
    );
    // A machine that serves no network runs no front.
    let unserved =
        alone("").unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert!(atomos_config::schema::dns::served_names(&unserved).is_none());
    assert!(
        !enforced_on(&unserved)
            .iter()
            .any(|unit| unit == SERVED_UNIT)
    );
}
