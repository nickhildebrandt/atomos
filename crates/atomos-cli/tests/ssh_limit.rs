// SPDX-License-Identifier: Apache-2.0

//! The prober's wait after an SSH audit, held to the firewall's SSH limit.
//!
//! atomos-testd waits after its SSH auditor (`audit-ssh`), where it asks
//! from the prober's own address (`Seat::Own`), until the machine's firewall
//! gives back the connections a client's claims took (`AUDIT_REFILL`), from
//! a rate and a burst of its own: it depends on nothing from the build side
//! (§5), so it cannot read the limit the opening carries (atomos-config's
//! `openings::SSH`), and keeps the two in its `data/`. This test, which may
//! see both, holds them to the same numbers -- a limit changed in one and
//! not the other would make the gateway's SSH claims fail by timing again.

/// The prober's two numbers, data of its own that it compiles in, read where
/// they are so that a change to them alone selects this test
/// (`atomos_ci::affected`) and rebuilds it.
const PROBE: [(&str, &str); 2] = [
    (
        "data/ssh-per-minute",
        include_str!("../../atomos-testd/data/ssh-per-minute"),
    ),
    (
        "data/ssh-burst",
        include_str!("../../atomos-testd/data/ssh-burst"),
    ),
];

#[test]
fn the_prober_waits_on_the_limit_the_firewall_writes() {
    let ssh = atomos_config::openings::SSH;
    assert_eq!(ssh.per, atomos_config::openings::Interval::Minute);
    for ((name, written), firewall) in PROBE.into_iter().zip([ssh.rate.get(), ssh.burst.get()]) {
        let probe: u32 = written
            .trim_ascii()
            .parse()
            .unwrap_or_else(|_| panic!("crates/atomos-testd/{name} holds no number"));
        assert_eq!(
            probe, firewall,
            "crates/atomos-testd/{name} against crates/atomos-config/src/openings.rs"
        );
    }
}
