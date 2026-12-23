// SPDX-License-Identifier: Apache-2.0

//! The prober's wait after an SSH audit, held to the firewall's SSH limit.
//!
//! atomos-testd waits after `ssh-audit` until the machine's firewall gives
//! back the connections the audit took (`AUDIT_REFILL`), from a rate and a
//! burst of its own: it depends on nothing from the build side (§5), so it
//! cannot read the firewall module's, and keeps the two in its `data/`. This test, which may see both, holds
//! them to the same numbers -- a limit changed in one and not the other would
//! make the gateway's SSH claims fail by timing again.

/// The prober's two numbers, data of its own that it compiles in, read where
/// they are so that a change to them alone selects this test
/// (ci/affected.py) and rebuilds it.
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
    for ((name, written), firewall) in PROBE.into_iter().zip([
        atomos_modules::firewall::SSH_PER_MINUTE,
        atomos_modules::firewall::SSH_BURST,
    ]) {
        let probe: u32 = written
            .trim_ascii()
            .parse()
            .unwrap_or_else(|_| panic!("crates/atomos-testd/{name} holds no number"));
        assert_eq!(
            probe, firewall,
            "crates/atomos-testd/{name} against crates/atomos-modules/src/firewall/mod.rs"
        );
    }
}
