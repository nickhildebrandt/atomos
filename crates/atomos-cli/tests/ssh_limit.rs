// SPDX-License-Identifier: Apache-2.0

//! The prober's wait after an SSH audit, held to the firewall's SSH limit.
//!
//! atomos-testd waits after `ssh-audit` until the machine's firewall gives
//! back the connections the audit took (`AUDIT_REFILL`), from a rate and a
//! burst of its own: it depends on nothing from the build side (§5), so it
//! cannot read the firewall module's. This test, which may see both, holds
//! them to the same numbers -- a limit changed in one and not the other would
//! make the gateway's SSH claims fail by timing again.

/// The prober's source, read where it is so that a change to it alone selects
/// this test (ci/affected.py) and rebuilds it.
const PROBE: &str = include_str!("../../atomos-testd/src/probe/audits.rs");

/// The value of `const <name>: u32 = <n>;` in the prober's source.
fn probe_constant(name: &str) -> u32 {
    let start = format!("const {name}: u32 = ");
    PROBE
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix(&start)?
                .strip_suffix(';')?
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("crates/atomos-testd/src/probe/audits.rs says no {name}"))
}

#[test]
fn the_prober_waits_on_the_limit_the_firewall_writes() {
    for (name, firewall) in [
        ("SSH_PER_MINUTE", atomos_modules::firewall::SSH_PER_MINUTE),
        ("SSH_BURST", atomos_modules::firewall::SSH_BURST),
    ] {
        assert_eq!(
            probe_constant(name),
            firewall,
            "{name}: crates/atomos-testd/src/probe/audits.rs against crates/atomos-modules/src/firewall.rs"
        );
    }
}
