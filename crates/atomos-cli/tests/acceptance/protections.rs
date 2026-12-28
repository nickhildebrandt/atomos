// SPDX-License-Identifier: Apache-2.0

//! A router's protections kept on while it runs (D-20261224-1421, decision
//! 0086 as amended 2026-12-24): the gateway as it ships, every unit that
//! holds a protection asked by root to stop -- by a test of the gateway's
//! own, written here, for no claim atomos derives ever tries a stop (the
//! claims read what systemd says instead) -- each stop refused in
//! systemd's words, nothing stopped; the program held back from a network
//! by the test daemon's `held-back`, the network's Kea falling silent and
//! serving again once released, which no claim tries either; and every
//! claim of the firewall and
//! the ingress program the prober answers after it holding: what the
//! firewall drops and what the program holds to its budgets still dropped
//! and held. Booted again to break the claims of the units alone, each
//! failing while its refusal is lifted and holding once it is mended; and
//! rebooted cleanly, the machine's own stop of every kept unit, every claim
//! holding again after.

use std::path::Path;

use atomos_config::expectations::kept::REFUSED;
use atomos_config::protection::{Held, Layer, held, holding};

use super::atomos_test::{atomos_test_told, broken_and_mended, held_when_first_told};
use super::prober::GATEWAY_CONFIGURATION;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{assembled, bound_as_built, changed_in_its_project};

/// What `atomos test` is told to leave unbroken so that the breaking run
/// breaks the claims of `kept` alone: every other claim of `claims` by its
/// facet, or its id where it has none -- never an area, which would take
/// the kept units' claims with it.
fn unbroken_but(claims: &[String], kept: &[String]) -> Vec<String> {
    let mut out: Vec<String> = claims
        .iter()
        .filter(|id| !kept.contains(id))
        .map(|id| {
            id.split_once('/')
                .map_or_else(|| id.clone(), |(facet, _)| format!("{facet}/"))
        })
        .filter(|unbroken| !kept.iter().any(|id| id.starts_with(unbroken.as_str())))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The test of the machine's own that asks systemd to stop `held` as root
/// asks it, by `systemctl stop`, and holds where systemd refuses in its
/// own words and names the drop-in that says why as the unit's
/// documentation, its `%n` read as the unit's name: its name, and its
/// entry of the machine's `tests:`. A mount is asked by the path it mounts,
/// which `systemctl` takes for it.
fn stop_asked(held: &Held) -> (String, String) {
    let named = held.named.trim_start_matches('/');
    let name = format!(
        "a-stop-of-{}-is-refused",
        named
            .chars()
            .map(|letter| {
                if letter.is_ascii_alphanumeric() {
                    letter.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
    );
    let unit = &held.named;
    let entry = format!(
        "  - name: {name}\n    command: [/bin/sh, -c, \"systemctl stop {unit} 2>&1 | grep -qF \
         '{REFUSED}' && systemctl show --property=Documentation {unit} | grep -qE \
         'file:///etc/systemd/system/[^%]+[.]d/10-atomos-kept-on[.]conf'\"]\n    timeout: \
         30s\n"
    );
    (name, entry)
}

/// The test of the machine's own that holds the ingress program back from
/// `network` and sees its Kea fall silent and serve again once released,
/// every other network's serving on: the test daemon's `held-back`, which
/// takes the program off the network for a moment and so is no claim an
/// image carries (D-20261224-1421, the coordinator's ruling of
/// 2026-12-25): its name, and its entry of the machine's `tests:`.
/// The scripts that hold the program back and release it are atomos-config's
/// own, handed to the daemon as its arguments, each escaped as a claim's
/// field is: a program's argument in a machine's file holds no line's end.
fn held_back_asked(network: &str) -> (String, String) {
    let name = format!("kea-is-held-back-from-{network}-while-unprotected");
    let entry = format!(
        "  - name: {name}\n    command: [{}, held-back, {network}, {}, {}]\n    timeout: 5min\n",
        atomos_programs::TESTD.path,
        yaml_quoted(&atomos_tsv::escape(
            &atomos_config::expectations::holding_back(network)
        )),
        yaml_quoted(&atomos_tsv::escape(
            &atomos_config::expectations::releasing(network)
        )),
    );
    (name, entry)
}

/// `text` as one YAML double-quoted scalar: each backslash, quote and line
/// end escaped, so that YAML reads back `text` whole.
fn yaml_quoted(text: &str) -> String {
    let mut out = String::from('"');
    for letter in text.chars() {
        match letter {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// The gateway as it ships, in `at` as its project, tested as the module
/// doc says.
pub(crate) fn kept_on_while_it_runs(at: &Path) {
    // The units, read off the gateway as it ships, admitted in a project of
    // its own: the one tested is written anew with its tests.
    let as_shipped = at.join("shipped");
    let shipped = changed_in_its_project(&as_shipped, GATEWAY_CONFIGURATION, |shipped| shipped);
    admitted(as_shipped.as_os_str());
    let shipped_config = assembled(&shipped);
    let units = held(&shipped_config);
    assert!(
        units.len() > 1,
        "the gateway holds the firewall and the program: {units:?}"
    );
    // Each stop asked, and the Kea held back on the network the image's
    // claim reads its binding on.
    let held_back = atomos_config::expectations::derive(&shipped_config)
        .into_iter()
        .find_map(|claim| {
            claim
                .id
                .strip_prefix("ingress:dhcp_held_back/")
                .map(str::to_owned)
        })
        .expect("the gateway serves a network by DHCP");
    let stops: Vec<(String, String)> = units
        .iter()
        .map(stop_asked)
        .chain([held_back_asked(&held_back)])
        .collect();
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |shipped| {
        let entries: String = stops.iter().map(|(_, entry)| entry.as_str()).collect();
        let tested = shipped.replacen("\ntests:\n", &format!("\ntests:\n{entries}"), 1);
        assert_ne!(tested, shipped, "the gateway has tests of its own");
        tested
    });
    admitted(at.as_os_str());
    // Bound as its build binds it: the claims its image makes, not those of
    // a gateway on which every network with a VLAN arrived tagged.
    let config = bound_as_built(assembled(&gateway));
    let claims = atomos_config::expectations::derive(&config);
    let kept: Vec<String> = units
        .iter()
        .flat_map(|held| [held.claim("kept_on"), held.claim("kept_through_isolation")])
        .collect();
    let ids: Vec<String> = claims.iter().map(|claim| claim.id.clone()).collect();
    let unbroken = unbroken_but(&ids, &kept);
    let mut arguments = vec!["--yes"];
    // Of what is done to the machine, its clean reboot alone: the
    // machine's own stop of every kept unit.
    for left in [
        "time", "delay", "loss", "cables", "provider", "air", "uplink", "dhcp", "routes", "dns",
        "disk", "reset",
    ] {
        arguments.extend(["--leave-out", left]);
    }
    for facet in &unbroken {
        arguments.extend(["--unbroken", facet.as_str()]);
    }
    let (said, passed) = atomos_test_told(&gateway, at, &arguments, &[PASSPHRASE]);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    // Each unit said to refuse a stop and kept through an isolation, at
    // the first asking; and each real stop refused in systemd's words, and
    // the Kea held back while the program is, asked from inside -- before
    // the prober's answers, which follow.
    let prober = said
        .find("Wait for its answers to what is asked from inside")
        .unwrap_or_else(|| panic!("no answers from inside:\n{said}"));
    for claim in &kept {
        assert_eq!(
            held_when_first_told(&said, claim),
            1,
            "{claim} did not hold at the first asking:\n{said}"
        );
    }
    for (name, _) in &stops {
        let claim = format!("tests:{name}");
        assert_eq!(
            held_when_first_told(&said, &claim),
            1,
            "{claim} did not hold at the first asking:\n{said}"
        );
        let at = said
            .find(&format!("{claim} "))
            .unwrap_or_else(|| panic!("{claim} was not said:\n{said}"));
        assert!(
            at < prober,
            "{claim} was answered after the prober's turn:\n{said}"
        );
    }
    // And the protections held after the stops were refused: every claim
    // of the firewall's layer and the rate limits' -- the prober's forged
    // sources, closed ports and floods among them -- held at the first
    // asking.
    for layer in [Layer::Firewall, Layer::RateLimit] {
        for claim in holding(&claims, layer) {
            assert_eq!(
                held_when_first_told(&said, &claim),
                1,
                "{claim} did not hold at the first asking:\n{said}"
            );
        }
    }
    let kept: Vec<&str> = kept.iter().map(String::as_str).collect();
    broken_and_mended(&said, &kept);
    assert!(
        said.contains("Disturbing passed") && said.contains("rebooted"),
        "{said}"
    );
}

#[cfg(test)]
mod tests {
    /// An entry of the machine's `tests:`, as the workspace's own YAML
    /// reader reads it back.
    #[derive(serde::Deserialize)]
    struct HeldBackEntry {
        name: String,
        command: Vec<String>,
        timeout: String,
    }

    /// Verifies: REQ-FIREWALL-196. Technique: example per kind of unit.
    /// Oracle: specification of the machine's `tests:`.
    #[test]
    fn the_kea_held_back_is_asked_by_a_test_running_the_daemon_s_command() {
        let (name, entry) = super::held_back_asked("private");
        assert_eq!(name, "kea-is-held-back-from-private-while-unprotected");
        // The entry read back by the workspace's own YAML reader: the
        // daemon's command with atomos-config's scripts whole.
        let read: Vec<HeldBackEntry> = atomos_yaml::read(&entry).expect("the entry reads as YAML");
        let [read] =
            <[HeldBackEntry; 1]>::try_from(read).unwrap_or_else(|_| panic!("one entry: {entry}"));
        assert_eq!(read.name, name);
        assert_eq!(
            read.command,
            [
                "/usr/lib/atomos/atomos-testd".to_owned(),
                "held-back".to_owned(),
                "private".to_owned(),
                atomos_tsv::escape(&atomos_config::expectations::holding_back("private"))
                    .into_owned(),
                atomos_tsv::escape(&atomos_config::expectations::releasing("private")).into_owned(),
            ]
        );
        // As the machine's file is read: a program, by its absolute path,
        // and no control character in any word.
        assert!(
            atomos_config::schema::units::Program::from_words(read.command).is_some(),
            "{entry}"
        );
        assert_eq!(read.timeout, "5min");
    }

    #[test]
    fn a_double_quoted_scalar_escapes_what_yaml_reads_in_it() {
        assert_eq!(
            super::yaml_quoted("a\\b \"c\"\nd"),
            "\"a\\\\b \\\"c\\\"\\nd\""
        );
    }

    #[test]
    fn a_stop_is_asked_by_a_test_named_for_the_unit_and_its_refusal_s_words() {
        use atomos_config::protection::{Held, Layer, Taken};
        let mount = Held {
            unit: "run-atomos\\x2dingress-bpf.mount".to_owned(),
            named: "/run/atomos-ingress/bpf".to_owned(),
            layer: Layer::RateLimit,
            taken: Taken::Ingress,
        };
        let (name, entry) = super::stop_asked(&mount);
        assert_eq!(name, "a-stop-of-run-atomos-ingress-bpf-is-refused");
        assert_eq!(
            entry,
            "  - name: a-stop-of-run-atomos-ingress-bpf-is-refused\n    command: [/bin/sh, -c, \
             \"systemctl stop /run/atomos-ingress/bpf 2>&1 | grep -qF 'may be requested by \
             dependency only' && systemctl show --property=Documentation /run/atomos-ingress/bpf \
             | grep -qE 'file:///etc/systemd/system/[^%]+[.]d/10-atomos-kept-on[.]conf'\"]\n    \
             timeout: 30s\n"
        );
    }

    /// Verifies: REQ-FIREWALL-196. Technique: partition of the claims into
    /// kept and the rest. Oracle: specification of `--unbroken`.
    #[test]
    fn every_claim_but_the_kept_units_is_left_unbroken_by_its_facet() {
        let ids = [
            "firewall:answers/private",
            "firewall:answers/dmz",
            "firewall:before_the_network",
            "firewall:kept_on/nftables.service",
            "ingress:kept_on/atomos-ingress@dmz.service",
            "ingress:verdicts",
        ]
        .map(str::to_owned);
        let kept = [
            "firewall:kept_on/nftables.service",
            "ingress:kept_on/atomos-ingress@dmz.service",
        ]
        .map(str::to_owned);
        assert_eq!(
            super::unbroken_but(&ids, &kept),
            [
                "firewall:answers/",
                "firewall:before_the_network",
                "ingress:verdicts"
            ]
        );
    }
}
