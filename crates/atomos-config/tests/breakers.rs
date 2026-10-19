// SPDX-License-Identifier: Apache-2.0

//! Every claim a module makes is shown able to fail (Q-230,
//! [breakers](../../../docs/planning/breakers.md)): broken as its kind is, by
//! its module's commands, or unbreakable and why -- for every module, in every
//! configuration its page shows and in every example.
//!
//! Which kinds the daemon breaks as they are, and which it does not break at
//! all, is the specification's to say (`docs/boot/testd.md`); the daemon is
//! held to the same lines.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_config::expectations::{Breaker, derive, wire};

const SPECIFIED: &str = include_str!("../../../docs/boot/testd.md");

/// The claims, by what their id says before its first `/`, that have no
/// breaker yet: they hold only on a machine on its wires, with its disks,
/// which the breaking run does not boot yet. A list that only gets shorter --
/// one that has its breakers now has to come off it.
const NOT_YET: &[&str] = &[
    "dns:answers_for_the_world",
    "dns:reaches",
    "dns:refuses_rebinding",
    "dns:the_machine_asks_whoever_answers",
    "drivers:amd_graphics",
    "drivers:audio",
    "drivers:intel_graphics",
    "drivers:nvidia_graphics",
    "drivers:wifi",
    "dyndns:given",
    "dyndns:learns",
    "dyndns:reads",
    "firewall:group_rate",
    "firewall:group_rate_counts",
    "firewall:member_rate",
    "firewall:member_rate_counts",
    "firewall:narrowed",
    "firewall:only",
    "firewall:rate",
    "firewall:rate_counts",
    "kiosk:as",
    "kiosk:display",
    "kiosk:hardened",
    "kiosk:running",
    "kiosk:shows",
    "networks:address",
    "networks:configured",
    "networks:pppoe_authentication",
    "networks:pppoe_secret_not_in_image",
    "networks:pppoe_session",
    "networks:pppoe_user",
    "networks:public",
    "networks:secret_from_vault",
    "networks:up",
    "networks:vlan",
    "networks:wlan",
    "networks:wlan_secret_not_in_image",
    "services:isolated",
    "services:runs_as",
    "storage:disks",
    "storage:encrypted",
    "storage:exists",
    "storage:integrity",
    "storage:mounted",
    "storage:subvol",
    "time:answers",
    "vault:held_open",
    "vault:known_to_networkmanager",
    "vault:not_opened_halts",
    "vault:opened_by",
    "wireguard:keyed",
    "wireguard:listens",
    "wireguard:peer",
    "wireguard:routed",
    "wireguard:up",
];

/// The words in backticks.
fn quoted(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// The kinds the daemon breaks as they are, from the specification's table,
/// and those it says it does not break.
fn needing_no_module() -> BTreeSet<&'static str> {
    let mut kinds: BTreeSet<&str> = SPECIFIED
        .lines()
        .skip_while(|line| *line != "| Kind | Broken by |")
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .flat_map(|line| quoted(line.split('|').nth(1).unwrap_or_default()))
        .collect();
    let from = SPECIFIED
        .find("are not broken here:")
        .expect("the specification says which kinds are not broken here");
    let to = from + SPECIFIED[from..].find(".\n").expect("a sentence");
    kinds.extend(quoted(&SPECIFIED[from..to]));
    kinds
}

/// Every configuration there is to read: each example, and each block a
/// module's page shows that checks out.
fn configurations() -> Vec<(String, atomos_config::Config)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for (directory, extension) in [("examples", "yaml"), ("docs/modules", "md")] {
        let mut files: Vec<PathBuf> = std::fs::read_dir(root.join(directory))
            .expect("a directory of configurations")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|found| found == extension))
            .collect();
        files.sort();
        for file in files {
            let text = std::fs::read_to_string(&file).expect("readable");
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            let blocks: Vec<(usize, String)> = if extension == "yaml" {
                vec![(1, text)]
            } else {
                yaml_blocks(&text)
            };
            for (line, block) in blocks {
                // A pitfall a page shows is refused, and makes no claims.
                if let Ok(config) = atomos_config::parse(&format!("{name}:{line}"), &block) {
                    found.push((format!("{name}:{line}"), config));
                }
            }
        }
    }
    found
}

/// The ```` ```yaml ```` blocks of a page, each with the line it starts on.
fn yaml_blocks(page: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut lines = page.lines().enumerate();
    while let Some((number, line)) = lines.next() {
        if line.trim() != "```yaml" {
            continue;
        }
        let block: Vec<&str> = lines
            .by_ref()
            .map(|(_, line)| line)
            .take_while(|line| line.trim() != "```")
            .collect();
        blocks.push((number + 1, block.join("\n")));
    }
    blocks
}

#[test]
fn every_claim_of_every_module_is_broken_by_its_kind_by_its_module_or_says_why_not() {
    let by_the_daemon = needing_no_module();
    let configurations = configurations();
    assert!(configurations.len() > 50, "{}", configurations.len());
    let mut wanting = BTreeSet::new();
    let mut still_wanting = BTreeSet::new();
    for (name, config) in &configurations {
        for claim in derive(config) {
            if !matches!(claim.breaker, Breaker::OfItsKind) {
                continue;
            }
            let line = wire::write(std::slice::from_ref(&claim));
            let fields: Vec<&str> = line.trim_end().split('\t').collect();
            // A claim about what is not built is broken as the claim inside it.
            let kind = match fields[3] {
                "unbuilt" => fields[5],
                kind => kind,
            };
            if by_the_daemon.contains(kind) {
                continue;
            }
            let family = claim.id.split('/').next().unwrap_or_default().to_owned();
            if NOT_YET.contains(&family.as_str()) {
                still_wanting.insert(family);
            } else {
                wanting.insert(format!("{} ({kind}), as {name} makes it", claim.id));
            }
        }
    }
    assert!(
        wanting.is_empty(),
        "{} claim(s) whose kind the daemon does not break and whose module says nothing:\n{}",
        wanting.len(),
        wanting.into_iter().collect::<Vec<_>>().join("\n")
    );
    let given: Vec<&&str> = NOT_YET
        .iter()
        .filter(|family| !still_wanting.contains(**family))
        .collect();
    assert!(
        given.is_empty(),
        "these have their breakers now, or are made no more: take them off NOT_YET: {given:?}"
    );
}
