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
/// breaker yet: they hold only on a machine with hardware no acceptance test
/// boots -- a graphics card, a sound card, a radio. A list that only gets
/// shorter: one that has its breakers now has to come off it.
const NOT_YET: &[&str] = &[
    "drivers:amd_graphics",
    "drivers:audio",
    "drivers:intel_graphics",
    "drivers:nvidia_graphics",
    "drivers:wifi",
    "networks:wlan",
    "networks:wlan_secret_not_in_image",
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
        .find("are not broken at all:")
        .expect("the specification says which kinds are not broken at all");
    let to = from + SPECIFIED[from..].find(".\n").expect("a sentence");
    kinds.extend(quoted(&SPECIFIED[from..to]));
    kinds
}

/// Every configuration there is to read: each example, each the acceptance
/// tests boot, the prober's, and each block a module's page shows.
fn configurations() -> Vec<(String, atomos_config::Config)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for (directory, extension) in [
        ("examples", "yaml"),
        ("crates/atomos-cli/tests/fixtures", "yaml"),
        ("crates/atomos-cli/src/testing", "yaml"),
        ("docs/modules", "md"),
    ] {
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
            // Every one checks out: a pitfall a page shows is fenced
            // `yaml refused`, which is not read here.
            for (line, block) in blocks {
                let at = format!("{name}:{line}");
                let config = atomos_config::parse(&at, &block)
                    .unwrap_or_else(|error| panic!("{at} does not check out: {error}"));
                found.push((at, config));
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
            // A file the kernel keeps is not one anything writes: its kind
            // says how to break it, and that cannot work.
            let kept_by_the_kernel =
                (kind.starts_with("file-") || kind == "path-is" || kind == "symlink-ends-with")
                    && ["/proc/", "/sys/"]
                        .iter()
                        .any(|kernel| fields[fields.len() - 2].starts_with(kernel));
            if kept_by_the_kernel {
                wanting.insert(format!(
                    "{} ({kind} of a file the kernel keeps), as {name} makes it",
                    claim.id
                ));
                continue;
            }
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

#[test]
fn every_drop_in_a_breaker_writes_is_one_systemd_reads() {
    // A drop-in under a section systemd has no such name for is a file it
    // ignores, and the claim then holds while it is "broken" -- which a
    // rename of the word Service once did to the apps' temporary files.
    const SECTIONS: &[&str] = &[
        "[Unit]",
        "[Service]",
        "[Install]",
        "[Socket]",
        "[Mount]",
        "[Timer]",
        "[Path]",
    ];
    let mut seen = 0;
    for (from, config) in configurations() {
        for claim in derive(&config) {
            let Breaker::Commands { breaks, .. } = &claim.breaker else {
                continue;
            };
            // A unit's drop-in: NetworkManager's files have sections of
            // their own.
            if !breaks.contains("/systemd/system/") || !breaks.contains("printf '[") {
                continue;
            }
            seen += 1;
            let section = breaks
                .split("printf '")
                .nth(1)
                .and_then(|printed| printed.split("\\n").next())
                .unwrap_or_default();
            assert!(
                SECTIONS.contains(&section),
                "{} (from {from}) writes a drop-in under {section:?}: {breaks}",
                claim.id
            );
        }
    }
    assert!(seen > 0, "and some breaker writes one");
}
