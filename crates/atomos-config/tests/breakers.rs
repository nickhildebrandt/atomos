// SPDX-License-Identifier: Apache-2.0

//! Every claim a module makes is shown able to fail (Q-230,
//! [breakers](../../../docs/planning/breakers.md)): broken as its kind is, by
//! its module's commands, or unbreakable and why -- for every module, in every
//! configuration its page shows and in every example.
//!
//! Which kinds the daemon breaks as they are, and which it does not break at
//! all, is the specification's to say (`docs/boot/testd.md`); the daemon is
//! held to the same lines.

mod common;

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, derive, wire};
use common::configurations;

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

#[test]
fn a_kernel_setting_is_broken_by_another_value_it_takes_and_mended_by_its_own() {
    // `sysctl -w` refuses a word for a setting that is a number, and a breaker
    // the kernel refuses breaks nothing: the claim holds while it is "broken".
    // Every value a setting is held at, so that each is seen turned into
    // another.
    let assigned = |command: &str| -> (String, String) {
        let pair = command
            .strip_prefix("sysctl -q -w '")
            .and_then(|rest| rest.strip_suffix('\''))
            .unwrap_or_else(|| panic!("not one assignment: {command}"));
        let (key, value) = pair.split_once('=').expect("key=value");
        (key.to_owned(), value.to_owned())
    };
    let mut held = BTreeSet::new();
    for (from, config) in configurations() {
        for claim in derive(&config) {
            let Breaker::Commands { breaks, mends } = &claim.breaker else {
                continue;
            };
            if !mends.starts_with("sysctl -q -w '") {
                continue;
            }
            let ((key, broken), (again, value)) = (assigned(breaks), assigned(mends));
            assert_eq!(key, again, "{} in {from}", claim.id);
            assert_ne!(
                broken, value,
                "{} in {from}: broken by what it holds",
                claim.id
            );
            assert_eq!(
                broken.parse::<u64>().is_ok(),
                value.parse::<u64>().is_ok(),
                "{} in {from}: {key} held at {value} is broken by {broken}",
                claim.id
            );
            held.insert(value);
        }
    }
    for value in ["0", "1", "2", "3"] {
        assert!(
            held.contains(value),
            "no setting is held at {value}: {held:?}"
        );
    }
}

#[test]
fn a_profile_s_breaker_keeps_and_puts_back_that_profile_s_own_keyfile() {
    // NetworkManager keeps a profile as `<name>.nmconnection` under
    // /etc/NetworkManager/system-connections: a breaker that changes one
    // saves that file first and mends by loading it again, and a file of
    // another name would be nothing to load -- the profile left broken.
    let mut seen = 0;
    for (from, config) in configurations() {
        for claim in derive(&config) {
            let Breaker::Commands { breaks, mends } = &claim.breaker else {
                continue;
            };
            let profile = if let Some(rest) = breaks.split("nmcli connection modify '").nth(1) {
                rest.split('\'').next().unwrap_or_default()
            } else if breaks.starts_with("mv '/etc/NetworkManager/") {
                let Some(rest) = mends.split("nmcli connection up '").nth(1) else {
                    panic!("{} in {from}: {mends}", claim.id);
                };
                rest.split('\'').next().unwrap_or_default()
            } else {
                continue;
            };
            seen += 1;
            let file = format!("'/etc/NetworkManager/system-connections/{profile}.nmconnection'");
            assert!(
                breaks.contains(&file) && mends.contains(&format!("nmcli connection load {file}")),
                "{} in {from}: {breaks} / {mends}",
                claim.id
            );
        }
    }
    assert!(seen > 10, "{seen}");
}

#[test]
fn an_account_s_breakers_do_to_the_account_database_what_they_say() {
    // Run as they are written, against a copy of the four files: the account
    // gone, or its id or its home made another -- and every file put back
    // byte for byte. Nothing but the account named is touched.
    let config = atomos_config::parse(
        "gw.yaml",
        "name: gw\nusers:\n  - name: keeper\n    service: true\n",
    )
    .expect("accepted");
    let at = std::env::temp_dir().join(format!("atomos-accounts-{}", std::process::id()));
    let files = [
        (
            "passwd",
            "root:x:0:0:root:/root:/bin/bash\nkeeper:x:998:998::/nonexistent:/usr/sbin/nologin\n",
        ),
        (
            "shadow",
            "root:*:20000:0:99999:7:::\nkeeper:!:20000::::::\n",
        ),
        ("group", "root:x:0:\nkeeper:x:998:\n"),
        ("gshadow", "root:*::\nkeeper:!::\n"),
    ];
    let run = |command: &str| {
        let command = command
            .replace("/etc/", &format!("{}/etc/", at.display()))
            .replace("/run/", &format!("{}/run/", at.display()));
        let status = std::process::Command::new("sh")
            .args(["-c", &command])
            .status()
            .expect("sh runs");
        assert!(status.success(), "{command}");
    };
    let passwd = || std::fs::read_to_string(at.join("etc/passwd")).expect("readable");
    let mut seen = BTreeSet::new();
    for claim in derive(&config) {
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            continue;
        };
        if !breaks.contains("/etc/passwd") {
            continue;
        }
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(at.join("etc")).expect("made");
        std::fs::create_dir_all(at.join("run")).expect("made");
        for (name, text) in files {
            std::fs::write(at.join("etc").join(name), text).expect("written");
        }
        run(breaks);
        let keeper = passwd()
            .lines()
            .find(|line| line.starts_with("keeper:"))
            .map(str::to_owned);
        let expected = match claim.id.as_str() {
            "users:exists/keeper" | "users:runs_as/keeper" => None,
            "users:service_id/keeper" => {
                Some("keeper:x:4242:998::/nonexistent:/usr/sbin/nologin".to_owned())
            }
            "users:service_home/keeper" => {
                Some("keeper:x:998:998::/broken:/usr/sbin/nologin".to_owned())
            }
            other => panic!("{other} breaks the account database: {breaks}"),
        };
        assert_eq!(keeper, expected, "{}", claim.id);
        assert!(
            passwd().starts_with("root:x:0:0:root:/root:/bin/bash\n"),
            "{}",
            claim.id
        );
        run(mends);
        for (name, text) in files {
            assert_eq!(
                std::fs::read_to_string(at.join("etc").join(name)).expect("readable"),
                text,
                "{}: {name} put back",
                claim.id
            );
        }
        seen.insert(claim.id);
    }
    let _ = std::fs::remove_dir_all(&at);
    assert_eq!(seen.len(), 4, "{seen:?}");
}
