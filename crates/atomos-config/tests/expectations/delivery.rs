// SPDX-License-Identifier: Apache-2.0

//! What the build delivers: the id a machine keeps and the outputs.

use std::process::Command;

use atomos_config::expectations::{Breaker, Check, Expectation, Level, derive};

use super::config;

/// The claims of the root's, by their names after `target:root/`.
fn of_the_root(source: &str) -> Vec<Expectation> {
    derive(&config(source))
        .into_iter()
        .filter(|expectation| expectation.id.starts_with("target:root/"))
        .collect()
}

#[test]
fn a_machine_booted_from_a_disk_claims_its_root_is_verified_from_its_slot() {
    // Decision 0061: every machine on a disk reads its system from its slot
    // through dm-verity -- that it does, the root hash the signed command
    // line's, the parity in use, the slot the command line names -- and a
    // machine booted over the network, which carries its system (Q-404),
    // claims none of it.
    for source in ["name: gw\n", "name: runner\ntarget: vm\n"] {
        let claims = of_the_root(source);
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "target:root/verified",
                "target:root/hash",
                "target:root/parity",
                "target:root/slot"
            ],
            "{source}"
        );
        for claim in &claims {
            assert_eq!(claim.level, Level::Two, "{}", claim.id);
            assert_eq!(claim.origin.field, "target", "{}", claim.id);
            let Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{}: a command", claim.id);
            };
            assert_eq!(argv[..2], ["bash", "-c"], "{}", claim.id);
            assert!(
                argv[2].starts_with("line=$(cat /proc/cmdline)"),
                "{}",
                argv[2]
            );
        }
        // What can be broken on a running machine is: the command line
        // read, bound over by a copy that names another root or another
        // slot; what the kernel set up at the start is not.
        for (id, word) in [
            ("target:root/hash", "roothash="),
            ("target:root/slot", "systemd.verity_root_data=PARTUUID="),
        ] {
            let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
            let Breaker::Commands { breaks, mends } = &claim.breaker else {
                panic!("{id}: broken by commands");
            };
            assert!(breaks.starts_with(&format!("sed 's/{word}")), "{breaks}");
            assert!(breaks.ends_with("mount --bind /run/atomos-broken-cmdline /proc/cmdline"));
            assert_eq!(
                mends,
                "umount /proc/cmdline && rm /run/atomos-broken-cmdline"
            );
        }
        for id in ["target:root/verified", "target:root/parity"] {
            let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
            assert!(
                matches!(claim.breaker, Breaker::Unbreakable(..)),
                "{id}: {:?}",
                claim.breaker
            );
        }
    }
    assert_eq!(of_the_root("name: gw\ntarget: network_boot\n"), Vec::new());
}

#[test]
#[ignore = "an oracle: needs bash and sed, and the mechanism stage runs it"]
fn the_root_s_claims_are_bash_and_their_breakers_name_another_root() {
    // Every script as bash reads it, and each breaker's copy of a command
    // line as the build writes one: the word changed, and nothing else.
    let line = "atomos.upper_size=50% roothash=ab12 \
                systemd.verity_root_data=PARTUUID=1111 \
                systemd.verity_root_hash=PARTUUID=2222 quiet";
    for claim in of_the_root("name: gw\n") {
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{}: a command", claim.id);
        };
        let read = Command::new("bash")
            .args(["-n", "-c", &argv[2]])
            .status()
            .expect("bash runs");
        assert!(
            read.success(),
            "{} is no script bash reads:\n{}",
            claim.id,
            argv[2]
        );
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            continue;
        };
        let substitution = breaks
            .strip_prefix("sed '")
            .and_then(|rest| rest.split_once("' /proc/cmdline"))
            .map(|(expression, _)| expression)
            .expect("a sed expression");
        let out = Command::new("sed")
            .arg(substitution)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut sed| {
                use std::io::Write as _;
                sed.stdin
                    .take()
                    .expect("its input")
                    .write_all(line.as_bytes())?;
                sed.wait_with_output()
            })
            .expect("sed runs");
        let changed = String::from_utf8(out.stdout).expect("text");
        let (before, after): (Vec<&str>, Vec<&str>) = (
            line.split_whitespace().collect(),
            changed.split_whitespace().collect(),
        );
        assert_eq!(before.len(), after.len(), "{changed}");
        let differ: Vec<(&&str, &&str)> = before
            .iter()
            .zip(&after)
            .filter(|(one, other)| one != other)
            .collect();
        assert_eq!(differ.len(), 1, "{}: {changed}", claim.id);
        assert!(
            differ[0].1.trim_end_matches(['0', '-']).ends_with('='),
            "{}: {changed}",
            claim.id
        );
    }
}

#[test]
fn a_machine_booted_from_a_disk_claims_the_id_it_keeps_on_its_esp() {
    // Q-149: whatever the pools, a machine booted from a disk runs with the
    // ID atomos-init kept on its ESP -- asked at L3, of what atomos-init said.
    for source in [
        "name: gw\n",
        "name: gw\ntarget: installation\n",
        "name: runner\ntarget: vm\n",
    ] {
        let claims = derive(&config(source));
        let claim = claims
            .iter()
            .find(|expectation| expectation.id == "boot:machine_id_kept")
            .unwrap_or_else(|| panic!("no machine ID claim for {source:?}"));
        assert_eq!(claim.check, Check::MachineIdKept, "{source}");
        assert_eq!(claim.level, Level::Three);
        assert_eq!(claim.origin.field, "target");
    }
    // One booted over the network has no ESP to keep it on.
    assert!(
        !derive(&config("name: gw\ntarget: network_boot\n"))
            .iter()
            .any(|expectation| expectation.id == "boot:machine_id_kept")
    );
    // Nothing claims the first-boot unit any more: it never existed.
    assert!(
        !derive(&config("name: gw\n"))
            .iter()
            .any(|expectation| expectation.id.starts_with("first_boot:"))
    );
}

#[test]
fn the_default_output_is_claimed_as_a_default() {
    let expectations = derive(&config("name: gw\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "output:built/uki")
        .expect("the uki claim");
    assert_eq!(claim.origin.line, None, "nothing was written");
    assert!(matches!(claim.check, Check::ArtefactExists { .. }));

    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "output:built/live_installer"),
        "a claim must follow from a declaration"
    );
}

#[test]
fn a_declared_output_carries_its_line() {
    let expectations = derive(&config("name: gw\noutputs:\n  - live_installer\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "output:built/live_installer")
        .expect("the live installer claim");
    assert_eq!(claim.origin.line, Some(3));
}
