// SPDX-License-Identifier: Apache-2.0

//! The claims of what a machine's vault holds, asked of the programs a
//! machine asks them with: an oracle of the mechanism stage's (CONTRIBUTING
//! §5d rule 33), in a target of libtest's, which the stage's group names it
//! by. The vault's other tests, `tests/vault.rs`, run in a network of their
//! own, whose harness is the testkit's.

#[expect(
    dead_code,
    reason = "the vault's project and the passphrase alone: this target runs no command of atomos's"
)]
mod common;

use std::path::Path;

use common::PHRASE;
use common::vault::project_of_gw;

/// What `script` says, and whether it worked, run by the image's `sh` with
/// the vault an image carries and the place a breaker keeps it aside both
/// under `at`: the shell and every tool the script runs the image's,
/// Debian's pinned (decision 0077).
fn asked_of(at: &Path, script: &str) -> bool {
    let script = script
        .replace(
            "/usr/lib/atomos/vault",
            &at.join("vault").display().to_string(),
        )
        .replace(
            "/run/atomos-vault.kept",
            &at.join("kept").display().to_string(),
        );
    atomos_testkit::run::pinned("sh")
        .args(["-c", &script])
        .status()
        .expect("sh runs")
        .success()
}

#[test]
#[ignore = "an oracle: needs the pinned sh, grep, sed, cut, tr and cp, and the mechanism stage runs it"]
fn the_claims_of_what_a_machine_s_vault_holds_hold_broken_and_mended() {
    use atomos_config::expectations::{Breaker, Check, derive};
    use atomos_secret::SecretBox;

    // A machine of a project whose vault is its own: what it refers to, as
    // its build makes it.
    let source = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
                  - name: wan\n    internet: exposed\nmachines:\n  - name: gw\n    instances: one\n";
    let machine = "networks:\n  - network: wan\n    pppoe:\n      \
                   username: ISP-user\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
    let gw = atomos_config::recommended::machine(source, "gw", machine).expect("assembled");
    let claims: Vec<_> = derive(&gw)
        .into_iter()
        .filter(|claim| claim.id.starts_with("vault:holds"))
        .collect();
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(ids, ["vault:holds/isp", "vault:holds_only"]);

    let at = project_of_gw();
    let passphrase: SecretBox<str> = SecretBox::new(Box::from(PHRASE));
    let mut vault =
        atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::DEFAULT)
            .expect("a vault");
    vault
        .put("isp", &SecretBox::new(Box::new(b"line".to_vec())))
        .expect("put");
    std::fs::write(at.path().join("vault"), vault.written().expect("written")).expect("written");

    for claim in &claims {
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{}: {:?}", claim.id, claim.check);
        };
        // As the machine's daemon runs it: the program and its arguments,
        // no shell between unless the claim asks for one.
        let asked = argv
            .iter()
            .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{}: {:?}", claim.id, claim.breaker);
        };
        assert!(asked_of(at.path(), &asked), "{} does not hold", claim.id);
        assert!(
            asked_of(at.path(), breaks),
            "{}: the breaker failed",
            claim.id
        );
        assert!(
            !asked_of(at.path(), &asked),
            "{} held while broken",
            claim.id
        );
        assert!(
            asked_of(at.path(), mends),
            "{}: the mender failed",
            claim.id
        );
        assert!(
            asked_of(at.path(), &asked),
            "{} does not hold mended",
            claim.id
        );
    }
    // And a vault that holds another machine's secret is not this one's.
    vault
        .put("tsig", &SecretBox::new(Box::new(b"zone".to_vec())))
        .expect("put");
    std::fs::write(at.path().join("vault"), vault.written().expect("written")).expect("written");
    let Check::CommandSucceeds { argv } = &claims[1].check else {
        panic!("a command");
    };
    let asked = argv
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        !asked_of(at.path(), &asked),
        "another machine's entry went unseen"
    );
}
