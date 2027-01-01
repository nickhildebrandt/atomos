// SPDX-License-Identifier: Apache-2.0

//! A build's passphrase from the outside: whether it can be had, said
//! before the first step of every command that builds, and once had, what
//! the build makes with it (M3.296, REQ-VAULT-241).

use super::common::vault::project_of_gw;
use super::common::{self, PHRASE, run};
use super::{ADA, as_its_bench, gw_with_a_tunnel, pushed_on};

/// Verifies: CLI-026, REQ-VAULT-241 -- a build of a machine whose vault
/// opens at boot opens the project's vault with the administrator's key,
/// and under `--yes` with no file named for its passphrase it is refused
/// before its first step that writes, naming the flag. Technique: the
/// partition's class a script's run with the passphrase's source unnamed.
/// Oracle: the refusal's words, no step of the key material run, nothing
/// fetched.
pub(super) fn a_build_whose_passphrase_cannot_be_had_is_refused_before_its_first_step() {
    let at = project_of_gw("passphrase-unhad");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    \
         role: consumer\n    address: dhcp\n    \
         socket: pci-0000:00:10.0\n    tagged: false\nvault:\n  unlock: passphrase\n",
    )
    .expect("a configuration");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    // Every input the build reads here there, so that what stops it is the
    // passphrase alone.
    common::signing_keys(&at.join("atomos.project.keys").join("gw"));
    let programs = common::stand_ins_but(&at, &[]);
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "build",
            "gw.atomos.yaml",
            "--programs",
            &programs,
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "the passphrase of your administrator key is typed on a terminal, and --yes says \
             nobody is there to type it: name its file with --passphrase-file <PATH>"
        ),
        "{said}"
    );
    assert!(
        !said.contains("key material"),
        "no step that writes ran: {said}"
    );
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
}

/// Verifies: REQ-VAULT-241 -- every command that builds a machine whose
/// vault opens at boot says before its first step whether the passphrase
/// of the administrator's key can be had: `test`, `install` and `lock
/// update`, as `build` does. Technique: each command of the class that
/// opens the key, a script's run with the passphrase's source unnamed.
/// Oracle: the refusal's words, and nothing made -- no cache, no disk, no
/// lock list.
pub(super) fn every_command_that_builds_is_refused_before_its_first_step_without_the_passphrase() {
    let at = project_of_gw("passphrase-unhad-everywhere");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    \
         role: consumer\n    address: dhcp\n    \
         socket: pci-0000:00:10.0\n    tagged: false\nvault:\n  unlock: passphrase\n",
    )
    .expect("a configuration");
    let (ok, said) = run(&at, &ADA, &[PHRASE, PHRASE]);
    assert!(ok, "{said}");
    pushed_on(&at, "gw", "wan");
    as_its_bench(&at);
    let programs = common::stand_ins_but(&at, &[]);
    let locked = std::fs::read(at.join("atomos.project.lock")).ok();
    // Its way out is the settings', as its install is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let install: Vec<String> = [
        "--yes",
        "install",
        "gw.atomos.yaml",
        "--settings",
        settings.as_str(),
        "--disk",
        "disk=disk.img",
        "--cache",
        "cache",
    ]
    .map(str::to_owned)
    .into();
    let update: Vec<String> = ["--yes", "lock", "update", "--cache", "cache"]
        .map(str::to_owned)
        .into();
    for arguments in [
        [
            "--yes",
            "test",
            "gw.atomos.yaml",
            "--programs",
            programs.as_str(),
            "--cache",
            "cache",
        ]
        .map(str::to_owned)
        .into(),
        install,
        update,
    ] {
        let (ok, said) = run(&at, &arguments, &[]);
        assert!(!ok, "{arguments:?}: {said}");
        assert!(
            said.contains(
                "the passphrase of your administrator key is typed on a terminal, and --yes \
                 says nobody is there to type it: name its file with --passphrase-file <PATH>"
            ),
            "{arguments:?}: {said}"
        );
        for made in ["cache", "disk.img"] {
            assert!(!at.join(made).exists(), "{arguments:?} made {made}: {said}");
        }
        assert_eq!(
            std::fs::read(at.join("atomos.project.lock")).ok(),
            locked,
            "{arguments:?} left the lock list as it was: {said}"
        );
    }
}

/// Verifies: REQ-VAULT-241, CLI-026 -- the passphrase had, a build of a
/// machine whose vault opens at boot goes on past what it checks before
/// its first step: the keys its project's vault lacks made there -- its
/// tunnel's server key among them -- and the vault of its own it carries
/// brought up to date, before it reads its init. Technique: the
/// partition's class a script's run with the passphrase on standard
/// input, stopped at an init it cannot read ([`common::stopping`]), past
/// the vault's work. Oracle: the steps said, in their order, and the
/// refusal naming the init.
pub(super) fn a_build_whose_passphrase_is_had_makes_its_key_material_and_its_own_vault() {
    let at = gw_with_a_tunnel("passphrase-had");
    // Its way out is the settings', as its build is given them (Q-119).
    let settings = common::fixtures::settings_binding_slots(&at, "gw", &["wan"]);
    let mut arguments = vec![
        "--yes".to_owned(),
        "build".to_owned(),
        "gw.atomos.yaml".to_owned(),
        "--settings".to_owned(),
        settings,
    ];
    arguments.extend(common::stopping(&at, "gw.atomos.yaml"));
    let (ok, said) = run(&at, &arguments, &[PHRASE]);
    assert!(!ok, "{said}");
    let steps = [
        "Make ca_root, ca_issuing_gw, wireguard_vpn, receiver_gw in ./atomos.project.vault",
        "Bring the machine's vault",
        common::STOPPED,
    ];
    let at_each: Vec<Option<usize>> = steps.iter().map(|step| said.find(step)).collect();
    assert!(
        at_each.iter().all(Option::is_some) && at_each.is_sorted(),
        "{steps:?} in their order: {said}"
    );
    assert!(!at.join("cache").exists(), "nothing was fetched: {said}");
}
