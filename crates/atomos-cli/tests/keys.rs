// SPDX-License-Identifier: Apache-2.0

//! What the operator sees of a build's key material, through the binary.
//!
//! The library half is tested where it lives — the material itself in
//! `atomos-engine`, the directory in this crate's own unit tests. What is left
//! is the part with a person in front of it, and one property of it matters
//! more than the rest: **`atomos validate` must not leave a private key
//! anywhere.** A configuration is read on machines that are not allowed to hold
//! one, and a check that quietly made a key would be a check nobody could run
//! on a laptop.

#[expect(
    dead_code,
    reason = "the helpers of the targets that boot what they build"
)]
mod common;

use common::{PHRASE, Workspace, run};

/// `atomos validate` of `gw`, with the settings
/// [`project_with_a_generated_key`] writes beside it.
const VALIDATE: &[&str] = &[
    "validate",
    "gw.atomos.yaml",
    "--settings",
    "gw.settings.yaml",
];

/// A directory of this test's own, with a project of one machine that asks
/// for a key.
fn project_with_a_generated_key(name: &str) -> Workspace {
    let at = Workspace::new(&format!("keys-{name}"));
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 30\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: private\n    role: provider\nusers:\n  - name: nick\n    service: false\nssh:\n  reachable_from: \
         [private]\n  users:\n    - user: nick\n      keys: [generate]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    // Its network is the settings', as its build is given them (Q-119):
    // what it is validated with.
    common::fixtures::settings_binding_slots(&at, "gw", &["private"]);
    at
}

#[test]
fn validating_a_configuration_leaves_no_key_behind() {
    let at = project_with_a_generated_key("validate");

    let (ok, said) = run(&at, VALIDATE, &[]);
    assert!(ok, "{said}");
    assert!(
        !at.join("atomos.project.keys").exists(),
        "validate made a key directory: {said}"
    );
    // And it planned the account anyway, rather than refusing a configuration
    // it cannot make a key for.
    let (ok, said) = run(&at, &[VALIDATE, &["--plan"][..]].concat(), &[]);
    assert!(ok, "{said}");
    assert!(said.contains("Create user account: nick"), "{said}");
}

#[test]
fn a_generated_key_is_named_among_the_claims_this_image_answers() {
    // The other end of the same feature: the machine is asked, once it is
    // running, whether the account really does have a generated key on it.
    let at = project_with_a_generated_key("claims");
    let (ok, said) = run(&at, &[VALIDATE, &["--expectations"][..]].concat(), &[]);
    assert!(ok, "{said}");
    assert!(said.contains("ssh:generated_key/nick"), "{said}");
}

/// Verifies: REQ-SIGN-82. Technique: decision-table. Oracle: specification.
#[test]
fn a_build_without_the_machine_s_pcr_policy_keys_is_refused_and_makes_none() {
    // Decision 0065: a machine's PCR policy keys are never made by a build
    // -- one made where the machine's was lost would ship an update no
    // installed machine opens its sealed secrets under, or no person signs
    // in under -- and a build without either is refused before anything is
    // fetched, naming the key and the command that makes it, never a UKI
    // without it; and that command never makes one over one that is there.
    let at = Workspace::new("keys-policy");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    let programs = common::stand_ins(
        &at,
        &[
            "atomos-init",
            "atomos-time",
            "atomos-setup",
            "atomos-power",
            "atomos-node-health",
        ],
    );
    let keys = at.join("atomos.project.keys/gw");
    let build = |more: &[&str]| {
        let mut arguments = vec!["build"];
        arguments.extend_from_slice(more);
        arguments.extend(["--programs", programs.as_str(), "--cache", "cache"]);
        run(&at, &arguments, &[])
    };
    for file in ["pcr-policy.key", "pcr-policy-ready.key"] {
        common::signing_keys(&keys);
        let policy = keys.join(file);
        std::fs::remove_file(&policy).expect("lost");
        let (ok, said) = build(&["gw.atomos.yaml"]);
        assert!(!ok, "{file}: {said}");
        assert!(
            said.contains(&format!(
                "no PCR policy key `{file}` in ./atomos.project.keys/gw: "
            )),
            "{said}"
        );
        assert!(
            said.contains("`atomos key create pcr-policy --machine <name>` makes "),
            "{said}"
        );
        assert!(!policy.exists(), "a build made one unasked: {said}");
    }

    // Asked for where both are: refused, the keys as they were.
    common::signing_keys(&keys);
    let kept = ["pcr-policy.key", "pcr-policy-ready.key"]
        .map(|file| std::fs::read(keys.join(file)).expect("kept"));
    let (ok, said) = run(
        &at,
        &["key", "create", "pcr-policy", "--machine", "gw"],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("are never replaced"), "{said}");
    assert_eq!(
        ["pcr-policy.key", "pcr-policy-ready.key"]
            .map(|file| std::fs::read(keys.join(file)).expect("kept")),
        kept
    );
}

/// A copy of an example in `at`, `office`, of two machines, gw and desk,
/// begun by no `atomos init`: no keys and no vault.
fn an_office_begun_by_no_init(at: &Workspace) -> std::path::PathBuf {
    let office = at.join("office");
    std::fs::create_dir(&office).expect("the copy's directory");
    std::fs::write(
        office.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n  - name: desk\n    instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "desk"] {
        std::fs::write(
            office.join(format!("{machine}.atomos.yaml")),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&office).expect("its choices written");
    office
}

#[test]
fn a_project_begun_by_no_init_is_refused_with_the_command_that_makes_its_db_key() {
    // Decision 0063, Q-405, crypto-policy section 3.6: a project has one
    // Secure Boot key set, for all its machines, which `atomos init` makes
    // in the project's keys directory. A copy of an example was begun by no
    // `init` and has none: its build is refused before anything is fetched,
    // naming the files that belong there (REQ-SIGN-47) and the command that
    // makes them -- which, run exactly as printed, is refused while the
    // project has no vault to keep the set's PK and KEK, and once it has
    // one makes the set, its directory named in the copy's `.gitignore` as
    // `atomos init` names it; the build goes past the db key to the
    // machine's PCR policy key, the next it reads. Another machine of the
    // project then signs with the same set, and its build too goes past the
    // db key.
    let at = Workspace::new("keys-db");
    let office = an_office_begun_by_no_init(&at);
    // Every program an image takes: the project's administrator, admitted
    // for the vault the key set's PK and KEK are kept in, makes it one that
    // takes updates, whose programs the build asks for before its keys.
    let programs = common::stand_ins_but(&at, &[]);
    let build = |machine: &str| {
        run(
            &at,
            &[
                "build",
                &format!("office/{machine}.atomos.yaml"),
                "--programs",
                programs.as_str(),
                "--cache",
                "cache",
            ],
            &[],
        )
    };

    let (ok, said) = build("gw");
    assert!(!ok, "{said}");
    assert!(
        said.contains("no Secure Boot db key in office/atomos.project.keys, the project's keys: ")
            && said.contains("`secure-boot-db.key` and `secure-boot-db.crt` belong there"),
        "{said}"
    );
    let printed = said
        .split('`')
        .find(|quoted| quoted.starts_with("atomos key create "))
        .unwrap_or_else(|| panic!("no command named: {said}"));
    assert_eq!(printed, "atomos key create secure-boot -p office");
    let keys = office.join("atomos.project.keys");
    assert!(!keys.exists(), "a build made keys unasked: {said}");

    let typed: Vec<&str> = printed.split(' ').skip(1).collect();
    let (ok, said) = run(&at, &typed, &[]);
    assert!(
        !ok && said.contains("there is no vault at office/atomos.project.vault"),
        "{said}"
    );
    assert!(
        !keys.exists(),
        "a set made with no vault to keep it: {said}"
    );
    let (ok, said) = run(
        &at,
        &[
            "admin",
            "init",
            "office/atomos.project.yaml",
            "ada",
            "--mail",
            "ada@example.org",
        ],
        &[PHRASE, PHRASE],
    );
    assert!(ok, "{said}");
    let (ok, said) = run(&at, &typed, &[PHRASE]);
    assert!(ok && said.contains("Secure Boot key set made"), "{said}");
    // The private key never where git takes it: the keys directory named in
    // the copy's `.gitignore`, by the line `atomos init` writes.
    assert_eq!(
        common::summary::report_line(&said, ".gitignore"),
        "/atomos.project.keys/",
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(office.join(".gitignore")).expect("written"),
        "# The private halves of the keys atomos makes.\n/atomos.project.keys/\n"
    );
    let (ok, said) = build("gw");
    assert!(!ok, "{said}");
    assert!(!said.contains("no Secure Boot db key"), "{said}");
    assert!(
        said.contains("no PCR policy key `pcr-policy.key` in office/atomos.project.keys/gw: "),
        "{said}"
    );

    let (ok, said) = build("desk");
    assert!(!ok, "{said}");
    assert!(!said.contains("no Secure Boot db key"), "{said}");
    assert!(
        said.contains("no PCR policy key `pcr-policy.key` in office/atomos.project.keys/desk: "),
        "{said}"
    );
}
