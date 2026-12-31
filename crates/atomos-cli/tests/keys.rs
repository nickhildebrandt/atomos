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

use common::{Workspace, run};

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
    assert!(
        said.contains("Realise the 1 resource(s) users declares"),
        "{said}"
    );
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
            "atomos-resident",
            "atomos-node",
            "atomos-authority",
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

/// Verifies: REQ-BUILD-785. Technique: scenario, fault injection. Oracle:
/// specification (roadmap M15.155: `atomos build` starts the signer beside
/// it, which alone opens the db key and the PCR policy key; the
/// enginesigning review's finding 6).
/// `atomos build` asks the signer it starts for each key, and reads none:
/// a key that is not there is the signer's refusal, naming the request it
/// refused -- never a read of the build's own -- first the db key's
/// certificate, then the PCR policy key's public half.
#[test]
fn atomos_build_asks_the_signer_it_starts_for_each_key() {
    let at = Workspace::new("keys-asked");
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
            "atomos-resident",
            "atomos-node",
            "atomos-authority",
        ],
    );
    let keys = at.join("atomos.project.keys/gw");
    common::signing_keys(&keys);
    let build = || {
        run(
            &at,
            &[
                "build",
                "gw.atomos.yaml",
                "--programs",
                programs.as_str(),
                "--cache",
                "cache",
            ],
            &[],
        )
    };
    let db = at.join("atomos.project.keys/secure-boot-db.key");
    let kept = std::fs::read(&db).expect("the db key");
    std::fs::remove_file(&db).expect("lost");
    let (ok, said) = build();
    assert!(!ok, "{said}");
    assert!(
        said.contains("the signer refused secure-boot-db.certificate: ")
            && said.contains("secure-boot-db.key is not: half of a Secure Boot db key pair"),
        "{said}"
    );
    std::fs::write(&db, kept).expect("put back");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test puts back the key it just wrote, its builder's alone"
    )]
    std::fs::set_permissions(
        &db,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .expect("the builder's alone");
    // Either PCR policy key lost: the signer holds neither, and says which
    // is not there.
    for file in ["pcr-policy.key", "pcr-policy-ready.key"] {
        let policy = keys.join(file);
        let kept = std::fs::read(&policy).expect("the policy key");
        std::fs::remove_file(&policy).expect("lost");
        let (ok, said) = build();
        assert!(!ok, "{said}");
        assert!(
            said.contains(&format!(
                "the signer refused pcr-policy.public: no PCR policy key `{file}` in "
            )),
            "{said}"
        );
        std::fs::write(&policy, kept).expect("put back");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test puts back the key it just wrote, its builder's alone"
        )]
        std::fs::set_permissions(
            &policy,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("the builder's alone");
    }
}

#[test]
fn a_project_begun_by_no_init_is_refused_with_the_command_that_makes_its_db_key() {
    // Decision 0063, Q-405: a project has one Secure Boot db key, for all its
    // machines, which `atomos init` makes in the project's keys directory. A
    // copy of an example was begun by no `init` and has none: its build is
    // refused before anything is fetched, naming the files that belong there
    // (REQ-SIGN-47) and the command that makes them -- which, run exactly as
    // printed, makes them, their directory named in the copy's `.gitignore`
    // as `atomos init` names it, and the build goes past the db key to the
    // machine's PCR policy key, the next it reads. Another machine of the
    // project then signs with the same pair, and its build too goes past the
    // db key.
    let at = Workspace::new("keys-db");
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
    let programs = common::stand_ins(
        &at,
        &[
            "atomos-init",
            "atomos-time",
            "atomos-setup",
            "atomos-power",
            "atomos-node-health",
            "atomos-resident",
            "atomos-node",
            "atomos-authority",
        ],
    );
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
    assert_eq!(printed, "atomos key create secure-boot-db -p office");
    let keys = office.join("atomos.project.keys");
    assert!(!keys.exists(), "a build made keys unasked: {said}");

    let typed: Vec<&str> = printed.split(' ').skip(1).collect();
    let (ok, said) = run(&at, &typed, &[]);
    assert!(ok && said.contains("Secure Boot db key made"), "{said}");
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

/// Verifies: REQ-BUILD-785. Technique: scenario, fault injection. Oracle:
/// specification (the keys directory's own certificate and policy key) and
/// the kernel's module format.
/// The signer beside a build (roadmap M15.155): this program started as a
/// build starts it, `atomos __sign`, answers from the keys it opened
/// itself -- the db certificate in the project's keys directory, the PCR
/// policy keys' public halves in the machine's -- and signs a module handed
/// to it whole, sealed, by the db key, which checks and hashes the module
/// itself. Started without the machine's keys, it refuses what those keys
/// make, saying so. That the build's own process opens no key file is held
/// by the rows of `ci/owners.tsv` that keep `material::secure_boot` and
/// `material::pcr_policy_keys` to the signer and the key commands.
#[test]
fn the_signer_beside_a_build_answers_from_the_keys_it_alone_opened() {
    use atomos_engine::signing::{Error, Signing};

    let at = Workspace::new("keys-signer-beside");
    let project = at.join("atomos.project.keys");
    let keys = project.join("gw");
    common::signing_keys(&keys);
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_atomos"));
    let arguments = [
        "--project-keys".as_ref(),
        project.as_os_str(),
        "--machine-keys".as_ref(),
        keys.as_os_str(),
        "--".as_ref(),
        "atomos key create secure-boot-db".as_ref(),
    ];
    let signing = Signing::beside(program, &arguments, &[]).expect("started");

    let certificate = atomos_cryptography::certificate::Certificate::read_pem(
        std::fs::read_to_string(project.join("secure-boot-db.crt"))
            .expect("laid")
            .as_bytes(),
    )
    .expect("a certificate");
    assert_eq!(
        signing.db().expect("the db certificate").certificate(),
        certificate.der().expect("DER").as_slice()
    );
    let policy = atomos_build_signer::pcr_policy::PolicyKey::new(
        &std::fs::read_to_string(keys.join("pcr-policy.key")).expect("laid"),
    )
    .expect("a policy key");
    assert_eq!(
        signing
            .policy()
            .expect("the policy key's public half")
            .pem(),
        policy.public_pem().expect("public").as_slice()
    );
    // And the `ready` phase's key, beside it, under a purpose of its own.
    let ready = atomos_build_signer::pcr_policy::PolicyKey::new(
        &std::fs::read_to_string(keys.join("pcr-policy-ready.key")).expect("laid"),
    )
    .expect("a policy key");
    assert_eq!(
        signing
            .ready_policy()
            .expect("the `ready` phase's key's public half")
            .pem(),
        ready.public_pem().expect("public").as_slice()
    );
    // The module itself handed, sealed, to the process beside the build,
    // which checked and hashed it there.
    let module = atomos_testkit::machine_code::object_of_64_bits(b"a module");
    let signed = signing.module(&module).expect("signed");
    assert!(signed.starts_with(&module));
    assert!(signed.ends_with(b"~Module signature appended~\n"));
    drop(signing);

    // Without the machine's keys: what the policy key makes is refused,
    // saying why, and the db key still answers.
    let signing = Signing::beside(program, &arguments[..2], &[]).expect("started");
    let refused = signing.policy().expect_err("no policy key");
    assert!(
        matches!(&refused, Error::Refused { why, .. } if why.contains("PCR policy key")),
        "{refused:?}"
    );
    assert!(signing.db().is_ok());
    drop(signing);

    // Without the project's keys: what the db key makes is refused, saying
    // why, and the policy key still answers.
    let signing = Signing::beside(program, &arguments[2..], &[]).expect("started");
    let refused = signing.db().map(|_| ()).expect_err("no db key");
    assert!(
        matches!(&refused, Error::Refused { why, .. } if why.contains("Secure Boot db key")),
        "{refused:?}"
    );
    assert!(signing.policy().is_ok());
}
