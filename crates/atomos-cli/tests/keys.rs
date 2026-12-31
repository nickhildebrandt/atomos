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

use std::path::Path;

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
    // fetched, naming the key and the command that makes it for the machine,
    // never a UKI without it; and that command never makes one over one
    // that is there.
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
                "`{file}` is not in ./atomos.project.keys/gw: every image of the machine signs \
                 its PCR policy with it"
            )),
            "{said}"
        );
        assert!(
            said.contains("`atomos key create pcr-policy --machine gw` makes it"),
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
/// a key that is there and no key is the signer's refusal, naming the
/// request it refused -- never a read of the build's own -- first the db
/// key's certificate, then the PCR policy key's public half. A key that is
/// not there is said before the signer is asked, by what the build looks
/// for before anything (REQ-BUILD-801), which opens no key.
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
    // Not there: said before the signer is asked, with its way out.
    std::fs::remove_file(&db).expect("lost");
    let (ok, said) = build();
    assert!(!ok, "{said}");
    assert!(
        said.contains("what the build needs is not all there")
            && said.contains("secure-boot-db.key is not: half of a Secure Boot db key pair"),
        "{said}"
    );
    // There, and no key: the signer's refusal, naming the request.
    std::fs::write(&db, b"not a key\n").expect("no key");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own stand-in for the key, its builder's alone"
    )]
    std::fs::set_permissions(
        &db,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .expect("the builder's alone");
    let (ok, said) = build();
    assert!(!ok, "{said}");
    assert!(
        said.contains("the signer refused secure-boot-db.certificate: the Secure Boot db key in "),
        "{said}"
    );
    std::fs::write(&db, kept).expect("put back");
    // Either PCR policy key there and no key: the signer holds neither, and
    // says which is none.
    for file in ["pcr-policy.key", "pcr-policy-ready.key"] {
        let policy = keys.join(file);
        let kept = std::fs::read(&policy).expect("the policy key");
        std::fs::write(&policy, b"not a key\n").expect("no key");
        let (ok, said) = build();
        assert!(!ok, "{said}");
        assert!(
            said.contains("the signer refused pcr-policy.public: ")
                && said.contains(&format!("{file} is no PCR policy key")),
            "{said}"
        );
        std::fs::write(&policy, kept).expect("put back");
    }
}

#[test]
fn a_project_begun_by_no_init_is_refused_with_the_command_that_makes_its_db_key() {
    // Decision 0063, Q-405: a project has one Secure Boot db key, for all its
    // machines, which `atomos init` makes in the project's keys directory. A
    // copy of an example was begun by no `init` and has none: its build is
    // refused before anything is fetched, naming the files that belong there
    // (REQ-SIGN-47) and the command that makes them, and at once the
    // machine's PCR policy keys, which it lacks too (REQ-BUILD-801) -- the
    // command, run exactly as printed, makes the pair, its directory named in
    // the copy's `.gitignore` as `atomos init` names it, and the build then
    // names the PCR policy keys alone. Another machine of the project signs
    // with the same pair, and its build too names its own keys alone.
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
    let policy =
        "`pcr-policy.key` and `pcr-policy-ready.key` are not in office/atomos.project.keys";
    assert!(said.contains(&format!("{policy}/gw: ")), "{said}");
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
    assert!(said.contains(&format!("{policy}/gw: ")), "{said}");

    let (ok, said) = build("desk");
    assert!(!ok, "{said}");
    assert!(!said.contains("no Secure Boot db key"), "{said}");
    assert!(said.contains(&format!("{policy}/desk: ")), "{said}");
}

/// The laptop example's project, its one desktop machine, `kq7zvx`, given
/// two machines before it, `gw` and `files`, in `at`: a project `atomos
/// init` began for its first machine, named after the project -- `laptop`
/// -- which the person then replaced by these three, as realuse-r1's office
/// was. Its first administrator admitted and its vault made, with the
/// choices written that apply from the admission on, and the laptop's
/// versions by stick acknowledged. Its keys as such a
/// project holds them: the project's db key, the PCR policy keys init made
/// for `laptop`, and those of `gw` and `kq7zvx`, made for each; `files`
/// has none.
fn three_machines(at: &Path) {
    let example = Path::new("../../examples/laptop-desktop");
    let project = std::fs::read_to_string(example.join("atomos.project.yaml"))
        .expect("the example's project");
    let (one, three) = (
        "machines:\n  - name: kq7zvx\n    instances: one\n",
        "machines:\n  - name: gw\n    instances: one\n  - name: files\n    instances: one\n  - \
         name: kq7zvx\n    instances: one\n",
    );
    assert!(project.contains(one), "{project}");
    std::fs::write(at.join("atomos.project.yaml"), project.replace(one, three))
        .expect("the project");
    std::fs::copy(
        example.join("kq7zvx.atomos.yaml"),
        at.join("kq7zvx.atomos.yaml"),
    )
    .expect("the desktop");
    for machine in ["gw", "files"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
    }
    common::founding::founded(at);
    atomos_config::recommended::write(at).expect("its choices written");
    // The laptop on no network of the project's: its versions by stick.
    common::administrator::acknowledging(at, "kq7zvx.atomos.yaml", common::fixtures::BY_STICK);
    for machine in ["laptop", "gw", "kq7zvx"] {
        common::signing_keys(&at.join("atomos.project.keys").join(machine));
    }
}

/// Every file and directory under `at`, by its path, with the bytes of each
/// file: what a command that writes nothing leaves as it was.
fn everything_in(at: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
    let mut found = std::collections::BTreeMap::new();
    let mut waiting = vec![at.to_path_buf()];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory).expect("listed") {
            let path = entry.expect("an entry").path();
            let kind = std::fs::symlink_metadata(&path).expect("looked at");
            if kind.is_dir() {
                waiting.push(path.clone());
                found.insert(path, None);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).expect("read");
                found.insert(path, Some(bytes));
            } else {
                found.insert(path, None);
            }
        }
    }
    found
}

/// The machines each line of a build's refusal of what it needs names, in
/// the order of its lines: one entry a line, the names as the line gives
/// them.
fn refused_of(said: &str) -> Vec<&str> {
    said.lines()
        .skip_while(|line| !line.contains("what the build needs is not all there"))
        .skip(1)
        .map_while(|line| line.strip_prefix("  "))
        .map(|line| {
            let line = line.trim_start();
            line.split_once(": ").map_or(line, |(machines, _)| machines)
        })
        .collect()
}

/// Verifies: REQ-BUILD-801, REQ-BUILD-802, REQ-BUILD-803. Technique:
/// scenario -- realuse-r1's office: three machines, the second without its
/// PCR policy keys, whose first machine's `atomos init` made under the name
/// the project no longer lists, the third a desktop without the atomos
/// Manual, its administrator admitted and its vault made -- then each input
/// put back in turn (the breakers). Oracle: what each machine's build reads
/// (`build::provided`), and the directory left byte for byte as it was:
/// the project's vault, its copies and its keys among it, nobody asked.
#[test]
fn a_build_names_every_machine_s_missing_input_at_once_and_validate_says_them_as_valid() {
    let at = Workspace::new("keys-provided");
    // Its vault what a build that went on would ask the passphrase of and
    // bring up to date first: the project's derived keys, each machine's
    // vault.
    three_machines(&at);
    // Every program of atomos's own, and the atomos Desktop; no Manual.
    let programs = common::stand_ins_but(&at, &[]);
    let desktop = Path::new(&programs).join("desktop");
    std::fs::create_dir(&desktop).expect("the Desktop's tree");
    let build = || {
        run(
            &at,
            &[
                "--yes",
                "build",
                "--programs",
                programs.as_str(),
                "--cache",
                "cache",
            ],
            &[common::PHRASE],
        )
    };
    let before = everything_in(&at);
    let vault = at.join("atomos.project.vault");
    assert!(
        matches!(before.get(&vault), Some(Some(_))),
        "a vault to keep as it is: {before:?}"
    );
    let (ok, said) = build();
    assert!(!ok, "{said}");
    assert!(!said.contains("passphrase:"), "nobody was asked: {said}");
    let (files, manual) = (
        "files: `pcr-policy.key` and `pcr-policy-ready.key` are not in \
         ./atomos.project.keys/files: every image of the machine signs its PCR policy with them, \
         and an installed machine opens what it sealed only under the key it sealed it to \
         (decision 0065). `atomos init` made the PCR policy keys of the project's first machine, \
         laptop, in ./atomos.project.keys/laptop, and the project lists no machine of that name: \
         `mv ./atomos.project.keys/laptop ./atomos.project.keys/files` gives them to files",
        format!(
            "kq7zvx: the atomos Manual is not in {programs}, where this atomos takes its \
             programs from (--programs, or beside it): a working copy builds it with `{}`, and \
             target/release/manual belongs into {programs}",
            atomos_programs::BUILT_BY
        ),
    );
    assert!(said.contains(files), "{said}");
    assert!(said.contains(&manual), "{said}");
    // gw lacks nothing, and is named on no line.
    assert_eq!(refused_of(&said), ["files", "kq7zvx"], "{said}");
    // Built, brought up to date and collected nothing: no cache, no key,
    // the project's vault, its copies and its keys as they were.
    assert_eq!(everything_in(&at), before, "{said}");

    // `validate` says the same of each, the configuration valid: beside
    // the tests' `atomos`, which has no programs beside it, the Manual is
    // not either.
    let (ok, said) = run(&at, &["validate"], &[common::PHRASE]);
    assert!(ok, "{said}");
    let policy = common::summary::report_line(&said, "PCR policy keys");
    assert!(
        common::says_whole(&policy, files.trim_start_matches("files: ")),
        "{policy}"
    );
    let lacking = common::summary::report_line(&said, "atomos Manual");
    assert!(
        lacking.starts_with("the atomos Manual is not in ") && lacking.contains("`cargo xtask"),
        "{lacking}"
    );
    assert_eq!(everything_in(&at), before, "{said}");

    // Each put back, and its line goes: the keys moved as said, then the
    // Manual laid.
    common::moved(
        &at.join("atomos.project.keys/laptop"),
        &at.join("atomos.project.keys/files"),
    );
    let (ok, said) = build();
    assert!(!ok, "{said}");
    assert_eq!(refused_of(&said), ["kq7zvx"], "{said}");
    assert!(said.contains(&manual), "{said}");
    let (ok, said) = run(&at, &["validate"], &[common::PHRASE]);
    assert!(ok, "{said}");
    assert!(!said.contains("PCR policy keys"), "{said}");
    assert!(
        common::summary::report_line(&said, "atomos Manual").starts_with("the atomos Manual"),
        "{said}"
    );
    common::moved(
        &at.join("atomos.project.keys/kq7zvx"),
        &at.join("atomos.project.keys/kq7zvx-away"),
    );
    std::fs::create_dir(Path::new(&programs).join("manual")).expect("the Manual laid");
    let (ok, said) = build();
    assert!(!ok, "{said}");
    assert_eq!(refused_of(&said), ["kq7zvx"], "{said}");
    assert!(!said.contains("atomos Manual"), "{said}");
    assert!(
        said.contains(
            "kq7zvx: `pcr-policy.key` and `pcr-policy-ready.key` are not in \
             ./atomos.project.keys/kq7zvx: "
        ),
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
