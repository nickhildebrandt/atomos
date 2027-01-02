// SPDX-License-Identifier: Apache-2.0

//! The two kinds of account, and the line that picks which.
//!
//! A person's account and a service user are the same mechanism and different
//! decisions (§12b). What is worth testing is that the marker really decides all
//! six of them — a service user whose shell was quietly defaulted is an account
//! somebody can log into — and that the service which runs as one actually does.

mod common;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::sources::Sources;

use common::files::line;
use common::sandboxes::Nothing;

/// The project the machines here are of: its domain, the network a machine
/// runs, and the one it goes out by.
const PROJECT: &str = "\
domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 30
  - name: wan
    internet: exposed
";

const A_SERVICE_AND_ITS_USER: &str = "\
networks:
  - network: private
    role: provider
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
    service: false
  - name: backups
    service: true
ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada@somewhere\"
pools:
  - name: data
    disks: 1
    datasets:
      - name: nightly
        path: /srv/nightly
vault:
  unlock: tpm
";

#[test]
fn the_marker_decides_six_things_and_the_account_shows_all_of_them() {
    let image = common::build_on(PROJECT, A_SERVICE_AND_ITS_USER, &Nothing);

    let passwd = line(&image, "/etc/passwd", "backups");
    let group = line(&image, "/etc/group", "backups");
    let shadow = line(&image, "/etc/shadow", "backups");

    let uid: u32 = passwd[2].parse().expect("an id");
    assert!((100..1000).contains(&uid), "a system id: {uid}");
    assert_eq!(passwd[3], group[2], "a group of its own");
    assert_eq!(group[3], "", "with nobody else in it");
    assert_eq!(shadow[1], "!", "no password, and none possible");
    assert_eq!(passwd[6], "/usr/sbin/nologin", "no login shell");
    assert_eq!(passwd[5], "/nonexistent", "no home");
    assert!(
        !image.exists("/home/backups"),
        "and nothing was made for it to live in"
    );
}

#[test]
fn a_person_beside_it_is_still_a_person() {
    // The marker is per account, not per file: one line of a configuration does
    // not change what the account above it is.
    let image = common::build_on(PROJECT, A_SERVICE_AND_ITS_USER, &Nothing);

    let passwd = line(&image, "/etc/passwd", "ada");
    assert_eq!(passwd[6], "/bin/bash");
    assert!(passwd[5].starts_with("/home/ada"));
    assert!(image.exists("/etc/atomos/ssh/ada"));
}

#[test]
fn the_step_says_which_kind_it_is_making() {
    // And two accounts that differ only in the marker are two different steps:
    // six decisions hang off it, so a cache that answered one with the other
    // would produce an account somebody can log into (§13).
    let key = |source: &str| {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let step = plan::steps_of(&plan, atomos_modules::users::ID)
            .first()
            .copied()
            .expect("one step")
            .clone();
        (step.step.summary.clone(), step.key)
    };

    let (person, person_key) = key("users:\n  - name: backups\n    service: false\n");
    let (service, service_key) = key("users:\n  - name: backups\n    service: true\n");

    assert_eq!(person, "Create user account: backups");
    assert_eq!(service, "Create service account: backups");
    assert_ne!(person_key, service_key);
}

#[test]
fn an_account_keeps_its_id_when_another_goes() {
    // Q-125: the id is in the step, and removing one account does not change
    // the other's -- so its files on a pool stay its own.
    let step_of = |source: &str| {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::users::ID)
            .into_iter()
            .find(|step| step.step.summary == "Create user account: grace")
            .expect("grace's step")
            .clone()
    };
    let both =
        step_of("users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n");
    let alone = step_of("users:\n  - name: grace\n    service: false\n");
    assert_eq!(
        both.step.inputs.get("id").map(String::as_str),
        Some("47091")
    );
    assert_eq!(both.step.inputs.get("id"), alone.step.inputs.get("id"));
}

#[test]
fn a_step_for_a_kind_that_does_not_exist_is_refused() {
    // An account is a person's or a service's, and a step saying something else
    // did not come from the planner. Refused rather than treated as a person,
    // which would be six decisions taken by a fallback.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::users::Users.run(
        &Step::new(
            atomos_modules::users::ID,
            "create something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("name", "nobody")
        .with("kind", "cat")
        .with("shell", "/bin/bash")
        .with("id", "1000")
        .with("groups", "")
        .with("keys", ""),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("an account is a person's or a service's");
    };
    assert!(
        error.to_string().contains("\"cat\""),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_persons_keys_are_a_step_of_their_own_and_no_keys_are_no_step() {
    // A key is what an operator changes most about an account, so it is a
    // step of its own, after every account (Q-106) -- and an account with no
    // keys has nothing to put there.
    let config = common::on(
        PROJECT,
        "\
vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
    service: false
  - name: grace
    service: false
ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs one
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIt two
",
    );
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let summaries: Vec<&str> = plan::steps_of(&plan, atomos_modules::users::ID)
        .into_iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(
        summaries,
        [
            "Create user account: ada",
            "Create user account: grace",
            "Authorize SSH keys for ada: 2 keys",
            "Lay who may sign in"
        ]
    );
}

/// Verifies: REQ-SEC-287 (the table every way in judges by is the one the
/// configuration derives). Technique: scenario -- a role that names the
/// machine, held by a group its person joins. Oracle: round trip -- the
/// file the image carries, header and all, reads back as the machine's
/// table.
#[test]
fn the_table_of_who_may_sign_in_is_laid_as_derived_and_reads_back() {
    use atomos_access::sign_in::{IN_IMAGE, Table};

    let blocks = format!(
        "{PROJECT}roles:\n  - name: household\n    sign_in:\n      machines: [gw]\n    groups: \
         [developers]\n"
    );
    let source = A_SERVICE_AND_ITS_USER.replacen(
        "  - name: ada\n    service: false\n",
        "  - name: ada\n    service: false\n    groups: [developers]\n",
        1,
    );
    let config = common::on(&blocks, &source);
    let image = common::build_config(&config, &Nothing);
    let laid = common::files::text(&image, IN_IMAGE);
    assert_eq!(
        Table::read(laid.as_bytes()),
        Ok(config.sign_in.table.clone())
    );
    assert!(
        laid.contains("\nrole household atomos.project.yaml:"),
        "{laid}"
    );
}

/// Verifies: REQ-SEC-27 (a role held by the project's own group without
/// Identity: the coordinator's ruling of the signinrule review's decision
/// 1). Technique: scenario -- a role held by `developers`, which no Debian
/// image has, joined by the machine's person; validated and built.
/// Oracle: specification -- the group made in a step before the accounts,
/// with the id its name leads to in the people's range and the person in
/// it, and the table naming it.
#[test]
fn a_group_a_role_names_that_the_image_lacks_is_made_before_the_accounts_join_it() {
    let blocks = format!(
        "{PROJECT}roles:\n  - name: developers\n    sign_in:\n      machines: [gw]\n    groups: \
         [developers]\n"
    );
    let source = A_SERVICE_AND_ITS_USER.replacen(
        "  - name: ada\n    service: false\n",
        "  - name: ada\n    service: false\n    groups: [developers]\n",
        1,
    );
    let config = common::on(&blocks, &source);
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let summaries: Vec<&str> = plan::steps_of(&plan, atomos_modules::users::ID)
        .into_iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(
        summaries.first(),
        Some(&"Create the roles' groups: developers"),
        "{summaries:?}"
    );

    let image = common::build_config(&config, &Nothing);
    let group = line(&image, "/etc/group", "developers");
    assert_eq!(
        group[2],
        atomos_config::schema::roles::made_id("developers").to_string(),
        "{group:?}"
    );
    assert_eq!(group[3], "ada", "{group:?}");
    assert_eq!(line(&image, "/etc/gshadow", "developers")[1], "!");
    let laid = common::files::text(&image, atomos_access::sign_in::IN_IMAGE);
    assert!(laid.contains(" developers\n"), "{laid}");
}

/// Verifies: REQ-SEC-287 (no table laid that the daemon would not read).
/// Technique: fault injection -- a role the configuration's checks never
/// let through, a name of two words, put into the table after them.
/// Oracle: specification -- the plan is refused, naming the table.
#[test]
fn a_table_that_cannot_be_written_is_refused_and_never_laid() {
    use atomos_access::sign_in::{Role, Written};

    let mut config = common::on(PROJECT, A_SERVICE_AND_ITS_USER);
    config.sign_in.table.roles.push(Role {
        name: "two words".to_owned(),
        at: Written {
            file: "atomos.project.yaml".to_owned(),
            line: 1,
        },
        groups: Vec::new(),
    });
    let registry = atomos_modules::registry().expect("it registers");
    let Err(error) = plan::derive(&config, &registry, &Auxiliary::new()) else {
        panic!("a table that does not read back planned");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("the table of who may sign in cannot be written"),
        "{said}"
    );
}

#[test]
fn an_account_joins_the_group_of_one_declared_after_it() {
    // The account whose group it is is made first, wherever it is declared.
    let image = common::build_on(
        PROJECT,
        &A_SERVICE_AND_ITS_USER.replacen(
            "  - name: ada\n",
            "  - name: ada\n    groups: [backups]\n",
            1,
        ),
        &Nothing,
    );
    let group = line(&image, "/etc/group", "backups");
    assert_eq!(group[3], "ada", "{group:?}");
}

/// The account files as shadow's own checkers read them (§7): `pwck` and
/// `grpck`, the image's -- Debian's pinned (decision 0077) -- read-only, in a copy of the image's `/etc` -- inside it, `-R`,
/// which a namespace of their own allows, so that a group's members are
/// looked up among the image's accounts rather than the build machine's.
/// A person, a service user, and the person in a group the image has: the
/// checkers find nothing to say.
#[test]
#[ignore = "an oracle: needs the pinned pwck and grpck, and unshare, and the mechanism stage runs it"]
fn shadow_s_own_checkers_find_nothing_wrong_with_the_accounts() {
    // The account's own entry, the first: `ssh.users` names it too.
    let image = common::build_on(
        PROJECT,
        &A_SERVICE_AND_ITS_USER.replacen(
            "  - name: ada\n",
            "  - name: ada\n    groups: [sudo, audio]\n",
            1,
        ),
        &Nothing,
    );
    let temporary = tempfile::Builder::new()
        .prefix("atomos-accounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = temporary.path();
    std::fs::create_dir_all(root.join("etc")).expect("a directory");
    let file = |name: &str| {
        String::from_utf8(
            image
                .read(&format!("/etc/{name}"))
                .unwrap_or_else(|| panic!("{name} is in the image"))
                .to_vec(),
        )
        .expect("text")
    };
    for name in ["passwd", "group", "shadow", "gshadow"] {
        std::fs::write(root.join("etc").join(name), file(name)).expect("written");
    }
    let checked = || {
        let out = atomos_testkit::run::command("unshare")
            .args([
                "--map-root-user",
                "--mount",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "sh",
                "-c",
                &format!(
                    "{}; /usr/sbin/pwck -r -q -R \"$1\" > /dev/null; echo \"pwck $?\"; \
                     /usr/sbin/grpck -r -R \"$1\" > /dev/null; echo \"grpck $?\"",
                    atomos_testkit::oracle::laid_over()
                ),
                "sh",
            ])
            .arg(root)
            .env("LANG", "C")
            .output()
            .expect("unshare runs; the mechanism stage checks that it is installed");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect::<Vec<String>>()
    };
    let said = checked();
    // And a checker that can find something: the account's line cut short.
    let cut: String = file("passwd")
        .lines()
        .map(|line| {
            if line.starts_with("ada:") {
                "ada:x:1000\n".to_owned()
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    std::fs::write(root.join("etc/passwd"), cut).expect("written");
    let broken = checked();
    assert_eq!(said, ["pwck 0", "grpck 0"]);
    assert_eq!(broken[0], "pwck 2", "{broken:?}");
}
