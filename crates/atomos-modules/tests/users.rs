// SPDX-License-Identifier: Apache-2.0

//! The two kinds of account, and the line that picks which.
//!
//! A person's account and a service user are the same mechanism and different
//! decisions (§12b). What is worth testing is that the marker really decides all
//! six of them — a service user whose shell was quietly defaulted is an account
//! somebody can log into — and that the service which runs as one actually does.

mod base;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::{Rootfs, Sources};

fn build(source: &str) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

/// The line in a passwd-style file that belongs to an account.
fn line(image: &Rootfs, path: &str, name: &str) -> Vec<String> {
    let text = String::from_utf8(image.read(path).expect("the file").to_vec()).expect("text");
    text.lines()
        .find(|line| line.starts_with(&format!("{name}:")))
        .unwrap_or_else(|| panic!("{name} is not in {path}"))
        .split(':')
        .map(str::to_owned)
        .collect()
}

const A_SERVICE_AND_ITS_USER: &str = "\
name: gw
networks:
  - name: private
    role: provider
    vlan: 30
    address: 192.168.10.1/24
  - name: wan
    role: consumer
    address: dhcp
    public: true
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
  - name: backups
    service: true
ssh:
  reachable_from: [private]
  users:
    - name: ada
      keys:
        - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada@somewhere\"
apps:
  - name: nightly
    description: Copies what matters somewhere else
    command: [/usr/local/bin/backup, --once]
    isolated: false
    subvolume: nightly
    user: backups
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: nightly
vault:
  unlock: tpm
";

#[test]
fn the_marker_decides_six_things_and_the_account_shows_all_of_them() {
    let image = build(A_SERVICE_AND_ITS_USER);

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
    let image = build(A_SERVICE_AND_ITS_USER);

    let passwd = line(&image, "/etc/passwd", "ada");
    assert_eq!(passwd[6], "/bin/bash");
    assert!(passwd[5].starts_with("/home/ada"));
    assert!(image.exists("/home/ada/.ssh/authorized_keys"));
}

#[test]
fn the_service_runs_as_the_user_it_names() {
    let image = build(A_SERVICE_AND_ITS_USER);
    let unit = String::from_utf8(
        image
            .read("/etc/systemd/system/nightly.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");

    assert!(unit.contains("User=backups"), "{unit}");
    assert!(
        !unit.contains("DynamicUser=yes"),
        "a named user and an invented one are two different answers:\n{unit}"
    );
}

#[test]
fn a_service_that_names_nobody_gets_a_user_systemd_invents() {
    // Which is the right answer for anything that computes and exits: nothing in
    // /etc/passwd, nothing to clean up, and nothing for a later service to
    // inherit.
    let image = build(
        "name: gw\napps:\n  - name: once\n    description: Does a thing\n    \
         command: [/usr/local/bin/thing]\n    isolated: true\n",
    );
    let unit = String::from_utf8(
        image
            .read("/etc/systemd/system/once.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    assert!(unit.contains("DynamicUser=yes"), "{unit}");
}

#[test]
fn a_service_that_uses_a_database_gets_one_under_its_own_name() {
    // Q-232: the account systemd makes up is still made up, and named after
    // the app -- the role PostgreSQL's peer check knows it by, which
    // libnss-systemd answers for while it runs.
    let image = build(
        "name: gw
postgres:
  databases:
    - name: notes
apps:
  - name: notes
    \
         description: Keeps notes
    command: [/usr/local/bin/notes]
    isolated: false
    \
         databases:
      - name: notes
",
    );
    let unit = String::from_utf8(
        image
            .read("/etc/systemd/system/notes.service")
            .expect("the unit")
            .to_vec(),
    )
    .expect("text");
    assert!(unit.contains("DynamicUser=yes\nUser=notes\n"), "{unit}");
    assert!(
        !unit.contains("Group="),
        "systemd makes the group up with the account:\n{unit}"
    );
}

#[test]
fn the_step_says_which_kind_it_is_making() {
    // And two accounts that differ only in the marker are two different steps:
    // six decisions hang off it, so a cache that answered one with the other
    // would produce an account somebody can log into (§13).
    let key = |source: &str| {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let step = plan::steps_of(&plan, "users")
            .first()
            .copied()
            .expect("one step")
            .clone();
        (step.step.summary.clone(), step.key)
    };

    let (person, person_key) = key("name: gw\nusers:\n  - name: backups\n");
    let (service, service_key) = key("name: gw\nusers:\n  - name: backups\n    service: true\n");

    assert_eq!(person, "Create user account: backups");
    assert_eq!(service, "Create service account: backups");
    assert_ne!(person_key, service_key);
}

#[test]
fn an_account_keeps_its_id_when_another_goes() {
    // Q-125: the id is in the step, and removing one account does not change
    // the other's -- so its files on a pool stay its own.
    let step_of = |source: &str| {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "users")
            .into_iter()
            .find(|step| step.step.summary == "Create user account: grace")
            .expect("grace's step")
            .clone()
    };
    let both = step_of("name: gw\nusers:\n  - name: ada\n  - name: grace\n");
    let alone = step_of("name: gw\nusers:\n  - name: grace\n");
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
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::users::Users.run(
        &Step::new(
            "users",
            "create something",
            atomos_modulekit::Limit::minutes(1),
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
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("an account is a person's or a service's");
    };
    assert!(error.to_string().contains("\"cat\""), "{error}");
}

#[test]
fn a_persons_keys_are_a_step_of_their_own_and_no_keys_are_no_step() {
    // A key is what an operator changes most about an account, so it is a
    // step of its own, after every account (Q-106) -- and an account with no
    // keys has nothing to put there.
    let config = parse(
        "gw.yaml",
        "\
name: gw
networks:
  - name: private
    role: provider
    vlan: 30
    address: 192.168.10.1/24
  - name: wan
    role: consumer
    address: dhcp
    public: true
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
  - name: grace
ssh:
  reachable_from: [private]
  users:
    - name: ada
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs one
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIt two
",
    )
    .expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let summaries: Vec<&str> = plan::steps_of(&plan, "users")
        .into_iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(
        summaries,
        [
            "Create user account: ada",
            "Create user account: grace",
            "Authorize SSH keys for ada: 2 keys"
        ]
    );
}

#[test]
fn an_account_joins_the_group_of_one_declared_after_it() {
    // The account whose group it is is made first, wherever it is declared.
    let image = build(&A_SERVICE_AND_ITS_USER.replacen(
        "  - name: ada\n",
        "  - name: ada\n    groups: [backups]\n",
        1,
    ));
    let group = line(&image, "/etc/group", "backups");
    assert_eq!(group[3], "ada", "{group:?}");
}

/// The account files as shadow's own checkers read them (§7): `pwck` and
/// `grpck`, read-only, in a copy of the image's `/etc` -- inside it, `-R`,
/// which a namespace of their own allows, so that a group's members are
/// looked up among the image's accounts rather than the build machine's.
/// A person, a service user, and the person in a group the image has: the
/// checkers find nothing to say.
#[test]
#[ignore = "an oracle: needs pwck, grpck and unshare, and the mechanism stage runs it"]
fn shadow_s_own_checkers_find_nothing_wrong_with_the_accounts() {
    // The account's own entry, the first: `ssh.users` names it too.
    let image = build(&A_SERVICE_AND_ITS_USER.replacen(
        "  - name: ada\n",
        "  - name: ada\n    groups: [sudo, audio]\n",
        1,
    ));
    let root = std::env::temp_dir().join(format!("atomos-accounts-{}", std::process::id()));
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
        let out = std::process::Command::new("unshare")
            .args([
                "--map-root-user",
                "--mount",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "sh",
                "-c",
                "/usr/sbin/pwck -r -q -R \"$1\" > /dev/null; echo \"pwck $?\"; \
                 /usr/sbin/grpck -r -R \"$1\" > /dev/null; echo \"grpck $?\"",
                "sh",
            ])
            .arg(&root)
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
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(said, ["pwck 0", "grpck 0"]);
    assert_eq!(broken[0], "pwck 2", "{broken:?}");
}
