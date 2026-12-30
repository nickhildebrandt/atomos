// SPDX-License-Identifier: Apache-2.0

//! The two kinds of account, and the line that picks which.
//!
//! A person's account and a service user are the same mechanism and different
//! decisions (§12b). What is worth testing is that the marker really decides all
//! six of them — a service user whose shell was quietly defaulted is an account
//! somebody can log into — and that the service which runs as one actually does.

mod common;

use atomos_composition::Resource;
use atomos_composition::identifiers::Kept;
use atomos_composition::resource::{Account, Class};
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::module::Legacy;
use atomos_modulekit::sources::Sources;
use atomos_modules::users::Users;
use atomos_objects::NormalPath;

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
    // As the vocabulary writes a path: merged `/usr`'s, the same file.
    assert_eq!(passwd[6], "/usr/bin/bash");
    assert!(passwd[5].starts_with("/home/ada"));
    assert!(image.exists("/etc/atomos/ssh/ada"));
}

/// The accounts the `users` block of `source`, a machine's file read alone,
/// declares, as the composer finishes them.
fn declared(source: &str) -> Vec<Account> {
    let config = common::alone(source);
    common::accounts::declared(&Kept::default(), move |out| {
        Legacy::declare(&Users, &config, out)
    })
    .unwrap_or_else(|why| panic!("{why}"))
    .into_iter()
    .filter_map(|resource| match resource {
        Resource::Account(account) => Some(account),
        _ => None,
    })
    .collect()
}

/// The one account of `accounts`.
fn only(accounts: Vec<Account>) -> Account {
    let [account] = <[Account; 1]>::try_from(accounts)
        .unwrap_or_else(|accounts| panic!("one account, not {accounts:?}"));
    account
}

#[test]
fn the_declaration_says_which_kind_it_is() {
    // Two accounts that differ only in the marker are two different
    // declarations, and two different keys of the action that realises
    // them: six decisions hang off it, so a cache that answered one with
    // the other would produce an account somebody can log into (§13).
    const PERSON: &str = "users:\n  - name: backups\n    service: false\n";
    const SERVICE: &str = "users:\n  - name: backups\n    service: true\n";
    let person = only(declared(PERSON));
    assert_eq!(person.class, Class::Person);
    assert_eq!(
        person.home.as_ref().map(NormalPath::text),
        Some("/home/backups")
    );
    let service = only(declared(SERVICE));
    assert_eq!(service.class, Class::System);
    assert_eq!(service.shell.text(), "/usr/sbin/nologin");
    assert_eq!(service.home, None);
    assert_ne!(person, service);

    let key = |source: &str| {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::users::ID)
            .into_iter()
            .find(|planned| planned.step.is_declared())
            .expect("the declared action")
            .key
    };
    assert_ne!(key(PERSON), key(SERVICE));
}

#[test]
fn an_account_keeps_its_id_when_another_goes() {
    // Q-125: the id is of its entry alone, and removing one account does
    // not change the other's -- so its files on a pool stay its own.
    let uid_of_grace = |source: &str| {
        let config = common::alone(source);
        let mut image = common::image();
        common::accounts::made(&mut image, move |out| Legacy::declare(&Users, &config, out))
            .unwrap_or_else(|why| panic!("{why}"));
        line(&image, "/etc/passwd", "grace")[2].clone()
    };
    let both = uid_of_grace(
        "users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n",
    );
    let alone = uid_of_grace("users:\n  - name: grace\n    service: false\n");
    assert_eq!(both, "47091");
    assert_eq!(both, alone);
}

#[test]
fn a_step_without_its_keys_or_for_an_account_the_image_lacks_is_refused() {
    // A step of keys is the one step the module plans, and one without its
    // keys did not come from the planner; keys for an account the image has
    // not got come before the accounts' composer that makes it.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::step::Step;

    let refused = |step: &Step| {
        let mut image = common::image();
        let Err(error) = Users.run(
            step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new("/nonexistent"),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) else {
            panic!("refused");
        };
        atomos_error::said(&error)
    };
    let step = Step::new(
        atomos_modules::users::ID,
        "Authorize SSH keys for ada: 1 key",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("name", "ada");
    let said = refused(&step);
    assert!(said.contains("a step with no keys in it"), "{said}");
    let said = refused(&step.with(
        "keys",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs one",
    ));
    assert!(
        said.contains("an account is created before the keys that log in as it"),
        "{said}"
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
    // The accounts are the declared action's; the keys a step of their own.
    let summaries: Vec<&str> = plan::steps_of(&plan, atomos_modules::users::ID)
        .into_iter()
        .filter(|planned| !planned.step.is_declared())
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(summaries, ["Authorize SSH keys for ada: 2 keys"]);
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
