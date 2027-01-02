// SPDX-License-Identifier: Apache-2.0

//! The finished image's accounts and groups held to what its composition
//! derives (roadmap M15.108): exactly Debian's -- base-passwd's and those
//! of the packages installed, by decision 0026's tables -- the ones `users`
//! declares, and atomos's own whose module ran; each membership one
//! `users.groups` declares; each name one line, and base-passwd's ids its
//! names' alone. One image that holds what it should, and a breaker for
//! each way it may not, in both directions.

use std::collections::{BTreeMap, BTreeSet};

use atomos_engine::derived::{self, Difference, Undeclared};
use atomos_modulekit::base::Laid;
use atomos_modulekit::rootfs::{Entry, Rootfs};

/// A machine with a person who joins `sudo`.
const MACHINE: &str = "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n    \
                       groups: [sudo]\n";

/// The packages installed: base-passwd, and chrony, which makes `_chrony`.
const INSTALLED: &str = "Package: base-passwd\nStatus: install ok installed\nVersion: \
                         3.6.7\nArchitecture: amd64\n\nPackage: chrony\nStatus: install ok \
                         installed\nVersion: 4.6.1-3\nArchitecture: amd64\n\nPackage: \
                         unbound\nStatus: deinstall ok config-files\nVersion: \
                         1.22.0-2\nArchitecture: amd64\n";

/// What gives base-passwd's names their ids, as a refusal names it.
const TABLE: &str = "base-passwd's table";

/// base-passwd's accounts, and its groups.
fn base() -> (Vec<String>, Vec<String>) {
    let lines = |text: &str| -> Vec<String> { text.lines().map(str::to_owned).collect() };
    (
        lines(atomos_config::accounts::PASSWD),
        lines(atomos_config::accounts::GROUP),
    )
}

/// The image: base-passwd's accounts and groups, chrony's, `ada` with her
/// group and in `sudo`, and the feeds' fetcher's account and group.
fn image() -> (Vec<String>, Vec<String>) {
    let (mut passwd, group) = base();
    passwd.extend([
        "_chrony:x:101:102::/var/lib/chrony:/usr/sbin/nologin".to_owned(),
        "atomos-feeds:x:149:149::/nonexistent:/usr/sbin/nologin".to_owned(),
        "ada:x:40000:40000:ada:/home/ada:/bin/bash".to_owned(),
    ]);
    let mut group: Vec<String> = group
        .into_iter()
        .map(|line| {
            if line.starts_with("sudo:") {
                format!("{line}ada")
            } else {
                line
            }
        })
        .collect();
    group.extend([
        "_chrony:x:102:".to_owned(),
        "atomos-feeds:x:149:".to_owned(),
        "ada:x:40000:".to_owned(),
    ]);
    (passwd, group)
}

/// A tree holding `passwd`, `group` and dpkg's status of [`INSTALLED`].
fn accounts_tree(image: &(Vec<String>, Vec<String>)) -> Rootfs {
    installing(image, INSTALLED)
}

/// A tree holding `passwd`, `group` and dpkg's status `status`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn installing((passwd, group): &(Vec<String>, Vec<String>), status: &str) -> Rootfs {
    let mut entries = BTreeMap::new();
    for directory in ["etc", "var", "var/lib", "var/lib/dpkg"] {
        entries.insert(directory.to_owned(), Entry::directory(0o755));
    }
    for (path, lines) in [("etc/passwd", passwd), ("etc/group", group)] {
        entries.insert(
            path.to_owned(),
            Entry::file(format!("{}\n", lines.join("\n")), 0o644),
        );
    }
    entries.insert("var/lib/dpkg/status".to_owned(), Entry::file(status, 0o644));
    Rootfs::seeded(entries).expect("a tree the image can hold")
}

/// The machine's configuration.
fn config(source: &str) -> atomos_config::schema::Config {
    atomos_config::recommended::alone("gw.atomos.yaml", "gw", source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The modules that ran: `threats` among them, which makes `atomos-feeds`.
fn modules_that_ran() -> BTreeSet<&'static str> {
    BTreeSet::from(["apt", "time", "threats", "users"])
}

/// What the image is held to, with what differs.
fn differences(image: &(Vec<String>, Vec<String>), modules: &BTreeSet<&str>) -> Vec<Difference> {
    match derived::accounts(
        &config(MACHINE),
        modules,
        &Laid::Debian,
        &accounts_tree(image),
    ) {
        Ok(()) => Vec::new(),
        Err(Undeclared::Differs { differences, .. }) => differences,
        Err(other) => panic!("{}", atomos_error::said(&other)),
    }
}

/// `image` with `line` taken out of its passwd (`true`) or group.
fn without(passwd: bool, line: &str) -> (Vec<String>, Vec<String>) {
    let (mut accounts, mut groups) = image();
    let lines = if passwd { &mut accounts } else { &mut groups };
    let before = lines.len();
    lines.retain(|held| !held.starts_with(&format!("{line}:")));
    assert_eq!(lines.len(), before - 1, "{line} was in the image");
    (accounts, groups)
}

#[test]
fn an_image_that_holds_what_its_composition_derives_is_fit() {
    assert_eq!(differences(&image(), &modules_that_ran()), []);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn an_image_with_nothing_in_it_and_nothing_installed_is_fit() {
    let empty = Rootfs::seeded(BTreeMap::new()).expect("a tree the image can hold");
    let config = config("");
    derived::accounts(&config, &BTreeSet::new(), &Laid::Debian, &empty)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-SEC-27 (a role's group of the project's own, which the
/// `users` module makes: the coordinator's ruling of the signinrule
/// review's decision 1). Technique: scenario and its breaker -- a role held
/// by `developers`, which `ada` joins, and the same image of a machine of
/// no role. Oracle: specification -- the group is the configuration's,
/// declared by `users`; where no role names it, nobody's.
#[test]
fn a_group_a_role_names_that_users_makes_is_declared() {
    let (passwd, mut group) = image();
    group.push(format!(
        "developers:x:{}:ada",
        atomos_config::schema::roles::made_id("developers")
    ));
    let machine = MACHINE.replace("groups: [sudo]", "groups: [sudo, developers]");
    let tree = accounts_tree(&(passwd, group));
    let roles = "roles:\n  - name: developers\n    sign_in:\n      machines: [gw]\n    groups: \
                 [developers]\n";
    let with_the_role = atomos_config::recommended::on(roles, &machine)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    derived::accounts(&with_the_role, &modules_that_ran(), &Laid::Debian, &tree)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The same image, of a machine with no role: nothing makes the group.
    let Err(Undeclared::Differs { differences, .. }) =
        derived::accounts(&config(MACHINE), &modules_that_ran(), &Laid::Debian, &tree)
    else {
        panic!("a group no role names taken");
    };
    assert!(
        differences.contains(&Difference::Undeclared {
            kind: "group",
            name: "developers".to_owned()
        }),
        "{differences:?}"
    );
}

#[test]
fn an_account_or_a_group_nobody_declared_is_refused_by_its_name() {
    let (mut passwd, mut group) = image();
    passwd.push("mallory:x:1500:1500::/home/mallory:/bin/bash".to_owned());
    group.push("mallory:x:1500:".to_owned());
    // unbound's account, whose package was removed and its configuration
    // kept: no maker of it is installed.
    passwd.push("unbound:x:103:105::/var/lib/unbound:/usr/sbin/nologin".to_owned());
    assert_eq!(
        differences(&(passwd, group), &modules_that_ran()),
        [
            Difference::Undeclared {
                kind: "account",
                name: "mallory".to_owned()
            },
            Difference::Undeclared {
                kind: "account",
                name: "unbound".to_owned()
            },
            Difference::Undeclared {
                kind: "group",
                name: "mallory".to_owned()
            },
        ]
    );
}

#[test]
fn an_account_of_atomos_s_own_whose_module_did_not_run_is_refused() {
    let mut modules = modules_that_ran();
    modules.remove("threats");
    assert_eq!(
        differences(&image(), &modules),
        [
            Difference::Undeclared {
                kind: "account",
                name: "atomos-feeds".to_owned()
            },
            Difference::Undeclared {
                kind: "group",
                name: "atomos-feeds".to_owned()
            },
        ]
    );
}

#[test]
fn an_account_a_package_installed_makes_and_a_declared_one_are_each_missed_by_name() {
    assert_eq!(
        differences(&without(true, "_chrony"), &modules_that_ran()),
        [Difference::Missing {
            kind: "account",
            name: "_chrony".to_owned(),
            by: "interface:package:chrony".to_owned(),
        }]
    );
    assert_eq!(
        differences(&without(false, "ada"), &modules_that_ran()),
        [Difference::Missing {
            kind: "group",
            name: "ada".to_owned(),
            by: "component:resource:group:group:ada".to_owned(),
        }]
    );
    // base-passwd's `games`, which every image has.
    assert_eq!(
        differences(&without(true, "games"), &modules_that_ran()),
        [Difference::Missing {
            kind: "account",
            name: "games".to_owned(),
            by: "interface:package:base-passwd".to_owned(),
        }]
    );
}

#[test]
fn a_membership_nobody_declared_and_a_declared_one_missing_are_each_refused() {
    // `_chrony` in `audio` is chrony's to make (§12a): decision 0026's
    // tables carry no memberships, so only a declared account's are held.
    let (passwd, group) = image();
    let group: Vec<String> = group
        .into_iter()
        .map(|line| {
            if line.starts_with("sudo:") {
                line.trim_end_matches("ada").to_owned()
            } else if line.starts_with("audio:") {
                format!("{line}ada,_chrony")
            } else {
                line
            }
        })
        .collect();
    assert_eq!(
        differences(&(passwd, group), &modules_that_ran()),
        [
            Difference::UndeclaredMember {
                group: "audio".to_owned(),
                member: "ada".to_owned()
            },
            Difference::MissingMember {
                group: "sudo".to_owned(),
                member: "ada".to_owned()
            },
        ]
    );
}

#[test]
fn the_refusal_names_every_difference_and_what_explains_one() {
    let (mut passwd, group) = without(true, "_chrony");
    passwd.push("mallory:x:1500:1500::/home/mallory:/bin/bash".to_owned());
    let Err(refused) = derived::accounts(
        &config(MACHINE),
        &modules_that_ran(),
        &Laid::Debian,
        &accounts_tree(&(passwd, group)),
    ) else {
        panic!("mallory is nobody's");
    };
    assert_eq!(
        refused.to_string(),
        "the finished image's accounts and groups are not what its composition derives \
         (decision 0264's rule C-COMPOSITION-11, CONTRIBUTING §6a):\n  \
         - the account \"mallory\" is in the image, and no package installed makes it, no \
         `users` declares it, no service of the project's is given it and no module of \
         atomos's that ran makes it\n  \
         - the account \"_chrony\", which interface:package:chrony provides, is not in the \
         image\n\
         An account or a group is Debian's -- base-passwd's, or made by a package the image \
         installs, as decision 0026's tables say -- one `users` declares or makes for a role, a \
         project's own service's or a group atomos gives the devices one is granted, or one of \
         atomos's own its module makes, and a membership one `users.groups` declares: a package \
         whose scripts make one its row does not give is reported to atomos, so that the tables \
         are written again from the release; one of atomos's own is listed in \
         atomos_config::accounts with its module. Each name is one line, and base-passwd's names \
         keep the ids decision 0026's first table gives them, which no other name holds"
    );
    assert_eq!(
        (refused.rule(), refused.class()),
        (derived::RULE, "P"),
        "a difference is a property of the artefact the composition is held to"
    );
    assert_eq!(derived::RULE, "C-COMPOSITION-11");
    // Each kind of line, as it reads.
    assert_eq!(
        Difference::UndeclaredMember {
            group: "audio".to_owned(),
            member: "ada".to_owned()
        }
        .to_string(),
        "\"ada\" is a member of the group \"audio\", which no `users.groups` declares"
    );
    assert_eq!(
        Difference::MissingMember {
            group: "sudo".to_owned(),
            member: "ada".to_owned()
        }
        .to_string(),
        "\"ada\" is not a member of the group \"sudo\", which its `users.groups` declares"
    );
}

#[test]
fn a_declared_account_debian_makes_with_its_maker_installed_is_refused_by_its_rule() {
    // `postgres`, declared, where postgresql-common is installed: a module
    // needs it, and declares no second one (decision 0264,
    // C-COMPOSITION-8). Declared where nothing installed makes it, it is
    // the configuration's to declare (decision 0026, docs/build/accounts.md):
    // above, `ada` is one too.
    let machine = "users:\n  - name: postgres\n    service: true\n";
    let status = format!(
        "{INSTALLED}\nPackage: postgresql-common\nStatus: install ok installed\nVersion: \
         278\nArchitecture: all\n"
    );
    let Err(refused) = derived::accounts(
        &config(machine),
        &modules_that_ran(),
        &Laid::Debian,
        &installing(&image(), &status),
    ) else {
        panic!("a second postgres");
    };
    let Undeclared::Composition { rule, .. } = &refused else {
        panic!("{}", atomos_error::said(&refused));
    };
    assert_eq!(*rule, "C-COMPOSITION-8");
    assert_eq!(
        (refused.rule(), refused.class()),
        ("C-COMPOSITION-8", "C"),
        "the composition's own refusal keeps its rule and class"
    );
    assert!(
        atomos_error::said(&refused).contains(
            "component:resource:account:account:postgres declares object:account:postgres, \
             which interface:package:postgresql-common makes: a module needs it instead"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_missing_name_says_only_the_makers_that_are_installed() {
    // `scanner` is made by colord, libsane1 and sane-utils; libsane1 alone
    // is installed.
    let status = format!(
        "{INSTALLED}\nPackage: libsane1\nStatus: install ok installed\nVersion: \
         1.3.1-3\nArchitecture: amd64\n"
    );
    let Err(Undeclared::Differs { differences, .. }) = derived::accounts(
        &config(MACHINE),
        &modules_that_ran(),
        &Laid::Debian,
        &installing(&image(), &status),
    ) else {
        panic!("scanner is libsane1's");
    };
    assert_eq!(
        differences,
        [Difference::Missing {
            kind: "group",
            name: "scanner".to_owned(),
            by: "interface:package:libsane1".to_owned(),
        }]
    );
}

/// `image` with each line beginning `prefix` in its passwd (`true`) or
/// group replaced by `line`.
fn replacing(passwd: bool, prefix: &str, line: &str) -> (Vec<String>, Vec<String>) {
    let (mut accounts, mut groups) = image();
    let lines = if passwd { &mut accounts } else { &mut groups };
    let at = lines
        .iter()
        .position(|held| held.starts_with(prefix))
        .unwrap_or_else(|| panic!("{prefix} is in the image"));
    line.clone_into(&mut lines[at]);
    (accounts, groups)
}

#[test]
fn a_name_two_lines_give_is_refused_whatever_the_second_says() {
    // A second root under a declared name: the C library answers `ada`'s
    // first line, a tool the second, with uid 0. And a second `sudo`, whose
    // members the first hides.
    let (mut passwd, mut group) = image();
    passwd.push("ada:x:0:0::/root:/bin/sh".to_owned());
    group.push("sudo:x:27:mallory".to_owned());
    assert_eq!(
        differences(&(passwd, group), &modules_that_ran()),
        [
            Difference::Twice {
                kind: "account",
                name: "ada".to_owned(),
                lines: 2,
            },
            Difference::Twice {
                kind: "group",
                name: "sudo".to_owned(),
                lines: 2,
            },
        ]
    );
    assert_eq!(
        Difference::Twice {
            kind: "account",
            name: "ada".to_owned(),
            lines: 2,
        }
        .to_string(),
        "the account \"ada\" is given by 2 lines, where one is"
    );
}

#[test]
fn base_passwd_s_ids_belong_to_its_names_alone() {
    // A declared account with root's uid is a second root, whatever its
    // name; and a group of sudo's gid is sudo.
    let (passwd, _) = replacing(true, "ada:", "ada:x:0:40000:ada:/home/ada:/bin/bash");
    let (_, group) = replacing(false, "ada:", "ada:x:27:");
    assert_eq!(
        differences(&(passwd, group), &modules_that_ran()),
        [
            Difference::Usurped {
                kind: "account",
                name: "ada".to_owned(),
                id: 0,
                owner: "root".to_owned(),
                by: TABLE.to_owned(),
            },
            Difference::Usurped {
                kind: "group",
                name: "ada".to_owned(),
                id: 27,
                owner: "sudo".to_owned(),
                by: TABLE.to_owned(),
            },
        ]
    );
    // base-passwd's own names keep their ids.
    let renumbered = replacing(
        true,
        "games:",
        "games:*:500:60:games:/usr/games:/usr/sbin/nologin",
    );
    assert_eq!(
        differences(&renumbered, &modules_that_ran()),
        [Difference::Renumbered {
            kind: "account",
            name: "games".to_owned(),
            id: 500,
            own: 5,
            by: TABLE.to_owned(),
        }]
    );
    assert_eq!(
        Difference::Renumbered {
            kind: "account",
            name: "games".to_owned(),
            id: 500,
            own: 5,
            by: TABLE.to_owned(),
        }
        .to_string(),
        "the account \"games\" has the id 500, and base-passwd's table gives it 5"
    );
    assert_eq!(
        Difference::Usurped {
            kind: "account",
            name: "ada".to_owned(),
            id: 0,
            owner: "root".to_owned(),
            by: TABLE.to_owned(),
        }
        .to_string(),
        "the account \"ada\" has the id 0, which base-passwd's table gives \"root\""
    );
}

#[test]
fn a_line_that_is_no_entry_is_refused_by_its_number() {
    // Six fields: the C library reads past it, and the name in it would be
    // one nobody sees here.
    let (mut passwd, group) = image();
    passwd.push("mallory:x:0:0:/root:/bin/sh".to_owned());
    let line = passwd.len();
    let refused = derived::accounts(
        &config(MACHINE),
        &modules_that_ran(),
        &Laid::Debian,
        &accounts_tree(&(passwd, group)),
    )
    .expect_err("a line that is no entry");
    let Undeclared::Malformed {
        database,
        line: at,
        why,
    } = &refused
    else {
        panic!("{}", atomos_error::said(&refused));
    };
    assert_eq!((*database, *at), (atomos_accounts::Database::Passwd, line));
    assert_eq!(
        *why,
        atomos_accounts::Error::Passwd(atomos_accounts::passwd::Error::Fields(6))
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "the finished image's /etc/passwd: its line {line} is no entry; the C library reads \
             past such a line, so whatever it names is in the image unseen (decision 0264's rule \
             C-COMPOSITION-11)"
        )
    );
    assert_eq!((refused.rule(), refused.class()), (derived::RULE, "P"));
}

#[test]
fn a_dpkg_database_that_does_not_read_is_refused() {
    let status = "Package: base-passwd\nStatus: installed\n";
    let refused = derived::accounts(
        &config(MACHINE),
        &modules_that_ran(),
        &Laid::Debian,
        &installing(&image(), status),
    )
    .expect_err("no status dpkg writes");
    assert!(
        matches!(refused, Undeclared::Database(_)),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        refused.to_string(),
        "the finished image's dpkg database, /var/lib/dpkg/status, does not read, so what makes \
         its accounts cannot be said (decision 0264's rule C-COMPOSITION-11)"
    );
    assert_eq!((refused.rule(), refused.class()), (derived::RULE, "P"));
}

// --- a project's own services ------------------------------------------

/// [`MACHINE`] running two services of the project's own (M3.22):
/// `sensors`, granted the GPIO controllers and the sound cards, whose
/// files atomos gives the groups `atomos-gpio` and `atomos-microphone`;
/// and `store`, granted nothing.
const SERVING: &str = "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n    \
                       groups: [sudo]\nservices:\n  - name: sensors\n    command: \
                       [/usr/bin/sleep, infinity]\n    devices: [gpio, audio]\n  - name: \
                       store\n    command: [/usr/bin/sleep, infinity]\n";

/// The image of [`SERVING`]: [`image`]'s, with each service's account and
/// its group, and the two groups alone atomos gives the devices.
fn serving_image() -> (Vec<String>, Vec<String>) {
    let (mut passwd, mut group) = image();
    passwd.extend([
        "sensors:x:520:520:sensors:/nonexistent:/usr/sbin/nologin".to_owned(),
        "store:x:521:521:store:/nonexistent:/usr/sbin/nologin".to_owned(),
    ]);
    group.extend([
        "sensors:x:520:".to_owned(),
        "store:x:521:".to_owned(),
        "atomos-gpio:x:522:".to_owned(),
        "atomos-microphone:x:523:".to_owned(),
    ]);
    (passwd, group)
}

/// What `image` differs in from what the machine `machine` derives.
fn differences_of(machine: &str, image: &(Vec<String>, Vec<String>)) -> Vec<Difference> {
    match derived::accounts(
        &config(machine),
        &modules_that_ran(),
        &Laid::Debian,
        &accounts_tree(image),
    ) {
        Ok(()) => Vec::new(),
        Err(Undeclared::Differs { differences, .. }) => differences,
        Err(other) => panic!("{}", atomos_error::said(&other)),
    }
}

/// Requirement M3.22 with M15.108 (the coordinator's ruling 5 on train N):
/// a project's own services' accounts, and the groups atomos gives the
/// devices they are granted, are declared by the project as `users`'
/// accounts are, and an image that holds them is fit. Technique: the one
/// image of a configuration with services. Oracle: `of_services` --
/// nothing differs.
#[test]
fn an_image_with_its_services_accounts_and_their_devices_groups_is_fit() {
    assert_eq!(differences_of(SERVING, &serving_image()), []);
}

/// The ruling's first breaker: a service's account, or a group of its
/// devices, that the declaration does not name -- a service taken out of
/// the file, a word taken off one -- is refused in the image by its name.
/// Technique: mutation of the declaration against the same image. Oracle:
/// each name the mutation took, undeclared.
#[test]
fn a_service_s_account_or_group_the_declaration_lacks_is_refused_by_its_name() {
    let without_store = SERVING
        .split_once("  - name: store\n")
        .map(|(kept, _)| kept)
        .expect("store in the file");
    let only_audio = without_store.replace("devices: [gpio, audio]", "devices: [audio]");
    assert_eq!(
        differences_of(&only_audio, &serving_image()),
        [
            Difference::Undeclared {
                kind: "account",
                name: "store".to_owned()
            },
            Difference::Undeclared {
                kind: "group",
                name: "atomos-gpio".to_owned()
            },
            Difference::Undeclared {
                kind: "group",
                name: "store".to_owned()
            },
        ]
    );
}

/// The ruling's second breaker: an account or a group the declaration
/// names that no service in the image has -- the service's account not
/// made, a device's group not made -- is missed by its name, with what
/// declares it. Technique: mutation of the image against the same
/// declaration. Oracle: each name the mutation took, missing.
#[test]
fn a_declared_service_s_account_or_group_the_image_lacks_is_missed_by_its_name() {
    let (mut passwd, mut group) = serving_image();
    passwd.retain(|line| !line.starts_with("store:"));
    group.retain(|line| !line.starts_with("atomos-microphone:"));
    assert_eq!(
        differences_of(SERVING, &(passwd, group)),
        [
            Difference::Missing {
                kind: "account",
                name: "store".to_owned(),
                by: "component:resource:account:account:store".to_owned(),
            },
            Difference::Missing {
                kind: "group",
                name: "atomos-microphone".to_owned(),
                by: "component:resource:group:group:atomos-microphone".to_owned(),
            },
        ]
    );
}
