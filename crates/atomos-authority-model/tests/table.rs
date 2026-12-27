// SPDX-License-Identifier: Apache-2.0

//! The table compiled from actions' files at build: what it holds, golden;
//! the same whatever the files' order; a duplicate, a malformed file or an
//! owner who is no account refused; and its JSON read back as itself.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use atomos_authority_model::action::{Defaults, Implicit, Standing};
use atomos_authority_model::rights::{
    ADMINISTRATIVE, DECIDED, DESKTOP, LOGIN_DAEMON, ORDINARY, Ordinary, ROOT_GRANTING, Whom,
    grants_root,
};
use atomos_authority_model::table::{Error, Sources, compile, read};
use proptest::prelude::*;

use common::{PERSONS, bare, borrowed, declared, files, scripts, table};

/// The golden table, written with `ATOMOS_BLESS=1`.
fn golden() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/table/table.json")
}

/// The table the tests' files compile to, as the build writes it, held to
/// the golden one: an oracle a person read once -- each action's texts,
/// defaults, owners and implications, the administrators and the rules.
#[test]
fn the_tests_actions_compile_to_the_golden_table() {
    let written = table().json().expect("written");
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|bless| bless == "1") {
        std::fs::create_dir_all(golden().parent().expect("a directory")).expect("made");
        std::fs::write(golden(), &written).expect("blessed");
    }
    let golden = std::fs::read_to_string(golden()).unwrap_or_else(|error| {
        panic!(
            "{} is not there: write it with ATOMOS_BLESS=1 and read it: {}",
            golden().display(),
            atomos_error::said(&error)
        )
    });
    assert_eq!(written, golden);
}

/// Verifies: REQ-SEC-8. What the files declare is what the table holds:
/// polkit(8)'s semantics of each element. Technique: one action of each
/// form. Oracle: polkit(8) and its DTD -- an implicit authorisation not
/// given is `no`, a file's vendor is its actions', an owner is named by
/// `unix-user:<name>`.
#[test]
fn each_declared_form_is_held_as_polkit_says() {
    let table = table();
    let chvt = table.action("org.freedesktop.login1.chvt").expect("chvt");
    assert_eq!(
        chvt.defaults,
        Defaults {
            any: Implicit::AuthAdminKeep,
            inactive: Implicit::Yes,
            active: Implicit::Yes,
        }
    );
    assert_eq!(chvt.description.text, "Change Session");
    assert_eq!(chvt.description.domain, "systemd");
    assert_eq!(chvt.description.translated["de"], "Sitzung wechseln");
    assert_eq!(chvt.vendor, "The systemd Project");
    assert_eq!(chvt.vendor_url, "https://systemd.io");
    // A file's gettext domain is its actions' texts'.
    let units = table
        .action("org.freedesktop.systemd1.manage-units")
        .expect("manage-units");
    assert_eq!(units.message.domain, "systemd");
    assert_eq!(units.vendor_url, "");
    // No defaults: nobody.
    let nothing = table
        .action("org.example.Mechanism.nothing")
        .expect("nothing");
    assert_eq!(
        nothing.defaults,
        Defaults {
            any: Implicit::No,
            inactive: Implicit::No,
            active: Implicit::No,
        }
    );
    assert_eq!(nothing.icon_name, "example");
    // An owner by its uid, an implication by its identifier.
    let read = table.action("org.example.Mechanism.read").expect("read");
    assert_eq!(read.owners, BTreeSet::from([991]));
    let administer = table
        .action("org.example.Mechanism.administer")
        .expect("administer");
    assert!(administer.implies.contains("org.example.Mechanism.read"));
    assert_eq!(table.administrators, BTreeSet::from([1000]));
}

/// The rules decided elsewhere are compiled for the accounts the image has,
/// and a rule for an account it lacks grants nobody and is left out.
#[test]
fn the_decided_rules_are_compiled_for_the_image_s_accounts() {
    let table = table();
    for (rule, decided) in table.rules.iter().zip(DECIDED) {
        assert_eq!(rule.action, decided.action);
        assert_eq!(rule.reason, decided.reason);
        match decided.whom {
            Whom::Account(name) => {
                assert_eq!(name, LOGIN_DAEMON);
                assert_eq!(rule.uid, Some(990));
            }
            Whom::Standing(standing) => assert_eq!(rule.standing, Some(standing)),
        }
    }
    let without = compile(&Sources {
        policies: &[],
        scripts: &[],
        passwd: "root:x:0:0:root:/root:/bin/sh\n",
        persons: &[],
        ..bare()
    })
    .expect("a table");
    // The console switch's two rules, for the active session and everyone
    // else: neither names an account.
    assert_eq!(
        without
            .rules
            .iter()
            .filter(|rule| rule.action == "org.freedesktop.login1.chvt")
            .map(|rule| (rule.standing, rule.implicit))
            .collect::<Vec<_>>(),
        [
            (Some(Standing::Active), Implicit::Yes),
            (Some(Standing::Any), Implicit::No)
        ]
    );
    // And no rule of an account's at all: every other is for a standing.
    assert!(without.rules.iter().all(|rule| rule.uid.is_none()));
    assert_eq!(without.rules.len(), DECIDED.len() - 2);
}

/// Verifies: REQ-SEC-7. The login daemon's start of a session unit is for
/// the units of the image's persons alone, each by its whole name: never
/// root's, whose login is closed (Q-364), nor a unit's beginning; with no
/// person the rule grants nobody and is left out; root or an account the
/// image lacks declared a person fails the build. Technique: the rule's
/// values against breakers. Oracle: the greeter's hand-over and Q-364.
#[test]
fn the_login_daemon_starts_the_persons_sessions_alone() {
    let table = table();
    let units = table
        .rules
        .iter()
        .find(|rule| rule.action == "org.freedesktop.systemd1.manage-units")
        .expect("the login daemon's rule");
    assert_eq!(units.action, "org.freedesktop.systemd1.manage-units");
    assert_eq!(units.details[0].key, "unit");
    assert_eq!(
        units.details[0].values,
        BTreeSet::from(PERSONS.map(|person| format!("{DESKTOP}{person}.service")))
    );
    assert_eq!(
        units.details[1].values,
        BTreeSet::from(["start".to_owned()])
    );
    for unit in [
        "atomos-desktop@root.service",
        "atomos-desktop@",
        "atomos-desktop@ada.service.d",
        "atomos-desktop@atomos-login.service",
    ] {
        assert!(!units.details[0].met_by(unit), "{unit}");
    }
    let nobody = compile(&Sources {
        persons: &[],
        ..bare()
    })
    .expect("a table");
    // Every rule but the session's start: no session to start.
    assert!(
        nobody
            .rules
            .iter()
            .all(|rule| rule.action != "org.freedesktop.systemd1.manage-units"),
        "{:?}",
        nobody.rules
    );
    assert_eq!(nobody.rules.len(), DECIDED.len() - 1);
    for person in ["root", "eve"] {
        let error = compile(&Sources {
            persons: &[person],
            ..bare()
        })
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(&error),
            format!("the person {person} is no account of the image's that a person holds")
        );
    }
}

/// The packages' rules are compiled after the decided ones, in the order
/// of their files' names, their accounts resolved; a rule for an account
/// or a group the image lacks grants nobody and is left out. Technique:
/// the tests' two rules files. Oracle: polkit(8), "AUTHORIZATION RULES"
/// (files run in the order of their names, the first answer wins).
#[test]
fn the_packages_rules_are_compiled_after_the_decided_ones_in_their_files_order() {
    let table = table();
    let packaged: Vec<_> = table.rules[DECIDED.len()..]
        .iter()
        .map(|rule| {
            (
                rule.action.as_str(),
                rule.prefix,
                rule.uid,
                rule.gid,
                rule.standing,
                rule.implicit,
            )
        })
        .collect();
    assert_eq!(
        packaged,
        [
            (
                "org.example.Mechanism.",
                true,
                Some(991),
                None,
                None,
                Implicit::Yes
            ),
            (
                "org.example.Mechanism.administer",
                false,
                None,
                Some(2000),
                Some(Standing::Active),
                Implicit::AuthSelfKeep
            ),
            (
                "org.example.Mechanism.nothing",
                false,
                None,
                Some(2000),
                Some(Standing::Active),
                Implicit::AuthSelfKeep
            ),
        ]
    );
    assert!(
        table.rules[DECIDED.len()..]
            .iter()
            .all(|rule| rule.packaged && rule.reason == "the package's rules file 50-example.rules")
    );
    assert!(
        table.rules[..DECIDED.len()]
            .iter()
            .all(|rule| !rule.packaged)
    );
}

/// A package's rule asks the standing it names: `local` alone a local
/// session, active or not, and `active` the active one. Technique: one
/// rule each. Oracle: polkit(8), `subject.local` and `subject.active`.
#[test]
fn a_package_rule_asks_the_standing_it_names() {
    let standing = |condition: &str| {
        let script = format!(
            "polkit.addRule(function(action, subject) {{ if (action.id == \"org.example.Mechanism.read\" \
             && {condition}) {{ return polkit.Result.YES; }} }});"
        );
        let table = compile(&Sources {
            policies: &[],
            scripts: &[("10-x.rules", script.as_bytes())],
            ..bare()
        })
        .expect("taken");
        table.rules[DECIDED.len()].standing
    };
    assert_eq!(standing("subject.local"), Some(Standing::Inactive));
    assert_eq!(
        standing("subject.local && subject.active"),
        Some(Standing::Active)
    );
    assert_eq!(standing("subject.user == \"bob\""), None);
}

/// Verifies: REQ-SEC-7. A package's rule that would authorise an action
/// that grants root, by its identifier or by a beginning of it, fails the
/// build; one that refuses it is taken. Technique: breakers beside their
/// control. Oracle: the owner's 2026-12-23 08:18 -- only the project's
/// administrators become root, never a package's user or group.
#[test]
fn a_package_rule_authorising_root_fails_the_build() {
    let rule = |condition: &str, result: &str| {
        format!(
            "polkit.addRule(function(action, subject) {{ if ({condition}) {{ return \
             polkit.Result.{result}; }} }});"
        )
    };
    let compiled = |script: &str| {
        compile(&Sources {
            policies: &[],
            scripts: &[("10-x.rules", script.as_bytes())],
            ..bare()
        })
    };
    for (condition, result) in [
        (
            "action.id == \"org.freedesktop.systemd1.manage-units\" && subject.isInGroup(\"example\")",
            "YES",
        ),
        (
            "action.id.indexOf(\"org.freedesktop.systemd1.\") == 0 && subject.user == \"bob\"",
            "AUTH_ADMIN",
        ),
        ("action.id.indexOf(\"org.freedesktop.\") == 0", "AUTH_SELF"),
        (
            "action.id == \"org.freedesktop.udisks2.modify-device-system\" && \
             subject.isInGroup(\"example\")",
            "YES",
        ),
    ] {
        let error = compiled(&rule(condition, result)).expect_err("refused");
        assert!(
            atomos_error::said(&error)
                .starts_with("the rules file 10-x.rules authorises org.freedesktop."),
            "{}",
            atomos_error::said(&error)
        );
    }
    let refusing = rule(
        "action.id == \"org.freedesktop.systemd1.manage-units\"",
        "NO",
    );
    assert_eq!(
        compiled(&refusing).expect("taken").rules.len(),
        DECIDED.len() + 1
    );
    // Debian's libvirt rule, its group declared: root's to a group.
    let libvirt = compile(&Sources {
        scripts: &[(
            "60-libvirt.rules",
            rule(
                "action.id == \"org.libvirt.unix.manage\" && subject.isInGroup(\"libvirt\")",
                "YES",
            )
            .as_bytes(),
        )],
        groups: &["libvirt"],
        ..bare()
    })
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&libvirt),
        "the rules file 60-libvirt.rules authorises org.libvirt.unix.manage, which grants root: \
         only the project's administrators holding full become root"
    );
    // An administrative group is the signed list's administrators: root's
    // to them is taken.
    let administrators = compiled(&rule(
        "action.id == \"org.freedesktop.fwupd.update-internal\" && subject.isInGroup(\"sudo\")",
        "YES",
    ))
    .expect("taken");
    let taken = &administrators.rules[DECIDED.len()];
    assert!(taken.administrators);
    assert_eq!(taken.gid, None);
    let broken = compiled(
        "polkit.addAdminRule(function(action, subject) { return [\"unix-group:sudo\"]; });",
    )
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&broken),
        "the rules file 10-x.rules is not translated: `addAdminRule` at byte 7, where a \
         declarative form has addRule"
    );
}

/// Verifies: REQ-SEC-7. A package's rule that keys on a group the project
/// does not declare fails the build, naming the file, the rule's action and
/// the group; one on a declared group is taken by its gid; one on an
/// administrative group is met by the signed list's administrators alone,
/// never by `/etc/group`. Technique: one of each against its control.
/// Oracle: the coordinator's 2026-12-24 01:35 ruling and Q-364.
#[test]
fn a_group_is_the_project_s_to_name_and_an_administrative_one_the_signed_list_s() {
    let grant = |group: &str| {
        format!(
            "polkit.addRule(function(action, subject) {{ if (action.id == \
             \"org.example.Mechanism.read\" && subject.isInGroup(\"{group}\")) {{ return \
             polkit.Result.YES; }} }});"
        )
    };
    let compiled = |group: &str| {
        let script = grant(group);
        compile(&Sources {
            scripts: &[("70-network.rules", script.as_bytes())],
            ..bare()
        })
    };
    let refused = compiled("netdev").expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "the rules file 70-network.rules grants org.example.Mechanism.read to the group netdev, \
         which the project declares not: a group's members are the project's to name"
    );
    let declared = compiled("example").expect("taken");
    assert_eq!(declared.rules[DECIDED.len()].gid, Some(2000));
    for administrative in ADMINISTRATIVE {
        let taken = compiled(administrative).expect("taken");
        let rule = &taken.rules[DECIDED.len()];
        assert!(rule.administrators, "{administrative}");
        assert_eq!(rule.gid, None);
    }
}

/// Verifies: REQ-SEC-7. Every action a person who is no administrator
/// could be granted -- by its defaults or by a rule -- stands on a row,
/// root-granting or ordinary; one on no row fails the build by name, an
/// action only an administrator reaches needs none, and an ordinary row
/// that names an action granting root fails too. Technique: positive
/// check, each way an action is reached against its control. Oracle: the
/// coordinator's 2026-12-24 01:35 ruling.
#[test]
fn an_action_a_person_could_be_granted_stands_classified_or_the_build_fails() {
    let mechanism = fixture("org.example.Mechanism.policy");
    let unclassified = compile(&Sources {
        policies: &[("m.policy", &mechanism)],
        ordinary: &[],
        ..bare()
    })
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&unclassified),
        "org.example.Mechanism.administer, which a person who is no administrator is granted by \
         its defaults, is classified neither root-granting nor ordinary"
    );
    let script = "polkit.addRule(function(action, subject) { if (action.id == \
                  \"org.freedesktop.systemd1.reload-daemon\") { return polkit.Result.AUTH_SELF; } });";
    let systemd = fixture("org.freedesktop.systemd1.policy");
    let ruled = compile(&Sources {
        policies: &[("s.policy", &systemd)],
        scripts: &[("10-x.rules", script.as_bytes())],
        ..bare()
    })
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&ruled),
        "org.freedesktop.systemd1.reload-daemon, which a person who is no administrator is \
         granted by the package's rules file 10-x.rules, is classified neither root-granting nor \
         ordinary"
    );
    // auth_admin alone, and a rule for the administrators: no row needed.
    let administrators = script.replace("AUTH_SELF", "AUTH_ADMIN");
    for scripts in [vec![], vec![("10-x.rules", administrators.as_bytes())]] {
        compile(&Sources {
            policies: &[("s.policy", &systemd)],
            scripts: &scripts,
            ..bare()
        })
        .expect("taken");
    }
    let twice = compile(&Sources {
        ordinary: &[Ordinary {
            action: "org.freedesktop.systemd1.manage-units",
            reason: "none",
        }],
        ..bare()
    })
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&twice),
        "org.freedesktop.systemd1.manage-units is classified ordinary, and grants root"
    );
    for (row, reason) in ORDINARY.iter().map(|row| (row.action, row.reason)) {
        assert!(!grants_root(row) && !reason.is_empty(), "{row}");
    }
    assert!(
        ROOT_GRANTING
            .iter()
            .all(|granting| !granting.reason.is_empty())
    );
}

/// The action an implied one's tests classify ordinary.
const OPEN: &str = "org.example.Implied.open";

/// The action they imply, on no row, an administrator's alone by its own
/// defaults.
const INNER: &str = "org.example.Implied.inner";

/// What the tables of `file` and `script`, the implying action [`OPEN`]
/// on a row, compile to: the refusal said, or none.
fn implied_refusal(file: &str, script: Option<&str>) -> Option<String> {
    let scripts: Vec<(&str, &[u8])> = script
        .map(|script| ("10-x.rules", script.as_bytes()))
        .into_iter()
        .collect();
    compile(&Sources {
        policies: &[("i.policy", file.as_bytes())],
        scripts: &scripts,
        ordinary: &[Ordinary {
            action: OPEN,
            reason: "the tests' implying action",
        }],
        ..bare()
    })
    .err()
    .map(|refusal| atomos_error::said(&refusal))
}

/// [`OPEN`], its defaults `defaults`, implying [`INNER`], which needs an
/// administrator in every standing.
fn implying_file(defaults: [Implicit; 3]) -> String {
    declared(&[
        (OPEN, defaults, &[INNER]),
        (INNER, [Implicit::AuthAdminKeep; 3], &[]),
    ])
}

/// Verifies: REQ-SEC-7. An action a person who is no administrator could
/// be granted only through an action that implies it stands classified,
/// or the build fails naming both and what grants the implying one: its
/// defaults `yes` or `auth_self` (an `auth_self_keep` is met by the
/// authorisation kept from its answer), a package's rule, or a decided
/// rule for the login daemon of an action that grants root. Where the
/// implying action is an administrator's alone, where its rule is for the
/// administrators, where the implied action grants root (the decision
/// never implies one) or stands on a row, the build takes it. Technique:
/// breaker and its controls, each way the implying action is granted.
/// Oracle: polkit(8), `org.freedesktop.policykit.imply`, one step as the
/// decision takes it, and the coordinator's 2026-12-24 01:35 ruling.
#[test]
fn an_action_implied_by_one_a_person_could_be_granted_stands_classified_or_the_build_fails() {
    let said = |by: &str| {
        format!(
            "{INNER}, implied by {OPEN}, which a person who is no administrator is granted by \
             {by}, is classified neither root-granting nor ordinary"
        )
    };
    let no = Implicit::No;
    let admin = Implicit::AuthAdmin;
    // By its defaults: yes, auth_self, and auth_self_keep, whose kept
    // authorisation meets its challenge -- in any one standing.
    for granting in [Implicit::Yes, Implicit::AuthSelf, Implicit::AuthSelfKeep] {
        for standing in 0..3 {
            let mut defaults = [admin; 3];
            defaults[standing] = granting;
            assert_eq!(
                implied_refusal(&implying_file(defaults), None),
                Some(said("its defaults")),
                "{granting:?} in standing {standing}"
            );
        }
    }
    // An administrator's alone, or nobody's: no row needed.
    for defaults in [[admin; 3], [no; 3], [Implicit::AuthAdminKeep; 3]] {
        assert_eq!(implied_refusal(&implying_file(defaults), None), None);
    }
    // By a package's rule, for an account or a group's members; a rule for
    // the administrators needs no row.
    let rule = |whom: &str, result: &str| {
        format!(
            "polkit.addRule(function(action, subject) {{ if (action.id == \"{OPEN}\" && \
             {whom}) {{ return polkit.Result.{result}; }} }});"
        )
    };
    for whom in ["subject.user == \"bob\"", "subject.isInGroup(\"example\")"] {
        for result in ["YES", "AUTH_SELF", "AUTH_SELF_KEEP"] {
            assert_eq!(
                implied_refusal(&implying_file([admin; 3]), Some(&rule(whom, result))),
                Some(said("the package's rules file 10-x.rules")),
                "{whom} {result}"
            );
        }
        for result in ["NO", "AUTH_ADMIN", "AUTH_ADMIN_KEEP"] {
            assert_eq!(
                implied_refusal(&implying_file([admin; 3]), Some(&rule(whom, result))),
                None
            );
        }
    }
    assert_eq!(
        implied_refusal(
            &implying_file([admin; 3]),
            Some(&rule("subject.isInGroup(\"sudo\")", "YES"))
        ),
        None
    );
    // Through an action that grants root, which a decided rule grants the
    // login daemon -- itself no administrator.
    let manage = "org.freedesktop.systemd1.manage-units";
    let through_root = declared(&[
        (OPEN, [admin; 3], &[]),
        (manage, [Implicit::AuthAdminKeep; 3], &[INNER]),
        (INNER, [Implicit::AuthAdminKeep; 3], &[]),
    ]);
    let decided = DECIDED
        .iter()
        .find(|decided| decided.action == manage)
        .expect("the login daemon's rule");
    assert_eq!(
        implied_refusal(&through_root, None),
        Some(format!(
            "{INNER}, implied by {manage}, which a person who is no administrator is granted by \
             {}, is classified neither root-granting nor ordinary",
            decided.reason
        ))
    );
}

/// Verifies: REQ-SEC-7. What an action implies needs no row where the
/// decision never grants it through the implication -- an action that
/// grants root, one the image lacks, the implying action itself -- or
/// where it stands on one; and an implying action on no row is named
/// before what it implies, whatever their order. Technique: controls of
/// the breaker above, and the order of findings. Oracle: the decision's
/// steps 1 and 5, and the classification's purpose: a row is asked for
/// an action a person is reached by.
#[test]
fn what_an_action_implies_needs_a_row_only_where_a_person_is_granted_it() {
    let manage = "org.freedesktop.systemd1.manage-units";
    let to_root = declared(&[
        (
            OPEN,
            [Implicit::Yes; 3],
            &[OPEN, manage, "org.example.Absent.do"],
        ),
        (manage, [Implicit::AuthAdminKeep; 3], &[]),
    ]);
    assert_eq!(implied_refusal(&to_root, None), None);
    // An implying action on no row is named itself first, even where the
    // action it implies comes before it: classified root-granting, it
    // would reach nobody, and no row is asked for its implied one.
    let outer = "org.example.Implied.zouter";
    let unrowed = declared(&[
        (outer, [Implicit::Yes; 3], &[INNER]),
        (INNER, [Implicit::AuthAdminKeep; 3], &[]),
    ]);
    assert_eq!(
        implied_refusal(&unrowed, None),
        Some(format!(
            "{outer}, which a person who is no administrator is granted by its defaults, is \
             classified neither root-granting nor ordinary"
        ))
    );
    let rowed = compile(&Sources {
        policies: &[("i.policy", implying_file([Implicit::Yes; 3]).as_bytes())],
        ordinary: &[
            Ordinary {
                action: OPEN,
                reason: "the tests' implying action",
            },
            Ordinary {
                action: INNER,
                reason: "the tests' implied action",
            },
        ],
        ..bare()
    })
    .expect("taken");
    assert_eq!(
        rowed
            .implying(INNER)
            .map(|(identifier, _)| identifier)
            .collect::<Vec<_>>(),
        [OPEN]
    );
    assert_eq!(rowed.implying(OPEN).count(), 0);
}

/// Verifies: REQ-SEC-7. logind's message of a scheduled shutdown, which
/// systemd 257 implies from `login1.power-off` -- `yes` at the active seat
/// -- stands classified ordinary by atomos itself: an image with logind's
/// actions and no rows of its own compiles. Technique: positive check on
/// the real declarations' defaults and implication (the images' survey of
/// trixie's `org.freedesktop.login1.policy`). Oracle: the coordinator's
/// 2026-12-24 19:20 ruling.
#[test]
fn logind_s_shutdown_message_implied_by_power_off_stands_classified_ordinary() {
    let admin_keep = Implicit::AuthAdminKeep;
    let wall = "org.freedesktop.login1.set-wall-message";
    let logind = declared(&[
        (
            "org.freedesktop.login1.power-off",
            [admin_keep, admin_keep, Implicit::Yes],
            &[wall],
        ),
        (wall, [admin_keep; 3], &[]),
    ]);
    let table = compile(&Sources {
        policies: &[("org.freedesktop.login1.policy", logind.as_bytes())],
        ordinary: &[],
        ..bare()
    })
    .expect("taken");
    assert_eq!(
        table
            .implying(wall)
            .map(|(identifier, _)| identifier)
            .collect::<Vec<_>>(),
        ["org.freedesktop.login1.power-off"]
    );
    let row = ORDINARY
        .iter()
        .find(|row| row.action == wall)
        .expect("an ordinary row");
    assert!(row.reason.contains("login1.power-off") && row.reason.contains("login1.reboot"));
}

/// A file of the tests' named `name`, its bytes.
fn fixture(name: &str) -> Vec<u8> {
    files()
        .into_iter()
        .find(|(file, _)| file == name)
        .expect("a fixture")
        .1
}

/// Verifies: REQ-SEC-8. An action two files declare fails the build,
/// naming both files in the order of their names, whichever came first.
/// Technique: both orders. Oracle: the rule that the catalogue has one
/// declaration per action.
#[test]
fn an_action_declared_by_two_files_fails_naming_both() {
    let login = fixture("org.freedesktop.login1.policy");
    for policies in [
        [
            ("b.policy", login.as_slice()),
            ("a.policy", login.as_slice()),
        ],
        [
            ("a.policy", login.as_slice()),
            ("b.policy", login.as_slice()),
        ],
    ] {
        let error = compile(&Sources {
            policies: &policies,
            ..bare()
        })
        .expect_err("refused");
        assert_eq!(
            atomos_error::said(&error),
            "org.freedesktop.login1.chvt is declared by both a.policy and b.policy"
        );
    }
}

#[test]
fn a_malformed_file_or_an_owner_who_is_no_account_fails_the_build() {
    let broken = compile(&Sources {
        policies: &[("broken.policy", b"<policyconfig>")],
        ..bare()
    })
    .expect_err("refused");
    assert!(
        atomos_error::said(&broken).starts_with(
            "the actions' file broken.policy does not read: it is no XML of polkit's actions"
        ),
        "{}",
        atomos_error::said(&broken)
    );
    let mechanism = fixture("org.example.Mechanism.policy");
    let owner = compile(&Sources {
        policies: &[("m.policy", &mechanism)],
        scripts: &[],
        passwd: "root:x:0:0:root:/root:/bin/sh\n",
        ..bare()
    })
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&owner),
        "org.example.Mechanism.read's owner example-mechanism is no account of the image's"
    );
    let administrator = compile(&Sources {
        policies: &[],
        scripts: &[],
        administrators: &["eve"],
        ..bare()
    })
    .expect_err("refused");
    assert_eq!(
        atomos_error::said(&administrator),
        "the administrator's account eve is no account of the image's"
    );
}

/// The table's JSON reads back as the table, and nothing else reads.
#[test]
fn the_table_reads_back_as_itself_and_nothing_else_does() {
    let table = table();
    let json = table.json().expect("written");
    assert_eq!(read(json.as_bytes()).expect("read"), table);
    assert!(matches!(read(b"{}"), Err(Error::Json(_))));
    assert!(matches!(read(b"not json"), Err(Error::Json(_))));
    let extra = json.replacen('{', "{\"extra\": 1,", 1);
    assert!(matches!(read(extra.as_bytes()), Err(Error::Json(_))));
    let renamed = json.replace("org.example.Mechanism.nothing", "org..nothing");
    assert!(matches!(
        read(renamed.as_bytes()),
        Err(Error::Identifier(identifier)) if identifier == "org..nothing"
    ));
    assert_eq!(
        atomos_error::said(&Error::Identifier("x".to_owned())),
        "the authority's table names the action \"x\", which is no identifier"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-8. The catalogue compiled from the same files in
    /// another order is the same table. Technique: metamorphic -- every
    /// permutation of the actions' files, the rules files reversed. Oracle: the table compiled in the order of
    /// the files' names.
    #[test]
    fn the_same_files_in_any_order_compile_to_the_same_table(
        order in Just((0..files().len()).collect::<Vec<usize>>()).prop_shuffle()
    ) {
        let files = files();
        let policies: Vec<(&str, &[u8])> = order
            .iter()
            .map(|index| (files[*index].0.as_str(), files[*index].1.as_slice()))
            .collect();
        let mut scripts = scripts();
        scripts.reverse();
        let shuffled = compile(&Sources {
            policies: &policies,
            scripts: &borrowed(&scripts),
            administrators: &["ada"],
            ..bare()
        })
        .expect("a table");
        prop_assert_eq!(shuffled, table());
    }
}

/// Verifies: REQ-SEC-241. The prompt's absence is declared for the
/// machine's administrators alone: the build fails on an account the list
/// declares it for that is no administrator holding `full` there, or no
/// account of the image's, and a table that says it of anybody else does
/// not read (breaker: a table changed after the build). Technique:
/// partition of the declared accounts. Oracle: Q-364 as the owner gave it,
/// read with D-20261223-0818.
#[test]
fn the_prompt_s_absence_is_an_administrator_s_alone() {
    for (account, said) in [
        (
            "bob",
            "bob is declared without the prompt, and is no administrator holding full on the \
             machine",
        ),
        (
            "eve",
            "eve is declared without the prompt, and is no administrator holding full on the \
             machine",
        ),
    ] {
        let refused = compile(&Sources {
            administrators: &["ada"],
            unprompted: &[account],
            ..bare()
        })
        .expect_err("refused");
        assert_eq!(atomos_error::said(&refused), said);
    }
    let declared = compile(&Sources {
        administrators: &["ada"],
        unprompted: &["ada"],
        ..bare()
    })
    .expect("compiled");
    assert_eq!(declared.unprompted, BTreeSet::from([1000]));
    assert_eq!(
        read(declared.json().expect("written").as_bytes()).expect("read"),
        declared
    );
    let mut changed = declared;
    changed.unprompted.insert(1001);
    let refused = read(changed.json().expect("written").as_bytes()).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "the account of uid 1001 is declared without the prompt, and is no administrator \
         holding full on the machine"
    );
}
