// SPDX-License-Identifier: Apache-2.0

//! Who may sign in on a machine, as the configuration says it
//! (D-20261229-2201-2, D-20261229-2325): a role's `sign_in` and `groups`
//! read and each reference resolved at its line, the table each machine's
//! image carries derived from the roles that name it, said among `atomos
//! validate`'s decisions, claimed on the machine, and judged by the one
//! judgement (`atomos_access::sign_in::may_sign_in`) as the login daemon
//! judges it.

mod common;

use atomos_access::sign_in::{Ground, IN_IMAGE, Person, Session, may_sign_in};
use atomos_config::error::Error;
use atomos_config::expectations::Check;
use atomos_config::schema::Config;
use atomos_config::schema::roles::{By, groups_made, made_id};
use atomos_vault::administrator::rights::{Grants, Held, Place};

use common::claims::claim;
use common::places::line_of;
use common::projects::{held_by, machine, of_a_project};
use common::refusals::refused_at;

/// A person of the machine's file who joins `groups`.
fn person_in(groups: &str) -> String {
    format!(
        "users:\n  - name: alice\n    service: false\n    shell: /bin/bash\n    groups: \
         [{groups}]\n"
    )
}

/// A project of two sites and three machines -- `gw` at berlin, `nas`
/// built from the image `office` at hamburg, the class `desks` at berlin
/// -- whose roles are `roles`, the block's lines below `roles:`.
fn at_two_sites(roles: &str) -> String {
    format!(
        "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n  - name: hamburg\n    timezone: \
         Europe/Berlin\nroles:\n{roles}name: office\nmachines:\n  - name: gw\n    site: \
         berlin\n    instances: one\n  - name: nas\n    file: office.atomos.yaml\n    site: \
         hamburg\n    instances: one\n  - name: desks\n    site: berlin\n    instances: many\n"
    )
}

/// The roles of the decision table: one named by each kind of place, and
/// one with no `sign_in`, each held by the group `developers`, the
/// project's own, which the `users` module makes.
const BY_EACH_PLACE: &str = "  - name: gateway\n    sign_in:\n      machines: [gw]\n    groups: \
                             [developers]\n  - name: northern\n    sign_in:\n      sites: \
                             [hamburg]\n    groups: [developers]\n  - name: office-people\n    \
                             sign_in:\n      images: [office]\n    groups: [developers]\n  - \
                             name: household\n";

/// A role's line of a table as [`tabled`] says it: its name, its line,
/// its groups and the list that names the machine.
type Tabled = (String, u64, Vec<String>, By);

/// What `config`'s table says: its session, and each role's name, line
/// and groups, with the list that names the machine.
fn tabled(config: &Config) -> (Session, Vec<Tabled>) {
    let here = &config.sign_in;
    (
        here.table.session,
        here.table
            .roles
            .iter()
            .zip(&here.named)
            .map(|(role, (by, _))| {
                assert_eq!(role.at.file, "atomos.project.yaml");
                (role.name.clone(), role.at.line, role.groups.clone(), *by)
            })
            .collect(),
    )
}

/// Verifies: D-20261229-2201-2 (who may sign in, per machine or group of
/// machines). Technique: decision table -- each kind of place a role's
/// `sign_in` names (a machine, a site, an image) against each machine,
/// and a role that names none. Oracle: specification -- a machine's table
/// holds the roles that name it by itself, its site or its image, in the
/// file's order, each at its line with its groups, and the list that
/// names it the most particular; none other.
#[test]
fn each_machine_s_table_holds_the_roles_that_name_it_by_machine_site_or_image() {
    let project = at_two_sites(BY_EACH_PLACE);
    let users = vec!["developers".to_owned()];
    let at = |name: &str| line_of(&project, &format!("  - name: {name}"));
    for (name, expected) in [
        ("gw", vec![("gateway", By::Machine)]),
        (
            "nas",
            vec![("northern", By::Site), ("office-people", By::Image)],
        ),
        ("desks", vec![]),
    ] {
        let config = machine(&project, name, &person_in("developers")).expect(name);
        assert_eq!(
            tabled(&config),
            (
                Session::None,
                expected
                    .into_iter()
                    .map(|(role, by)| (role.to_owned(), at(role), users.clone(), by))
                    .collect()
            ),
            "{name}"
        );
    }
}

/// Verifies: D-20261229-2325, D-20261229-2201-2 (the defaults where no
/// role names the machine). Technique: partition of the image's session.
/// Oracle: specification -- the table holds no role and says the session;
/// `atomos validate`'s decisions say who signs in and why, administrators
/// beside.
#[test]
fn where_no_role_names_the_machine_its_session_decides_and_the_explanation_says_so() {
    let with_a_desktop = format!("{}desktop:\n  users: [alice]\n", person_in("staff"));
    for (source, session, decided) in [
        (
            with_a_desktop.as_str(),
            Session::Person,
            "every person of the project, and administrators where root is theirs",
        ),
        (
            "",
            Session::None,
            "its administrators where root is theirs, alone",
        ),
    ] {
        let config = common::projects::on("", source).expect("taken");
        assert_eq!(tabled(&config), (session, Vec::new()));
        let decision = atomos_config::decisions::derive(&config)
            .into_iter()
            .find(|decision| decision.about == "sign-in")
            .expect("said");
        assert_eq!(decision.decided, decided);
        assert!(
            decision
                .because
                .contains("no role's `sign_in` names this machine")
        );
    }
    let project = at_two_sites(BY_EACH_PLACE);
    let config = machine(&project, "nas", &person_in("developers")).expect("nas");
    let decision = atomos_config::decisions::derive(&config)
        .into_iter()
        .find(|decision| decision.about == "sign-in")
        .expect("said");
    assert_eq!(
        decision.decided,
        format!(
            "the people of the roles northern (atomos.project.yaml:{}), office-people \
             (atomos.project.yaml:{}), and administrators where root is theirs",
            line_of(&project, "  - name: northern"),
            line_of(&project, "  - name: office-people")
        )
    );
}

/// Verifies: REQ-SEC-287, D-20261229-2201-2 (one judgement, of the table the
/// image carries). Technique: decision table -- a member of the role's group,
/// a person of another group, an administrator holding `full` and one holding
/// nothing, on the machine a role names and on one none does. Oracle:
/// specification.
#[test]
fn the_judgement_of_a_derived_table_admits_the_role_s_members_and_root() {
    let project = at_two_sites(BY_EACH_PLACE);
    let gw = machine(&project, "gw", &person_in("developers")).expect("gw");
    let desks = machine(&project, "desks", &person_in("developers")).expect("desks");
    let here = Place {
        machine: "gw",
        site: Some("berlin"),
    };
    let member = ["developers".to_owned()];
    let other = ["staff".to_owned()];
    let judged = |config: &Config, memberships: &[String], held: &Held| {
        let person = Person {
            account: "alice",
            memberships,
        };
        may_sign_in(&config.sign_in.table, &person, held).admits()
    };
    let nothing = Held::default();
    let owner = Grants::full().on(here);
    assert!(judged(&gw, &member, &nothing));
    assert!(!judged(&gw, &other, &nothing));
    assert!(judged(&gw, &other, &owner));
    // No role names the class, whose image opens no person's session: its
    // administrators alone.
    assert!(!judged(&desks, &member, &nothing));
    assert!(judged(&desks, &member, &owner));
    let person = Person {
        account: "alice",
        memberships: &other,
    };
    assert!(matches!(
        may_sign_in(&gw.sign_in.table, &person, &nothing),
        Ground::NoRole { roles } if roles.len() == 1 && roles[0].name == "gateway"
    ));
}

/// Verifies: REQ-SEC-27 (a role held by the project's own group without
/// Identity: the coordinator's ruling of the signinrule review's decision
/// 1). Technique: scenario -- a role held by `developers`, a group no
/// Debian image has, which the machine's person joins; and the person
/// given the id the group's name leads to. Oracle: specification -- taken,
/// the group made by the users module and its member admitted; the shared
/// id refused at the `uid`, the role's group beside it.
#[test]
fn a_group_of_the_project_s_own_a_role_names_is_made_where_a_person_joins_it() {
    let project = at_two_sites(
        "  - name: developers\n    sign_in:\n      machines: [gw]\n    groups: [developers]\n",
    );
    let gw = machine(&project, "gw", &person_in("developers")).expect("taken");
    let made: Vec<&str> = groups_made(&gw)
        .into_iter()
        .map(|group| group.value.as_str())
        .collect();
    assert_eq!(made, ["developers"]);
    let person = Person {
        account: "alice",
        memberships: &["developers".to_owned()],
    };
    assert!(may_sign_in(&gw.sign_in.table, &person, &Held::default()).admits());
    // A group a person's account brings is never made.
    let project = at_two_sites(
        "  - name: developers\n    sign_in:\n      machines: [gw]\n    groups: [bob]\n",
    );
    let source = format!(
        "{}  - name: bob\n    service: false\n    shell: /bin/bash\n",
        person_in("bob")
    );
    let gw = machine(&project, "gw", &source).expect("taken");
    let made: Vec<&str> = groups_made(&gw)
        .into_iter()
        .map(|group| group.value.as_str())
        .collect();
    assert_eq!(made, Vec::<&str>::new());

    let id = made_id("developers");
    let project = at_two_sites(
        "  - name: developers\n    sign_in:\n      machines: [gw]\n    groups: [developers]\n",
    );
    let source = format!("{}    uid: {id}\n", person_in("developers"));
    let Err(Error::Contradiction(contradiction)) = machine(&project, "gw", &source) else {
        panic!("a person with the id of a group made taken");
    };
    assert_eq!(
        (
            contradiction.primary.field.as_str(),
            contradiction.primary.location.line
        ),
        ("users.uid", line_of(&source, "    uid: "))
    );
    let beside = &contradiction.related[0];
    assert_eq!(
        (beside.field.as_str(), beside.location.line),
        (
            "roles.groups",
            line_of(&project, "    groups: [developers]")
        )
    );
    assert!(
        contradiction.remedy.contains("`uid: "),
        "{}",
        contradiction.remedy
    );
}

/// The first two names, `team<N>`, that lead to one id in the people's
/// range: a group's made for a role ([`made_id`]), and a person's account's
/// of the same name, as both are derived alike.
fn one_id() -> (String, String) {
    let names: Vec<String> = (0..20_000).map(|number| format!("team{number}")).collect();
    names
        .iter()
        .enumerate()
        .find_map(|(at, second)| {
            names[..at]
                .iter()
                .find(|first| made_id(first) == made_id(second))
                .map(|first| (first.clone(), second.clone()))
        })
        .expect("two names of one id among 20000")
}

/// Verifies: REQ-SEC-27, Q-125 (a group made for a role takes no declared
/// account's id). Technique: boundary -- a person whose name, with no
/// `uid` written, leads to the id a group made for a role wants. Oracle:
/// specification -- refused at the person's name, the role's group beside
/// it, a free `uid` proposed.
#[test]
fn a_person_whose_name_leads_to_a_made_group_s_id_is_refused_at_the_name() {
    let (group, person) = one_id();
    let project = at_two_sites(&format!(
        "  - name: a\n    sign_in:\n      machines: [gw]\n    groups: [{group}]\n"
    ));
    let source = format!(
        "users:\n  - name: {person}\n    service: false\n    shell: /bin/bash\n    groups: \
         [{group}]\n"
    );
    let Err(Error::Contradiction(contradiction)) = machine(&project, "gw", &source) else {
        panic!("a person with a made group's id taken");
    };
    assert_eq!(
        (
            contradiction.primary.field.as_str(),
            contradiction.primary.location.line
        ),
        (
            "users.name",
            line_of(&source, &format!("  - name: {person}"))
        )
    );
    assert_eq!(
        (
            contradiction.related[0].field.as_str(),
            contradiction.related[0].location.line
        ),
        ("roles.groups", line_of(&project, "    groups: ["))
    );
    assert!(
        contradiction.remedy.contains("`uid: "),
        "{}",
        contradiction.remedy
    );
}

/// Verifies: REQ-SEC-27, Q-125 (a group made for a role keeps the id its
/// name leads to: the review of fix round 1, finding 3). Technique:
/// boundary -- the first two names whose ids are one, each held by a role
/// and joined by the person. Oracle: specification -- refused at the
/// second group, the first beside it, never the second given the next id.
#[test]
fn two_groups_made_for_roles_whose_names_lead_to_one_id_are_refused() {
    let (first, second) = one_id();
    let (first, second) = (first.as_str(), second.as_str());
    let project = at_two_sites(&format!(
        "  - name: a\n    sign_in:\n      machines: [gw]\n    groups: [{first}]\n  - name: \
         b\n    sign_in:\n      machines: [gw]\n    groups: [{second}]\n"
    ));
    let source = person_in(&format!("{first}, {second}"));
    let Err(Error::Contradiction(contradiction)) = machine(&project, "gw", &source) else {
        panic!("two made groups of one id taken");
    };
    let at = |group: &str| line_of(&project, &format!("    groups: [{group}]"));
    assert_eq!(
        (
            contradiction.primary.field.as_str(),
            contradiction.primary.location.line
        ),
        ("roles.groups", at(second))
    );
    let beside = &contradiction.related[0];
    assert_eq!(
        (beside.field.as_str(), beside.location.line),
        ("roles.groups", at(first))
    );
    assert!(
        contradiction
            .problem
            .contains(&format!("would both have the id {}", made_id(first))),
        "{}",
        contradiction.problem
    );
    // Either alone is taken.
    for group in [first, second] {
        let alone = at_two_sites(&format!(
            "  - name: a\n    sign_in:\n      machines: [gw]\n    groups: [{group}]\n"
        ));
        if let Err(error) = machine(&alone, "gw", &person_in(group)) {
            panic!("{group} alone refused: {}", atomos_error::said(&error));
        }
    }
}

/// Verifies: REQ-SEC-287 (the session a machine opens at its start is a
/// way in, judged by the one judgement). Technique: partition -- the person
/// `desktop.users` names in the group of the role that names the machine,
/// and in another while a second person holds the role. Oracle:
/// specification -- taken; refused at the person's line, naming the role
/// that would admit.
#[test]
fn the_person_a_desktop_opens_a_session_for_at_its_start_is_one_the_table_admits() {
    let project = at_two_sites(BY_EACH_PLACE);
    let desktop = "desktop:\n  users: [alice]\n";
    let member = format!("{}{desktop}", person_in("developers"));
    assert!(machine(&project, "gw", &member).is_ok());
    // bob holds the role; alice, whose session the desktop opens, does not.
    let other = format!(
        "{}  - name: bob\n    service: false\n    shell: /bin/bash\n    groups: \
         [developers]\n{desktop}",
        person_in("staff")
    );
    let Err(Error::Invalid(invalid)) = machine(&project, "gw", &other) else {
        panic!("a person no role admits taken");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("desktop.users", line_of(&other, "  users: [alice]"))
    );
    assert!(
        invalid.found.contains("gateway (atomos.project.yaml:"),
        "{}",
        invalid.found
    );
}

/// Verifies: REQ-SEC-287 (the table every way in judges by is what the
/// image carries). Technique: scenario -- a machine a role names by
/// itself, and one two roles name by its site and its image. Oracle:
/// specification -- the session claimed from `desktop` (no block: its
/// default), each role's line from the list that names the machine and
/// again from its first group, each asking the table for the line whole;
/// no claim of a role that does not name it.
#[test]
fn each_line_of_the_table_is_claimed_from_what_wrote_it() {
    let project = at_two_sites(BY_EACH_PLACE);
    let contains = |needle: String| Check::FileContains {
        path: IN_IMAGE.to_owned(),
        needle,
    };
    for (name, named, absent) in [
        (
            "gw",
            vec![("gateway", "roles.sign_in.machines", "      machines: [gw]")],
            "northern",
        ),
        (
            "nas",
            vec![
                ("northern", "roles.sign_in.sites", "      sites: [hamburg]"),
                (
                    "office-people",
                    "roles.sign_in.images",
                    "      images: [office]",
                ),
            ],
            "gateway",
        ),
    ] {
        let config = machine(&project, name, &person_in("developers")).expect(name);
        let claims = atomos_config::expectations::derive(&config);
        let session = claim(&claims, "users:sign_in_session");
        assert_eq!(
            (session.origin.field(), session.origin.line()),
            ("desktop", None)
        );
        assert_eq!(session.check, contains("\nsession none\n".to_owned()));
        for (role, field, at) in named {
            let line = format!(
                "\nrole {role} atomos.project.yaml:{} developers\n",
                line_of(&project, &format!("  - name: {role}"))
            );
            let by = claim(&claims, &format!("users:sign_in/{role}"));
            assert_eq!(
                (by.origin.field(), by.origin.line()),
                (field, Some(line_of(&project, at)))
            );
            assert_eq!(by.check, contains(line.clone()));
            let held = claim(&claims, &format!("users:sign_in_held/{role}"));
            assert_eq!(
                (held.origin.field(), held.origin.line()),
                ("roles.groups", Some(line_of(&project, at) + 1))
            );
            assert_eq!(held.check, contains(line));
        }
        assert!(
            claims
                .iter()
                .all(|claim| claim.id != format!("users:sign_in/{absent}")),
            "{name}"
        );
    }
}

/// The field and line `project` is refused at, where its machine `gw`'s
/// file is `source`.
fn refused_field_line(project: &str, source: &str) -> (String, u64) {
    match machine(project, "gw", source) {
        Err(Error::Invalid(invalid)) => (invalid.field.clone(), invalid.location.line),
        Err(other) => (refused_at(&other), 0),
        Ok(_) => panic!("{project:?} is taken"),
    }
}

/// Verifies: REQ-SEC-27, docs/schema/rules.md S-ROLE-9 (every reference resolved)
/// for a role's `sign_in` and `groups`. Technique: equivalence partition
/// of what a role writes wrong. Oracle: specification -- each refused at
/// its own line, the field named.
#[test]
fn a_place_or_a_group_the_project_lacks_is_refused_at_its_line() {
    let source = person_in("developers");
    for (roles, field, at) in [
        (
            "  - name: r\n    sign_in:\n      machines: [router]\n",
            "roles.sign_in.machines",
            "      machines: [router]",
        ),
        (
            "  - name: r\n    sign_in:\n      sites: [paris]\n",
            "roles.sign_in.sites",
            "      sites: [paris]",
        ),
        (
            "  - name: r\n    sign_in:\n      images: [gw2]\n",
            "roles.sign_in.images",
            "      images: [gw2]",
        ),
        (
            "  - name: r\n    sign_in:\n      images: [office, office]\n",
            "roles.sign_in.images",
            "      images: [office, office]",
        ),
        (
            "  - name: r\n    sign_in: {}\n",
            "roles.sign_in",
            "    sign_in: {}",
        ),
        (
            "  - name: r\n    sign_in:\n      machines: [gw]\n",
            "roles.sign_in",
            "      machines: [gw]",
        ),
        (
            "  - name: r\n    sign_in:\n      machines: [gw]\n    groups: [Users]\n",
            "roles.groups",
            "    groups: [Users]",
        ),
        (
            "  - name: r\n    sign_in:\n      machines: [gw]\n    groups: [developers, \
             developers]\n",
            "roles.groups",
            "    groups: [developers, developers]",
        ),
        (
            "  - name: r\n    sign_in:\n      machines: [gw]\n    groups: [accounting]\n",
            "roles.groups",
            "    groups: [accounting]",
        ),
    ] {
        let project = at_two_sites(roles);
        assert_eq!(
            refused_field_line(&project, &source),
            (field.to_owned(), line_of(&project, at)),
            "{roles}"
        );
    }
    // A project of no site, and one whose persons join no group, say so.
    for (roles, source, said) in [
        (
            "roles:\n  - name: r\n    sign_in:\n      sites: [paris]\n    groups: [developers]\n",
            source.as_str(),
            "\"paris\", where the project has no site",
        ),
        (
            "roles:\n  - name: r\n    sign_in:\n      machines: [gw]\n    groups: [developers]\n",
            "",
            "\"developers\", where no person's account joins a group",
        ),
    ] {
        let Err(Error::Invalid(invalid)) = common::projects::on(roles, source) else {
            panic!("{roles} taken");
        };
        assert_eq!(invalid.found, said, "{roles}");
    }
    // The class's name is a machine of the project, as an administrator's
    // right names it, and its file an image.
    let project = at_two_sites(
        "  - name: r\n    sign_in:\n      machines: [desks]\n      images: [desks, gw]\n    \
         groups: [developers]\n",
    );
    assert!(machine(&project, "gw", &source).is_ok());
}

/// Verifies: REQ-SEC-27, docs/schema/rules.md S-ROLE-9 for an image two
/// machines are built from. Technique: equivalence partition -- the
/// shared image named, and an unknown one beside it. Oracle:
/// specification -- both machines are the role's, and the refusal lists
/// the project's images each once.
#[test]
fn an_image_two_machines_share_is_one_image() {
    let source = person_in("developers");
    // An image two machines are built from is one image: a role names it
    // once, and both are its.
    let shared = at_two_sites(
        "  - name: r\n    sign_in:\n      images: [office]\n    groups: [developers]\n",
    )
    .replacen(
        "  - name: desks\n",
        "  - name: nas2\n    file: office.atomos.yaml\n    site: hamburg\n    instances: \
         one\n  - name: desks\n",
        1,
    );
    for name in ["nas", "nas2"] {
        let built = machine(&shared, name, &source).expect(name);
        assert_eq!(built.sign_in.table.roles.len(), 1, "{name}");
    }
    // And the project's images a refusal lists name each image once.
    let unknown = shared.replacen("images: [office]", "images: [office, atlantis]", 1);
    let Err(Error::Invalid(invalid)) = machine(&unknown, "nas2", &source) else {
        panic!("{unknown} taken");
    };
    assert_eq!(
        invalid.found,
        "\"atlantis\", where the project has gw, office, desks"
    );
}

/// Verifies: REQ-SEC-27 (a role never hands a person a service's group:
/// the coordinator's ruling of 2027-01-01 20:12). Technique: equivalence
/// partition of whose a group is -- root's, base-passwd's, a package's,
/// atomos's own service's and device's, a declared service account's, a
/// service's under `services`. Oracle: specification -- each refused by
/// its name at the role's group, saying whose it is.
#[test]
fn a_group_of_the_system_s_own_range_or_a_service_s_never_holds_a_role() {
    let role = |group: &str| {
        format!("roles:\n  - name: r\n    sign_in:\n      machines: [gw]\n    groups: [{group}]\n")
    };
    let joined =
        |group: &str| format!("{}  - name: {group}\n    service: true\n", person_in(group));
    let service = |group: &str| {
        format!(
            "{}services:\n  - name: {group}\n    command: [/usr/bin/true]\n",
            person_in(group)
        )
    };
    for (group, source, whose) in [
        ("root", person_in("developers"), "root's own"),
        ("sudo", person_in("sudo"), "base-passwd's, with the id 27"),
        (
            "users",
            person_in("users"),
            "base-passwd's, with the id 100",
        ),
        (
            "docker",
            person_in("developers"),
            "the one `docker.io` creates",
        ),
        (
            "atomos-backup",
            person_in("developers"),
            "one atomos makes for a service or a device of its own",
        ),
        (
            "atomos-gpio",
            person_in("developers"),
            "one atomos makes for a service or a device of its own",
        ),
        (
            "builds",
            joined("builds"),
            "the own group of a service account under `users`",
        ),
        (
            "notes",
            service("notes"),
            "the own group of the account of a service under `services`",
        ),
    ] {
        let blocks = role(group);
        let Err(Error::Invalid(invalid)) = common::projects::on(&blocks, &source) else {
            panic!("{group} taken as a role's group");
        };
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            ("roles.groups", line_of(&blocks, "    groups: ")),
            "{group}"
        );
        assert_eq!(invalid.found, format!("{group:?}, {whose}"), "{group}");
    }
}

/// Verifies: REQ-SEC-27, Q-356 and decision 0388 as D-20261229-2201-2 reads them (the
/// groups the project's file names hold a role only where no plane runs
/// Identity). Technique: partition of the project's kind. Oracle:
/// specification -- refused at the group in a managed project, taken in an
/// image project; a managed project's roles held by `unbuilt-roles`, an image
/// project's role that lets people sign in not.
#[test]
fn a_role_s_groups_are_the_file_s_only_where_no_plane_runs_identity() {
    let roles = "roles:\n  - name: developers\n    sign_in:\n      machines: [gw]\n";
    let held = format!("{roles}    groups: [developers]\n");
    let Err(Error::Invalid(invalid)) =
        common::projects::on(&format!("plane: gw\n{held}"), &person_in("developers"))
    else {
        panic!("a managed project's group taken");
    };
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("roles.groups", 6)
    );
    assert!(
        invalid.remedy.contains("decision 0388"),
        "{}",
        invalid.remedy
    );
    let managed = common::projects::on(&format!("plane: gw\n{roles}"), "").expect("taken");
    assert!(held_by(&managed, "unbuilt-roles").is_some());
    let image = common::projects::on(&held, &person_in("developers")).expect("taken");
    assert!(held_by(&image, "unbuilt-roles").is_none());
    let without = of_a_project("roles:\n  - name: household\n").expect("taken");
    assert!(held_by(&without, "unbuilt-roles").is_some());
}
