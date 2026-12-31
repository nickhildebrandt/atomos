// SPDX-License-Identifier: Apache-2.0

//! The decision held to polkit(8)'s semantics and to D-20261231-0133: no
//! list names an administrator to the authority, which grants root to
//! nobody but root and refuses every administrator's challenge until the
//! certificate check at the screen stands; who may check for whom; and the
//! verdict once presence is known.

mod common;

use std::collections::BTreeSet;

use atomos_access::presence::{
    Absence, Channel, Facts, Focus, Requester, Screen, Session, USER, presence,
};
use atomos_access::record::Source;
use atomos_access::verdict::{Answer, Grade};
use atomos_authority_model::action::{Implicit, Standing};
use atomos_authority_model::decide::{
    Asked, Authenticates, Caller, Challenge, Checker, Mechanism, Outcome, Refusal, Subject,
    Unentitled, check, checker, decide, verdict,
};
use atomos_authority_model::rights::{ORDINARY, Ordinary, grants_root};
use atomos_authority_model::subject::{Details, VALUE};
use atomos_authority_model::table::{Error, Sources, Table, compile};
use atomos_authority_model::temporary::{KEPT, MOST, Temporary};
use atomos_dbus::value::{Array, Value};
use proptest::prelude::*;

use common::{bare, borrowed, declared, files, table};

/// `ada`'s account, whom a project would list as its administrator: no
/// list reaches the authority (D-20261231-0133), so she is a person as any.
const ADMINISTRATOR: u32 = 1000;

/// A person's account, `bob`.
const PERSON: u32 = 1001;

/// The login daemon's account.
const LOGIN: u32 = 990;

/// A subject: process `process` of `uid`, in no group, standing so.
fn subject(process: u64, uid: u32, standing: Standing) -> Subject<u64> {
    Subject {
        process,
        uid,
        groups: BTreeSet::new(),
        standing,
    }
}

/// What `subject` is answered for `action` without details or temporary
/// authorisations.
fn answered(table: &Table, subject: &Subject<u64>, action: &str) -> Outcome {
    decide(
        table,
        &Temporary::default(),
        subject,
        action,
        &Details::new(),
        0,
    )
}

/// A challenge of `authenticates`, kept or not, from the default.
fn challenged(authenticates: Authenticates, keep: bool) -> Outcome {
    Outcome::Challenged(
        Challenge {
            authenticates,
            keep,
        },
        Source::Default,
    )
}

/// What polkit(8) answers an implicit authorisation, with atomos's
/// `auth_admin`: refused to everybody, since no administrator is asked
/// until the certificate check at the screen stands (D-20261231-0133).
fn oracle(implicit: Implicit) -> Outcome {
    match implicit {
        Implicit::No => Outcome::Refused(Refusal::Implicit, Source::Default),
        Implicit::Yes => Outcome::Authorised(Source::Default),
        Implicit::AuthSelf => challenged(Authenticates::Itself, false),
        Implicit::AuthSelfKeep => challenged(Authenticates::Itself, true),
        Implicit::AuthAdmin | Implicit::AuthAdminKeep => {
            Outcome::Refused(Refusal::Administrator, Source::Default)
        }
    }
}

/// Verifies: REQ-SEC-7, REQ-SEC-241. Every action of the tests' files,
/// for every standing, for the account a project would list as its
/// administrator and for another person, with a kept authorisation of the
/// check or without: the implicit authorisation polkit(8) gives that
/// standing, an `auth_admin` refused to both, an action that grants root
/// refused to both, and a challenge met by the authorisation kept for it.
/// Technique: decision table, action defaults x session state x subject
/// x kept authorisation. Oracle: polkit(8)'s documented semantics -- its
/// temporary authorisations checked after the implicit answer -- and
/// D-20261231-0133 (no list grants root or an administrator's challenge).
#[test]
fn every_action_answers_each_standing_as_polkit_says_and_no_list_grants_more() {
    let table = table();
    for (identifier, action) in &table.actions {
        for (standing, uid, kept) in [Standing::Any, Standing::Inactive, Standing::Active]
            .into_iter()
            .flat_map(|standing| {
                [ADMINISTRATOR, PERSON]
                    .into_iter()
                    .flat_map(move |uid| [(standing, uid, false), (standing, uid, true)])
            })
        {
            let subject = subject(7, uid, standing);
            let mut temporary = Temporary::default();
            if kept {
                temporary.keep(mechanism(7, uid, identifier, &Details::new()), 0);
            }
            let ruled = table
                .rules
                .iter()
                .find(|rule| rule.applies(identifier, &subject, &Details::new()));
            let expected = match ruled {
                Some(rule) => match (rule.implicit, rule.packaged) {
                    (Implicit::Yes, false) => Outcome::Authorised(Source::Project),
                    (Implicit::No, false) => Outcome::Refused(Refusal::Implicit, Source::Project),
                    other => panic!("a rule of {other:?}"),
                },
                None if table.grants_root(identifier) => {
                    Outcome::Refused(Refusal::Root, Source::Project)
                }
                None if identifier == "org.example.Mechanism.read"
                    && standing == Standing::Active
                    && !kept =>
                {
                    // Implied by `administer`, `yes` for the active; a
                    // kept authorisation of read's own answers first.
                    Outcome::Authorised(Source::Default)
                }
                None => oracle(action.defaults.of(standing)),
            };
            let expected = match expected {
                Outcome::Challenged(..) if kept => Outcome::Authorised(Source::Temporary),
                other => other,
            };
            assert_eq!(
                decide(&table, &temporary, &subject, identifier, &Details::new(), 1),
                expected,
                "{identifier} {standing:?} {uid} {kept}"
            );
        }
    }
}

/// Verifies: REQ-SEC-7, REQ-PERM-246. run0's action -- systemd's
/// `manage-units` -- is refused in every standing to a person and to the
/// account a project would list as its administrator alike, its implicit
/// `auth_admin` notwithstanding; that account's own `auth_self` actions are
/// asked of her as of any person. Technique: breaker -- the would-be
/// administrator in the active local session, whom polkit's own
/// `auth_admin_keep` would ask for an administrator's password. Oracle:
/// D-20261231-0133 (the administrator's one way to root is the certificate
/// check at the screen, refused until it stands).
#[test]
fn run0_s_action_is_refused_to_the_would_be_administrator_as_to_any_person() {
    let table = table();
    let units = "org.freedesktop.systemd1.manage-units";
    assert!(table.grants_root(units));
    for standing in [Standing::Any, Standing::Inactive, Standing::Active] {
        for whom in [PERSON, ADMINISTRATOR] {
            assert_eq!(
                answered(&table, &subject(7, whom, standing), units),
                Outcome::Refused(Refusal::Root, Source::Project),
                "{whom} {standing:?}"
            );
            // Her own person's challenge, and anybody's: unchanged.
            assert_eq!(
                answered(
                    &table,
                    &subject(7, whom, standing),
                    "com.1password.1Password.unlock"
                ),
                challenged(Authenticates::Itself, false),
                "{whom} {standing:?}"
            );
        }
    }
    // An action that is not root's, auth_admin: refused to both, never
    // another person's password over their shoulder.
    for whom in [PERSON, ADMINISTRATOR] {
        assert_eq!(
            answered(
                &table,
                &subject(7, whom, Standing::Active),
                "org.freedesktop.systemd1.reload-daemon"
            ),
            Outcome::Refused(Refusal::Administrator, Source::Default)
        );
    }
}

/// The rules decided elsewhere: logind's chvt for the active session's
/// subject and the login daemon's account (the graphics device's design,
/// lane graphicsdevice); the login
/// daemon's start of a person's session unit and of their store unit, and
/// nothing else of `manage-units` (the greeter's hand-over, the store
/// key's hand-over). Technique: each rule against
/// its controls -- another unit, another verb, another account, an
/// inactive subject. Oracle: the decisions that made them.
#[test]
fn the_decided_rules_grant_what_they_name_and_nothing_beside_it() {
    let table = table();
    let units = "org.freedesktop.systemd1.manage-units";
    let login = subject(7, LOGIN, Standing::Any);
    let details = |unit: &str, verb: &str| {
        Details::from([
            ("unit".to_owned(), unit.to_owned()),
            ("verb".to_owned(), verb.to_owned()),
            ("polkit.message".to_owned(), "...".to_owned()),
        ])
    };
    let decided = |subject: &Subject<u64>, details: &Details| {
        decide(&table, &Temporary::default(), subject, units, details, 0)
    };
    assert_eq!(
        decided(&login, &details("atomos-desktop@ada.service", "start")),
        Outcome::Authorised(Source::Project)
    );
    for (unit, verb) in [
        ("atomos-desktop@ada.service", "stop"),
        ("ssh.service", "start"),
        ("atomos-desktop", "start"),
        // Root's session: its login is closed (Q-364), the login daemon
        // starts it never.
        ("atomos-desktop@root.service", "start"),
        ("atomos-desktop@atomos-login.service", "start"),
        ("atomos-desktop@ada.service.d", "start"),
    ] {
        assert_eq!(
            decided(&login, &details(unit, verb)),
            Outcome::Refused(Refusal::Root, Source::Project),
            "{unit} {verb}"
        );
    }
    assert_eq!(
        decided(&login, &Details::new()),
        Outcome::Refused(Refusal::Root, Source::Project)
    );
    // A person's store, started before the login daemon hands it the
    // person's store key: each person's by their user id, started alone.
    for store in [
        "atomos-credentials-store@1000.service",
        "atomos-credentials-store@1002.service",
    ] {
        assert_eq!(
            decided(&login, &details(store, "start")),
            Outcome::Authorised(Source::Project),
            "{store}"
        );
    }
    for (unit, verb) in [
        ("atomos-credentials-store@1000.service", "stop"),
        ("atomos-credentials-store@0.service", "start"),
        ("atomos-credentials-store@7.service", "start"),
        ("atomos-credentials-store@ada.service", "start"),
        ("atomos-credentials-store.service", "start"),
    ] {
        assert_eq!(
            decided(&login, &details(unit, verb)),
            Outcome::Refused(Refusal::Root, Source::Project),
            "{unit} {verb}"
        );
    }
    assert_eq!(
        decided(
            &subject(7, PERSON, Standing::Active),
            &details("atomos-desktop@bob.service", "start")
        ),
        Outcome::Refused(Refusal::Root, Source::Project)
    );
    let chvt = "org.freedesktop.login1.chvt";
    assert_eq!(
        answered(&table, &login, chvt),
        Outcome::Authorised(Source::Project)
    );
    assert_eq!(
        answered(&table, &subject(7, PERSON, Standing::Active), chvt),
        Outcome::Authorised(Source::Project)
    );
    // Everyone else refused (decision 0293, rule 2): behind the active
    // session at its seat, where logind's own default would say yes, and in
    // no local session -- an app, a login over SSH -- where it would ask an
    // administrator; the would-be administrator too.
    for whom in [PERSON, ADMINISTRATOR] {
        for standing in [Standing::Inactive, Standing::Any] {
            assert_eq!(
                answered(&table, &subject(7, whom, standing), chvt),
                Outcome::Refused(Refusal::Implicit, Source::Project),
                "{whom} {standing:?}"
            );
        }
    }
}

/// One of logind's actions as systemd 257 ships it: its name under
/// `org.freedesktop.login1`, its defaults (any, inactive, active) and the
/// actions it implies.
type Logind = (&'static str, [Implicit; 3], &'static [&'static str]);

/// logind's actions the coordinator ruled ordinary on 2026-12-27: power and
/// the session's inhibitors, with systemd 257.13's defaults and
/// implications.
const LOGIND_ORDINARY: [Logind; 14] = {
    use Implicit::{AuthAdminKeep as Admin, No, Yes};
    [
        ("hibernate", [Admin, Admin, Yes], &[]),
        ("suspend", [Admin, Admin, Yes], &[]),
        ("reboot", [Admin, Admin, Yes], &["set-wall-message"]),
        ("power-off", [Admin, Admin, Yes], &["set-wall-message"]),
        ("inhibit-block-idle", [Yes, Yes, Yes], &[]),
        (
            "inhibit-block-shutdown",
            [Admin, Yes, Yes],
            &[
                "inhibit-delay-shutdown",
                "inhibit-block-sleep",
                "inhibit-delay-sleep",
                "inhibit-block-idle",
            ],
        ),
        (
            "inhibit-block-sleep",
            [Admin, Yes, Yes],
            &["inhibit-delay-sleep", "inhibit-block-idle"],
        ),
        (
            "inhibit-delay-shutdown",
            [Yes, Yes, Yes],
            &["inhibit-delay-sleep"],
        ),
        ("inhibit-delay-sleep", [Yes, Yes, Yes], &[]),
        ("inhibit-handle-hibernate-key", [No, Yes, Yes], &[]),
        ("inhibit-handle-lid-switch", [No, Yes, Yes], &[]),
        (
            "inhibit-handle-power-key",
            [No, Yes, Yes],
            &[
                "inhibit-handle-suspend-key",
                "inhibit-handle-hibernate-key",
                "inhibit-handle-lid-switch",
            ],
        ),
        (
            "inhibit-handle-reboot-key",
            [No, Yes, Yes],
            &[
                "inhibit-handle-suspend-key",
                "inhibit-handle-hibernate-key",
                "inhibit-handle-lid-switch",
            ],
        ),
        (
            "inhibit-handle-suspend-key",
            [No, Yes, Yes],
            &["inhibit-handle-hibernate-key", "inhibit-handle-lid-switch"],
        ),
    ]
};

/// logind's actions the coordinator ruled no person's on 2026-12-27, an
/// administrator's by proof: other people's sessions and the next boot.
const LOGIND_REFUSED: [Logind; 9] = {
    use Implicit::{AuthAdminKeep as Admin, Yes};
    [
        (
            "hibernate-multiple-sessions",
            [Admin, Admin, Yes],
            &["hibernate"],
        ),
        (
            "suspend-multiple-sessions",
            [Admin, Admin, Yes],
            &["suspend"],
        ),
        ("reboot-multiple-sessions", [Admin, Admin, Yes], &["reboot"]),
        (
            "power-off-multiple-sessions",
            [Admin, Admin, Yes],
            &["power-off"],
        ),
        ("set-reboot-parameter", [Admin, Admin, Yes], &["reboot"]),
        (
            "set-reboot-to-boot-loader-entry",
            [Admin, Admin, Yes],
            &["reboot"],
        ),
        (
            "set-reboot-to-boot-loader-menu",
            [Admin, Admin, Yes],
            &["reboot"],
        ),
        (
            "set-reboot-to-firmware-setup",
            [Admin, Admin, Yes],
            &["reboot"],
        ),
        ("set-self-linger", [Yes, Yes, Yes], &[]),
    ]
};

/// logind's file of [`LOGIND_ORDINARY`], [`LOGIND_REFUSED`] and the wall
/// message they imply, compiled with the tests' persons.
fn logind_table() -> Table {
    let login = "org.freedesktop.login1";
    let wall: Logind = (
        "set-wall-message",
        [
            Implicit::AuthAdminKeep,
            Implicit::AuthAdminKeep,
            Implicit::Yes,
        ],
        &[],
    );
    let every: Vec<(String, [Implicit; 3], Vec<String>)> = LOGIND_ORDINARY
        .iter()
        .chain(&LOGIND_REFUSED)
        .chain(std::iter::once(&wall))
        .map(|(action, defaults, implies)| {
            (
                format!("{login}.{action}"),
                *defaults,
                implies
                    .iter()
                    .map(|implied| format!("{login}.{implied}"))
                    .collect(),
            )
        })
        .collect();
    let implied: Vec<Vec<&str>> = every
        .iter()
        .map(|(_, _, implies)| implies.iter().map(String::as_str).collect())
        .collect();
    let file = declared(
        &every
            .iter()
            .zip(&implied)
            .map(|((action, defaults, _), implies)| {
                (action.as_str(), *defaults, implies.as_slice())
            })
            .collect::<Vec<_>>(),
    );
    compile(&Sources {
        policies: &[("org.freedesktop.login1.policy", file.as_bytes())],
        ..bare()
    })
    .expect("every action a person is granted classified")
}

/// Verifies: REQ-SEC-241. logind's actions as systemd 257 ships them --
/// every one a person is granted by its defaults, with what each implies
/// -- compile, each classified (the coordinator, 2026-12-27): the person at
/// the active local session has the ordinary ones, power and the session's
/// inhibitors, as the session manager's are; no session behind it and none
/// remote has any; the actions that reach other people's sessions or the
/// machine's configuration are no person's, and nobody's while no
/// administrator is asked (D-20261231-0133). Technique: decision table,
/// every action in every standing.
/// Oracle: the ruling's lists, and logind's defaults read from systemd
/// 257.13's file on a build VM.
#[test]
fn logind_s_actions_are_the_active_session_s_or_an_administrator_s_by_proof() {
    let login = "org.freedesktop.login1";
    let table = logind_table();
    let authorised = |whom: u32, standing: Standing, action: &str| {
        matches!(
            answered(
                &table,
                &subject(7, whom, standing),
                &format!("{login}.{action}")
            ),
            Outcome::Authorised(_)
        )
    };
    for (action, _, _) in &LOGIND_ORDINARY {
        assert!(authorised(PERSON, Standing::Active, action), "{action}");
        for standing in [Standing::Inactive, Standing::Any] {
            assert!(
                !authorised(PERSON, standing, action),
                "{action} {standing:?}"
            );
        }
    }
    for (action, _, _) in &LOGIND_REFUSED {
        for standing in [Standing::Active, Standing::Inactive, Standing::Any] {
            assert!(
                !authorised(PERSON, standing, action),
                "{action} {standing:?}"
            );
            // An administrator's by proof, whom nobody is asked for
            // until the certificate check at the screen stands.
            assert!(
                !authorised(ADMINISTRATOR, standing, action),
                "{action} {standing:?}"
            );
        }
    }
}

/// A subject of root is authorised for every action the image has, run0's
/// among them, as polkit authorises it: root holds every right already.
/// Technique: every action of the tests' files, in every standing.
/// Oracle: polkit's `check_authorization_sync`, which answers a subject of
/// uid 0 yes before any rule.
#[test]
fn a_subject_of_root_is_authorised_for_every_action_the_image_has() {
    let table = table();
    for identifier in table.actions.keys() {
        for standing in [Standing::Any, Standing::Inactive, Standing::Active] {
            assert_eq!(
                answered(&table, &subject(7, 0, standing), identifier),
                Outcome::Authorised(Source::Default),
                "{identifier} {standing:?}"
            );
        }
    }
}

#[test]
fn an_action_the_image_does_not_have_is_refused() {
    assert_eq!(
        answered(
            &table(),
            &subject(7, 0, Standing::Active),
            "org.example.Unknown.do"
        ),
        Outcome::Refused(
            Refusal::Unregistered("org.example.Unknown.do".to_owned()),
            Source::Default,
        )
    );
}

/// `imply`: a subject authorised without a question for an action that
/// implies another is authorised for it, from where that authorisation
/// came -- its default, a package's rule, a temporary authorisation
/// meeting the challenge of a rule; one that would be asked is not, and a
/// temporary authorisation the implying action would not be asked for
/// meets nothing. Technique: partition by how the implying action is
/// answered by steps 3 and 4. Oracle: polkit(8),
/// `org.freedesktop.policykit.imply`, and the decision's step 4.
#[test]
fn an_implying_action_authorises_only_where_it_asks_nothing() {
    let table = table();
    let read = "org.example.Mechanism.read";
    // administer is `yes` for the active: read is implied.
    assert_eq!(
        answered(&table, &subject(7, PERSON, Standing::Active), read),
        Outcome::Authorised(Source::Default)
    );
    // administer is `no` for the inactive: read's own auth_self stands.
    assert_eq!(
        answered(&table, &subject(7, PERSON, Standing::Inactive), read),
        challenged(Authenticates::Itself, false)
    );
    // A temporary authorisation meets only a challenge: administer is
    // `no` for the inactive, so one kept for it implies nothing there, as
    // it would authorise nothing of administer's own.
    let administer = "org.example.Mechanism.administer";
    let mut temporary = Temporary::default();
    temporary.keep(mechanism(7, PERSON, administer, &Details::new()), 100);
    let inactive = subject(7, PERSON, Standing::Inactive);
    for action in [administer, read] {
        assert_eq!(
            decide(&table, &temporary, &inactive, action, &Details::new(), 101),
            answered(&table, &inactive, action),
            "{action}"
        );
    }
    // A package's rule that answers administer yes implies read from the
    // package.
    let script = "polkit.addRule(function(action, subject) { if (action.id == \
                  \"org.example.Mechanism.administer\" && subject.user == \"bob\") { return \
                  polkit.Result.YES; } });";
    let files = files();
    let packaged = compile(&Sources {
        policies: &borrowed(&files),
        scripts: &[("10-bob.rules", script.as_bytes())],
        ..bare()
    })
    .expect("a table");
    assert_eq!(
        answered(&packaged, &subject(7, PERSON, Standing::Inactive), read),
        Outcome::Authorised(Source::Package)
    );
    // A rule that answers administer with a question, for a member of the
    // package's group: read is not implied, and its own auth_self stands.
    let member = Subject {
        process: 7,
        uid: 1002,
        groups: BTreeSet::from([2000]),
        standing: Standing::Active,
    };
    assert_eq!(
        answered(&table, &member, read),
        challenged(Authenticates::Itself, false)
    );
    // Once the member answered that question and the authorisation is
    // kept, administer is authorised without one, and implies read from
    // the kept authorisation -- for the process it was kept for alone.
    let mut temporary = Temporary::default();
    temporary.keep(mechanism(7, 1002, administer, &Details::new()), 100);
    let at = |process| {
        decide(
            &table,
            &temporary,
            &Subject {
                process,
                ..member.clone()
            },
            read,
            &Details::new(),
            101,
        )
    };
    assert_eq!(at(7), Outcome::Authorised(Source::Temporary));
    assert_eq!(at(8), challenged(Authenticates::Itself, false));
}

/// Verifies: REQ-SEC-7. A plain `auth_self` challenge is met by an
/// authorisation kept from the same action's `auth_self_keep` in another
/// standing, and then implies what the action implies without a question
/// -- so the build counts every challenge for what it implies, and an
/// action implied by one granted `auth_self` is refused on no row.
/// Technique: state-based, the person answers at the active seat and the
/// session turns inactive; the build's breaker beside it. Oracle: step 4,
/// whose kept authorisation meets any challenge of its action, and
/// polkit(8)'s `org.freedesktop.policykit.imply`.
#[test]
fn a_challenge_that_keeps_nothing_is_met_by_one_kept_elsewhere_and_implies() {
    let (open, inner) = ("org.example.Implied.open", "org.example.Implied.inner");
    let file = declared(&[
        (
            open,
            [Implicit::No, Implicit::AuthSelf, Implicit::AuthSelfKeep],
            &[inner],
        ),
        (inner, [Implicit::AuthAdminKeep; 3], &[]),
    ]);
    let compiled = |ordinary: &[Ordinary<'_>]| {
        compile(&Sources {
            policies: &[("i.policy", file.as_bytes())],
            ordinary,
            ..bare()
        })
    };
    let open_row = Ordinary {
        action: open,
        reason: "the tests' implying action",
    };
    assert_eq!(
        atomos_error::said(&compiled(&[open_row]).expect_err("refused")),
        format!(
            "{inner}, implied by {open}, which a person who is no administrator is granted by \
             its defaults, is classified neither root-granting nor ordinary"
        )
    );
    let table = compiled(&[
        open_row,
        Ordinary {
            action: inner,
            reason: "the tests' implied action",
        },
    ])
    .expect("taken");
    let mut temporary = Temporary::default();
    temporary.keep(mechanism(7, PERSON, open, &Details::new()), 0);
    let inactive = subject(7, PERSON, Standing::Inactive);
    assert_eq!(
        answered(&table, &inactive, open),
        challenged(Authenticates::Itself, false)
    );
    for action in [open, inner] {
        assert_eq!(
            decide(&table, &temporary, &inactive, action, &Details::new(), 1),
            Outcome::Authorised(Source::Temporary),
            "{action}"
        );
    }
}

/// A mechanism's proof, as root's check for process `process` of `uid`,
/// `action` and `details` makes it.
fn mechanism(process: u64, uid: u32, action: &str, details: &Details) -> Mechanism<u64> {
    /// The tests' table, compiled once: root's check needs no more of it.
    static TABLE: std::sync::LazyLock<Table> = std::sync::LazyLock::new(table);
    match checker(
        &TABLE,
        &Caller { process: 1, uid: 0 },
        &subject(process, uid, Standing::Active),
        action,
        details,
    ) {
        Ok(Checker::Mechanism(mechanism)) => mechanism,
        other => panic!("root is a mechanism: {other:?}"),
    }
}

/// Verifies: REQ-SEC-6. A temporary authorisation answers its subject's
/// process, action and details alone, until it ends; and nobody but root
/// keeps anything of root's. Technique: one kept, and every one of the
/// three changed against it; the moment before and at its end. Oracle:
/// attacker review F11 and trusteddialog section 5.3.
#[test]
fn a_temporary_authorisation_answers_its_own_process_action_and_details_alone() {
    let table = table();
    // The group `example`'s member at the active seat, whom the package's
    // rule asks for `administer` and `nothing`, the answer kept.
    let member = |process: u64| Subject {
        process,
        uid: 1002,
        groups: BTreeSet::from([2000]),
        standing: Standing::Active,
    };
    let administer = "org.example.Mechanism.administer";
    let shown = Details::from([("unit".to_owned(), "a.service".to_owned())]);
    let mut temporary = Temporary::default();
    temporary.keep(mechanism(7, 1002, administer, &shown), 1000);
    let at = |process: u64, action: &str, details: &Details, now: u64| {
        decide(&table, &temporary, &member(process), action, details, now)
    };
    assert_eq!(
        at(7, administer, &shown, 1000 + KEPT - 1),
        Outcome::Authorised(Source::Temporary)
    );
    // Ended, another process, other details, another action: the
    // member's own challenge again.
    let asked = Outcome::Challenged(
        Challenge {
            authenticates: Authenticates::Itself,
            keep: true,
        },
        Source::Package,
    );
    assert_eq!(at(7, administer, &shown, 1000 + KEPT), asked);
    // The same process number of another user: not covered.
    assert!(
        temporary
            .covering(
                &subject(7, PERSON, Standing::Active),
                administer,
                &shown,
                1001
            )
            .is_none()
    );
    assert_eq!(at(8, administer, &shown, 1001), asked);
    assert_eq!(at(7, administer, &Details::new(), 1001), asked);
    assert_eq!(at(7, "org.example.Mechanism.nothing", &shown, 1001), asked);
    // Nobody but root keeps anything of root's, even kept for them: the
    // would-be administrator no more than another person.
    let units = "org.freedesktop.systemd1.manage-units";
    for whom in [PERSON, ADMINISTRATOR] {
        let mut kept = Temporary::default();
        kept.keep(mechanism(9, whom, units, &shown), 0);
        assert_eq!(
            decide(
                &table,
                &kept,
                &subject(9, whom, Standing::Active),
                units,
                &shown,
                1
            ),
            Outcome::Refused(Refusal::Root, Source::Project),
            "{whom}"
        );
    }
}

/// Verifies: REQ-SEC-9. Root and an action's owner check for any subject
/// with details; anybody else for its own process alone, without details.
/// Technique: decision table of the caller (root, owner, the subject
/// itself, another process of the same user, another user) x details.
/// Oracle: polkit's rule (trusteddialog-sources, "Who may ask"), narrowed
/// to the caller's own process.
#[test]
fn only_root_and_an_action_s_owner_check_for_another() {
    let table = table();
    let read = "org.example.Mechanism.read";
    let shown = Details::from([("key".to_owned(), "value".to_owned())]);
    let subject = subject(7, PERSON, Standing::Active);
    let check = |process: u64, uid: u32, details: &Details| {
        checker(&table, &Caller { process, uid }, &subject, read, details)
    };
    for details in [Details::new(), shown.clone()] {
        assert!(matches!(check(1, 0, &details), Ok(Checker::Mechanism(_))));
        assert!(matches!(check(2, 991, &details), Ok(Checker::Mechanism(_))));
        assert_eq!(check(8, PERSON, &details), Err(Unentitled::Another));
        assert_eq!(check(7, ADMINISTRATOR, &details), Err(Unentitled::Another));
    }
    assert_eq!(check(7, PERSON, &Details::new()), Ok(Checker::Itself));
    assert_eq!(check(7, PERSON, &shown), Err(Unentitled::Details));
    // The mechanism's account owns its action alone.
    assert_eq!(
        checker(
            &table,
            &Caller {
                process: 2,
                uid: 991
            },
            &subject,
            "org.freedesktop.login1.chvt",
            &Details::new()
        ),
        Err(Unentitled::Another)
    );
    assert_eq!(
        Unentitled::Another.to_string(),
        "only root and the action's owners check for another process"
    );
    assert_eq!(
        Unentitled::Details.to_string(),
        "only root and the action's owners pass details"
    );
}

/// Facts where every clause holds but `locked`.
fn facts(locked: bool) -> Facts<'static, u64> {
    Facts {
        requester: Requester {
            process: 7,
            uid: ADMINISTRATOR,
            session: 1,
            group: 1,
        },
        session: Some(Session {
            uid: ADMINISTRATOR,
            class: USER,
            service: "atomos-desktop",
            remote: false,
            seated: true,
            active: true,
        }),
        screen: Some(Screen {
            locked,
            switched_away: false,
            remote_input: false,
        }),
        focus: Some(Focus::Client(7)),
        channel: Some(Channel::Dialog),
        dialog: Some(true),
    }
}

/// A challenge is a question only to a person present, and a refusal at
/// once where nobody is -- a machine without a screen, a locked one --
/// never a wait. Technique: each outcome x presence and its absence.
/// Oracle: permissionseverywhere section 6, "no prompt reachable" is a
/// refusal.
#[test]
fn a_challenge_is_asked_of_a_person_present_and_refused_where_nobody_is() {
    let challenge = Challenge {
        authenticates: Authenticates::Itself,
        keep: true,
    };
    let asked = verdict(
        Outcome::Challenged(challenge, Source::Default),
        presence(&facts(false)),
    );
    assert_eq!(asked.grade(), Grade::Ask);
    assert!(matches!(asked.answer(), Answer::Ask { form, .. } if *form == challenge));
    let refused = verdict(
        Outcome::Challenged(challenge, Source::Default),
        presence(&facts(true)),
    );
    assert_eq!(refused.grade(), Grade::Refuse);
    assert_eq!(
        refused.reason(),
        "nobody is present to authenticate: the screen is locked"
    );
    let allowed = verdict(Outcome::Authorised(Source::Project), Err(Absence::Locked));
    assert_eq!(allowed.grade(), Grade::Allow);
    assert_eq!(allowed.reason(), "authorised (project)");
    let root = verdict(
        Outcome::Refused(Refusal::Root, Source::Project),
        presence(&facts(false)),
    );
    assert_eq!(root.grade(), Grade::Refuse);
    assert_eq!(
        root.reason(),
        "the action grants root, which nobody is given here until the certificate check at the \
         screen stands: do it as root"
    );
    for (refusal, text) in [
        (
            Refusal::Implicit,
            "the action is not authorised for a subject standing so",
        ),
        (
            Refusal::Administrator,
            "the action needs an administrator, whom nobody is asked for here until the \
             certificate check at the screen stands: do it as root",
        ),
        (
            Refusal::Unregistered("a.b".to_owned()),
            "the action a.b is not registered",
        ),
    ] {
        assert_eq!(refusal.to_string(), text);
    }
}

/// A package's translated rules: an account's actions by their beginning,
/// a group's members at the active seat challenged, and nobody else
/// touched. Technique: each rule against its controls -- another group,
/// another standing, another account. Oracle: the tests' rules file and
/// polkit(8)'s "AUTHORIZATION RULES".
#[test]
fn a_package_s_rules_answer_their_account_and_their_group_s_members_alone() {
    let table = table();
    let member = |standing| Subject {
        process: 7,
        uid: 1002,
        groups: BTreeSet::from([1002, 2000]),
        standing,
    };
    let administer = "org.example.Mechanism.administer";
    assert_eq!(
        answered(&table, &member(Standing::Active), administer),
        Outcome::Challenged(
            Challenge {
                authenticates: Authenticates::Itself,
                keep: true
            },
            Source::Package
        )
    );
    // Not at the active seat: the action's own `no`.
    assert_eq!(
        answered(&table, &member(Standing::Inactive), administer),
        Outcome::Refused(Refusal::Implicit, Source::Default)
    );
    // Not of the group: the action's own `yes` for the active.
    assert_eq!(
        answered(&table, &subject(7, 1002, Standing::Active), administer),
        Outcome::Authorised(Source::Default)
    );
    // The mechanism's account, every action of its beginning, anywhere.
    for action in [
        "org.example.Mechanism.nothing",
        "org.example.Mechanism.read",
    ] {
        assert_eq!(
            answered(&table, &subject(7, 991, Standing::Any), action),
            Outcome::Authorised(Source::Package)
        );
    }
    assert_eq!(
        answered(
            &table,
            &subject(7, 991, Standing::Any),
            "com.bitwarden.Bitwarden.unlock"
        ),
        Outcome::Refused(Refusal::Implicit, Source::Default)
    );
}

/// Any subject the tests' table may be asked about.
fn any_subject() -> impl Strategy<Value = Subject<u64>> {
    (
        6u64..=8,
        prop_oneof![
            Just(0u32),
            Just(ADMINISTRATOR),
            Just(PERSON),
            Just(LOGIN),
            Just(991)
        ],
        prop_oneof![
            Just(Standing::Any),
            Just(Standing::Inactive),
            Just(Standing::Active)
        ],
    )
        .prop_map(|(process, uid, standing)| Subject {
            process,
            uid,
            groups: BTreeSet::from([2000]),
            standing,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-7, REQ-PERM-246. Whoever is not root -- the
    /// would-be administrator too -- is never authorised, nor asked, for
    /// an action that grants root, but where a decided rule names it; and
    /// whatever the subject, the details or the temporary authorisations
    /// kept, an action the image lacks is refused. Technique: property
    /// over subjects, details and kept authorisations. Oracle:
    /// D-20261231-0133 and polkit's "not registered".
    #[test]
    fn root_is_granted_to_nobody_but_root_but_by_a_decided_rule(
        subject in any_subject(),
        unit in "[a-z@.-]{0,24}",
        kept in any::<bool>(),
    ) {
        let table = table();
        let details = Details::from([
            ("unit".to_owned(), unit),
            ("verb".to_owned(), "start".to_owned()),
        ]);
        let mut temporary = Temporary::default();
        if kept {
            for action in table.actions.keys() {
                temporary.keep(mechanism(subject.process, subject.uid, action, &details), 0);
            }
        }
        for action in table.actions.keys().filter(|action| table.grants_root(action)) {
            let outcome = decide(&table, &temporary, &subject, action, &details, 1);
            let ruled = table
                .rules
                .iter()
                .any(|rule| rule.applies(action, &subject, &details));
            if subject.uid != 0 && !ruled {
                prop_assert_eq!(outcome, Outcome::Refused(Refusal::Root, Source::Project));
            }
        }
        prop_assert_eq!(
            decide(&table, &temporary, &subject, "org.example.Absent.do", &details, 1),
            Outcome::Refused(
            Refusal::Unregistered("org.example.Absent.do".to_owned()),
            Source::Default,
        )
        );
    }

    /// Verifies: REQ-SEC-6. A temporary authorisation never covers another
    /// process, another action or other details. Technique: property over
    /// one kept and a check that differs from it in any of the three.
    /// Oracle: attacker review F11.
    #[test]
    fn a_temporary_authorisation_never_covers_another_process_action_or_details(
        process in 6u64..=8,
        action in 0usize..3,
        value in "[a-z]{0,3}",
        now in 0u64..KEPT,
    ) {
        let actions = [
            "org.freedesktop.systemd1.manage-units",
            "org.freedesktop.systemd1.reload-daemon",
            "org.example.Mechanism.read",
        ];
        let kept = Details::from([("unit".to_owned(), "abc".to_owned())]);
        let asked = Details::from([("unit".to_owned(), value)]);
        let mut temporary = Temporary::default();
        temporary.keep(mechanism(7, ADMINISTRATOR, actions[0], &kept), 0);
        let covered = temporary
            .covering(&subject(process, ADMINISTRATOR, Standing::Active), actions[action], &asked, now)
            .is_some();
        prop_assert_eq!(covered, process == 7 && action == 0 && asked == kept);
    }
}

/// Verifies: REQ-SEC-6. What a mechanism's check proves is kept for its
/// own subject, action and details, and nothing a caller names beside it;
/// the kept ones are listed by their user, revoked by their user at a lock
/// or one by one by their identifier and user alone, end with their time,
/// and the oldest goes first past [`MOST`]. Technique: state-based testing
/// of each operation against its controls. Oracle: trusteddialog section
/// 5.3 and polkit's `EnumerateTemporaryAuthorizations`,
/// `RevokeTemporaryAuthorizations` and `RevokeTemporaryAuthorizationById`.
#[test]
fn kept_authorisations_are_listed_revoked_and_ended_as_their_person_s() {
    let read = "org.example.Mechanism.read";
    let none = Details::new();
    let mut temporary = Temporary::default();
    let first = temporary.keep(mechanism(7, PERSON, read, &none), 0);
    let second = temporary.keep(mechanism(8, PERSON, read, &none), 10);
    let third = temporary.keep(mechanism(9, ADMINISTRATOR, read, &none), 10);
    assert_eq!(
        [first.as_str(), second.as_str(), third.as_str()],
        ["tmpauthz1", "tmpauthz2", "tmpauthz3"]
    );
    let listed = |temporary: &Temporary<u64>, uid: u32, now: u64| {
        temporary
            .of_user(uid, now)
            .map(|kept| (kept.identifier.clone(), kept.process, kept.until()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        listed(&temporary, PERSON, 1),
        [
            ("tmpauthz1".to_owned(), 7, KEPT),
            ("tmpauthz2".to_owned(), 8, KEPT + 10)
        ]
    );
    // The first has ended at its time, the second not yet.
    assert_eq!(
        listed(&temporary, PERSON, KEPT),
        [("tmpauthz2".to_owned(), 8, KEPT + 10)]
    );
    // Another user's identifier revokes nothing; its own user's does.
    assert!(!temporary.revoke(&third, PERSON));
    assert!(temporary.revoke(&third, ADMINISTRATOR));
    assert_eq!(listed(&temporary, ADMINISTRATOR, 11), []);
    // A lock revokes every one of its person's.
    assert_eq!(temporary.revoke_user(PERSON), 2);
    assert_eq!(listed(&temporary, PERSON, 11), []);
    // Ended ones are let go.
    temporary.keep(mechanism(7, PERSON, read, &none), 0);
    temporary.expire(KEPT);
    assert_eq!(temporary.revoke_user(PERSON), 0);
}

/// Past [`MOST`] the oldest kept authorisation goes first, so that a
/// flood of answered challenges cannot grow the authority. Technique:
/// boundary value analysis at the bound.
#[test]
fn past_its_bound_the_oldest_kept_authorisation_goes_first() {
    let read = "org.example.Mechanism.read";
    let none = Details::new();
    let mut temporary = Temporary::default();
    for process in 0..=u64::try_from(MOST).expect("small") {
        temporary.keep(mechanism(process, PERSON, read, &none), 0);
    }
    let covered = |process| {
        temporary
            .covering(&subject(process, PERSON, Standing::Active), read, &none, 1)
            .is_some()
    };
    assert!(!covered(0));
    assert!(covered(1));
    assert!(covered(u64::try_from(MOST).expect("small")));
    assert_eq!(temporary.of_user(PERSON, 1).count(), MOST);
}

/// Verifies: REQ-SEC-6. A challenge a package's rule answers is met by the
/// authorisation kept from its yes, as a default's is: the member of the
/// rule's group who answered `administer` once is not asked again for it,
/// and another process of theirs is. Technique: state-based, the rule's
/// challenge before and after the answer is kept. Oracle: polkit's
/// temporary authorisations, checked after the implicit answer whatever
/// gave it.
#[test]
fn a_rule_s_challenge_is_met_by_the_authorisation_kept_from_its_answer() {
    let table = table();
    let administer = "org.example.Mechanism.administer";
    let member = |process| Subject {
        process,
        uid: 1002,
        groups: BTreeSet::from([1002, 2000]),
        standing: Standing::Active,
    };
    let asked = Outcome::Challenged(
        Challenge {
            authenticates: Authenticates::Itself,
            keep: true,
        },
        Source::Package,
    );
    assert_eq!(answered(&table, &member(7), administer), asked);
    let mut temporary = Temporary::default();
    temporary.keep(mechanism(7, 1002, administer, &Details::new()), 0);
    let at = |process| {
        decide(
            &table,
            &temporary,
            &member(process),
            administer,
            &Details::new(),
            1,
        )
    };
    assert_eq!(at(7), Outcome::Authorised(Source::Temporary));
    assert_eq!(at(8), asked);
}

/// A mechanism's caller, root.
const ROOT: Caller<u64> = Caller { process: 1, uid: 0 };

/// Why a subject did not resolve, as the authority's own resolution would
/// say it.
#[derive(Debug, thiserror::Error)]
#[error("the process ended before its pidfd was had")]
struct Ended;

/// The details `entries` as the bus carries them.
fn carried(entries: &[(&str, &str)]) -> Value {
    Value::Array(Array::string_dictionary(
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    ))
}

/// Verifies: REQ-SEC-4, REQ-SEC-9. The one entry composes the steps: a
/// mechanism's check of a kept challenge hands back the proof to keep its
/// answer by, and a check answered without one hands back none. Technique:
/// each outcome of the composition. Oracle: the steps' own answers.
#[test]
fn a_check_composes_who_asks_the_decision_and_the_verdict() {
    let table = table();
    let temporary = Temporary::default();
    let units = "org.freedesktop.systemd1.manage-units";
    let administer = "org.example.Mechanism.administer";
    let shown = carried(&[("unit", "a.service")]);
    // The group `example`'s member at the active seat, whom the package's
    // rule asks for `administer`, the answer kept.
    let member = || Subject {
        process: 7,
        uid: 1002,
        groups: BTreeSet::from([2000]),
        standing: Standing::Active,
    };
    let checked = check(
        &table,
        &temporary,
        Asked::<u64, Ended> {
            caller: &ROOT,
            subject: Ok(member()),
            action: administer,
            details: &shown,
            presence: Err(Absence::Locked),
            now: 0,
        },
    );
    assert_eq!(checked.verdict.grade(), Grade::Refuse);
    assert_eq!(
        checked.verdict.reason(),
        "nobody is present to authenticate: the screen is locked"
    );
    let mut kept = Temporary::default();
    kept.keep(checked.mechanism.expect("a kept challenge's proof"), 0);
    let again = check(
        &table,
        &kept,
        Asked::<u64, Ended> {
            caller: &ROOT,
            subject: Ok(member()),
            action: administer,
            details: &shown,
            presence: Err(Absence::Locked),
            now: 1,
        },
    );
    assert_eq!(again.verdict.grade(), Grade::Allow);
    assert!(again.mechanism.is_none());
    // A process asking for itself: no proof, whatever it is answered.
    let itself = check(
        &table,
        &temporary,
        Asked::<u64, Ended> {
            caller: &Caller {
                process: 7,
                uid: PERSON,
            },
            subject: Ok(subject(7, PERSON, Standing::Active)),
            action: "org.example.Mechanism.read",
            details: &carried(&[]),
            presence: presence(&facts(false)),
            now: 0,
        },
    );
    assert_eq!(itself.verdict.grade(), Grade::Allow);
    assert!(itself.mechanism.is_none());
    // A subject that did not resolve: a refusal that says it.
    let ended = check(
        &table,
        &temporary,
        Asked::<u64, Ended> {
            caller: &ROOT,
            subject: Err(Ended),
            action: units,
            details: &shown,
            presence: presence(&facts(false)),
            now: 0,
        },
    );
    assert_eq!(ended.verdict.grade(), Grade::Refuse);
    assert_eq!(
        ended.verdict.reason(),
        "the subject did not resolve: the process ended before its pidfd was had"
    );
    assert!(ended.mechanism.is_none());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-4, REQ-SEC-9. Every failure on the way to a
    /// decision -- a subject that did not resolve, details that are no
    /// `a{ss}` or too large, a caller asking for another process or passing
    /// details it may not -- is a refusal that says it, and hands back no
    /// proof, whatever the person's presence. Technique: property over each
    /// failure and the presence. Oracle: the CVE-2021-3560 class -- an
    /// error on the way never grants.
    #[test]
    fn every_failure_on_the_way_to_a_decision_is_a_refusal(
        failure in 0usize..4,
        present in any::<bool>(),
        action in prop_oneof![
            Just("org.freedesktop.systemd1.manage-units"),
            Just("org.example.Mechanism.read"),
            Just("org.freedesktop.login1.chvt"),
        ],
    ) {
        let table = table();
        let person = Caller { process: 7, uid: PERSON };
        let large = "v".repeat(VALUE + 1);
        let wide = carried(&[("key", large.as_str())]);
        let strings = Value::from("details");
        let shown = carried(&[("key", "value")]);
        let (caller, subject, details, said) = match failure {
            0 => (&ROOT, Err(Ended), &shown, "the subject did not resolve: the process ended before its pidfd was had"),
            1 => (&ROOT, Ok(subject(7, PERSON, Standing::Active)), &wide, "the details did not read: the details are larger than an authority takes"),
            2 => (&ROOT, Ok(subject(7, PERSON, Standing::Active)), &strings, "the details did not read: the details are no a{ss}"),
            _ => (&person, Ok(subject(8, PERSON, Standing::Active)), &shown, "the caller may not ask this check: only root and the action's owners check for another process"),
        };
        let presence = if present { presence(&facts(false)) } else { Err(Absence::Locked) };
        let checked = check(
            &table,
            &Temporary::default(),
            Asked { caller, subject, action, details, presence, now: 0 },
        );
        prop_assert_eq!(checked.verdict.grade(), Grade::Refuse);
        prop_assert_eq!(checked.verdict.reason(), said);
        prop_assert!(checked.mechanism.is_none());
    }
}

/// The actions a generated table may declare: four of the tests' own, one
/// atomos classifies ordinary and one that grants root, which a decided
/// rule grants the login daemon.
const POOL: [&str; 6] = [
    "org.example.Gen.a",
    "org.example.Gen.b",
    "org.example.Gen.c",
    "org.example.Gen.d",
    "org.freedesktop.login1.chvt",
    "org.freedesktop.systemd1.manage-units",
];

/// Any implicit authorisation.
fn any_implicit() -> impl Strategy<Value = Implicit> {
    proptest::sample::select(Implicit::ALL.to_vec())
}

/// A generated action of [`POOL`]'s: whether the image declares it, its
/// implicit authorisations for each standing, and which of [`POOL`] it
/// implies, one bit for each.
fn any_action() -> impl Strategy<Value = (bool, [Implicit; 3], u8)> {
    (
        any::<bool>(),
        [any_implicit(), any_implicit(), any_implicit()],
        0u8..64,
    )
}

/// A generated package rule: the action of [`POOL`]'s it names, whom
/// (`bob`, `carol`, the group `example`, the administrative group `sudo`),
/// what it answers and the standing it asks (none, local, active).
fn any_rule() -> impl Strategy<Value = (usize, usize, Implicit, usize)> {
    (0..POOL.len(), 0usize..4, any_implicit(), 0usize..3)
}

/// The rules file `rules` are, in the declarative form Debian's packages
/// write.
fn rules_file(rules: &[(usize, usize, Implicit, usize)]) -> String {
    rules
        .iter()
        .map(|(action, whom, implicit, standing)| {
            let whom = [
                "subject.user == \"bob\"",
                "subject.user == \"carol\"",
                "subject.isInGroup(\"example\")",
                "subject.isInGroup(\"sudo\")",
            ][*whom];
            let standing = [
                "",
                " && subject.local",
                " && subject.local && subject.active",
            ][*standing];
            format!(
                "polkit.addRule(function(action, subject) {{ if (action.id == \"{}\" && \
                 {whom}{standing}) {{ return polkit.Result.{}; }} }});\n",
                POOL[*action],
                implicit.word().to_uppercase()
            )
        })
        .collect::<Vec<_>>()
        .concat()
}

/// The table `file` and `rules` compile to with the fewest ordinary rows
/// the build asks for -- each action it refuses as unclassified, directly
/// or through what implies it, given a row and compiled again -- and those
/// rows; or the build's other refusal.
fn classified_by_the_build(file: &str, rules: &str) -> Result<(Table, Vec<String>), Error> {
    let mut rows: Vec<String> = Vec::new();
    loop {
        let ordinary: Vec<Ordinary<'_>> = rows
            .iter()
            .map(|action| Ordinary {
                action: action.as_str(),
                reason: "asked for by the build",
            })
            .collect();
        let compiled = compile(&Sources {
            policies: &[("generated.policy", file.as_bytes())],
            scripts: &[("10-generated.rules", rules.as_bytes())],
            ordinary: &ordinary,
            ..bare()
        });
        match compiled {
            Ok(table) => return Ok((table, rows)),
            Err(Error::Unclassified { action, .. } | Error::Implied { action, .. }) => {
                assert!(!rows.contains(&action), "{action} asked for twice");
                rows.push(action);
            }
            Err(refusal) => return Err(refusal),
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-7. The build and the decision never drift apart:
    /// for any generated table -- actions with any implicit authorisations
    /// implying any others, package rules for an account, a group or an
    /// administrative group, which grants nobody, the decided rules --
    /// every action the decision authorises a subject who is not root for,
    /// or asks them for, whatever their standing, details and temporary
    /// authorisations, is classified by the build: it grants root or stands
    /// on a row the build asked for. Technique: property over generated
    /// tables and every subject who is not root, the would-be administrator
    /// among them. Oracle: `decide` itself, its step 5 one step through
    /// `org.freedesktop.policykit.imply`.
    #[test]
    fn every_action_the_decision_grants_a_person_is_classified_by_the_build(
        actions in proptest::collection::vec(any_action(), POOL.len()),
        rules in proptest::collection::vec(any_rule(), 0..4),
        kept in 0u8..64,
    ) {
        let declarations: Vec<(&str, [Implicit; 3], Vec<&str>)> = POOL
            .iter()
            .zip(&actions)
            .filter(|(_, (declared, _, _))| *declared)
            .map(|(identifier, (_, defaults, implies))| {
                let implied = POOL
                    .iter()
                    .enumerate()
                    .filter(|(bit, _)| implies & (1 << bit) != 0)
                    .map(|(_, implied)| *implied)
                    .collect();
                (*identifier, *defaults, implied)
            })
            .collect();
        let file = declared(
            &declarations
                .iter()
                .map(|(identifier, defaults, implies)| (*identifier, *defaults, implies.as_slice()))
                .collect::<Vec<_>>(),
        );
        let (table, rows) = match classified_by_the_build(&file, &rules_file(&rules)) {
            Ok(found) => found,
            Err(refusal) => {
                // A package's rule authorising the action that grants root for
                // anybody but an administrative group, the one other refusal
                // the generated tables meet: no table to hold the decision to.
                prop_assert!(
                    matches!(refusal, Error::RootGranting { .. }),
                    "{}",
                    atomos_error::said(&refusal)
                );
                return Err(TestCaseError::reject(
                    "the build refuses a rule authorising root",
                ));
            }
        };
        let none = Details::new();
        let session = Details::from([
            ("unit".to_owned(), "atomos-desktop@bob.service".to_owned()),
            ("verb".to_owned(), "start".to_owned()),
        ]);
        let people = [
            (ADMINISTRATOR, vec![]),
            (PERSON, vec![]),
            (1002, vec![2000]),
            (LOGIN, vec![]),
            (991, vec![]),
        ];
        for (uid, groups) in people {
            for details in [&none, &session] {
                // Root's check for the subject's process proves what is
                // kept, as a mechanism's would.
                let mut temporary = Temporary::default();
                for (bit, action) in POOL.iter().enumerate() {
                    if kept & (1 << bit) != 0 {
                        temporary.keep(mechanism(7, uid, action, details), 0);
                    }
                }
                for standing in [Standing::Any, Standing::Inactive, Standing::Active] {
                    let subject = Subject {
                        process: 7,
                        uid,
                        groups: groups.iter().copied().collect(),
                        standing,
                    };
                    for action in table.actions.keys() {
                        let outcome = decide(&table, &temporary, &subject, action, details, 1);
                        let granted =
                            matches!(outcome, Outcome::Authorised(_) | Outcome::Challenged(..));
                        let classified = grants_root(action)
                            || rows.contains(action)
                            || ORDINARY.iter().any(|row| row.action == action);
                        prop_assert!(
                            !granted || classified,
                            "{} is {:?} for {:?} and on no row: {:?}",
                            action, outcome, subject, rows
                        );
                    }
                }
            }
        }
    }
}

/// Verifies: REQ-SEC-241. No challenge is met without a question but by a
/// temporary authorisation: every `auth_admin*` challenge, its own
/// implicit or a rule's, is refused -- to the account a project would list
/// as its administrator as to anybody -- in every standing, and only the
/// subject's own person is ever asked. Technique: decision table, every
/// implicit authorisation x standing x subject, over one action declared
/// with it. Oracle: D-20261231-0133 (only a person's own challenges and
/// the presence check reach the prompt dialog).
#[test]
fn no_administrator_s_challenge_is_asked_or_met_without_a_question() {
    for implicit in Implicit::ALL {
        let file = declared(&[("org.example.Gen.a", [implicit; 3], &[])]);
        let table = compile(&Sources {
            policies: &[("org.example.Gen.policy", file.as_bytes())],
            ordinary: &[Ordinary {
                action: "org.example.Gen.a",
                reason: "the test's own action",
            }],
            ..bare()
        })
        .expect("the action classified");
        for whom in [ADMINISTRATOR, PERSON] {
            for standing in [Standing::Any, Standing::Inactive, Standing::Active] {
                let outcome = answered(&table, &subject(7, whom, standing), "org.example.Gen.a");
                assert_eq!(
                    outcome,
                    oracle(implicit),
                    "{implicit:?} {whom} {standing:?}"
                );
                assert!(
                    !matches!(
                        outcome,
                        Outcome::Authorised(Source::Project | Source::Temporary)
                    ),
                    "{implicit:?} {whom} {standing:?}"
                );
            }
        }
    }
}

/// Verifies: REQ-SEC-4, REQ-SEC-242. A check says where its verdict came
/// from -- the project, a default, a failure -- and a caller's check of its
/// own process for an action the image lacks is a presence check: a
/// question to its own person, kept never, refused where nobody is
/// present; root's is refused as not registered. Technique: each source,
/// and the unknown action asked by each kind of caller. Oracle: decision
/// 0297 point 4 (the presence check) and polkit(8) ("not registered").
#[test]
fn a_check_says_its_source_and_an_unknown_action_of_one_s_own_is_a_presence_check() {
    let table = table();
    let temporary = Temporary::default();
    let shown = carried(&[]);
    let asking = |caller: &Caller<u64>, subject: Subject<u64>, action: &'static str| {
        check(
            &table,
            &temporary,
            Asked::<u64, Ended> {
                caller,
                subject: Ok(subject),
                action,
                details: &shown,
                presence: Err(Absence::NoDialog),
                now: 0,
            },
        )
    };
    let chvt = asking(
        &ROOT,
        subject(7, PERSON, Standing::Active),
        "org.freedesktop.login1.chvt",
    );
    assert_eq!(
        (chvt.verdict.grade(), chvt.source),
        (Grade::Allow, Source::Project)
    );
    // run0's check for the would-be administrator: refused, saying what to
    // do instead (D-20261231-0133).
    let run0 = asking(
        &ROOT,
        subject(7, ADMINISTRATOR, Standing::Any),
        "org.freedesktop.systemd1.manage-units",
    );
    assert_eq!(
        (run0.verdict.grade(), run0.verdict.reason(), run0.source),
        (
            Grade::Refuse,
            "the action grants root, which nobody is given here until the certificate check at \
             the screen stands: do it as root",
            Source::Project
        )
    );
    let own = Caller {
        process: 7,
        uid: PERSON,
    };
    let presence_check = asking(
        &own,
        subject(7, PERSON, Standing::Active),
        "org.example.Absent.do",
    );
    assert_eq!(
        (
            presence_check.verdict.grade(),
            presence_check.verdict.reason(),
            presence_check.source
        ),
        (
            Grade::Refuse,
            "nobody is present to authenticate: the protected dialog is not there",
            Source::Default
        )
    );
    assert!(presence_check.mechanism.is_none());
    let unregistered = asking(
        &ROOT,
        subject(8, PERSON, Standing::Active),
        "org.example.Absent.do",
    );
    assert_eq!(
        unregistered.verdict.reason(),
        "the action org.example.Absent.do is not registered"
    );
    let failed = check(
        &table,
        &temporary,
        Asked::<u64, Ended> {
            caller: &ROOT,
            subject: Err(Ended),
            action: "org.example.Absent.do",
            details: &shown,
            presence: Err(Absence::NoDialog),
            now: 0,
        },
    );
    assert_eq!(failed.source, Source::Failure);
}
