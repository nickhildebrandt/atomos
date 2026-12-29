// SPDX-License-Identifier: Apache-2.0

//! The model held to any input (§7): a table and a history read back as
//! themselves and refuse any other text without a panic, and the decision
//! keeps its invariants whatever the tables hold -- nothing beyond what was
//! asked, nothing by the project for what the person alone grants and no
//! sensor of the project's on a machine with persons, no prompt for a
//! service and none without the person present, no remembered answer for
//! what nothing names again, a containment that never widens, and the
//! person's word kept as said.

mod common;

use atomos_access::presence::{Absence, Channel, Facts, Focus, Requester, Screen, Session};
use atomos_access::verdict::{Grade, Verdict};
use atomos_peer::unit;
use atomos_permissions::containment::Containment;
use atomos_permissions::decision::{
    Granter, Narrowed, Narrowing, Outcome, Question, Refusal, Reply, Tables, decide, narrowed,
    replied, verdict,
};
use atomos_permissions::history::{History, RECORDS, Record, WINDOW};
use atomos_permissions::once::Once;
use atomos_permissions::resource::{Access, Resource};
use atomos_permissions::subject::{Error, Kind, Subject};
use atomos_permissions::table::{
    Answer, Coarsenable, Key, Lasting, Machine, Origin, Refused, Table,
};
use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

fn any_machine() -> impl Strategy<Value = Machine> {
    prop_oneof![Just(Machine::WithPersons), Just(Machine::WithoutPerson)]
}

fn any_subject() -> impl Strategy<Value = Subject> {
    // An app and a service are told by their units, as the image installed
    // them: never by a bare name.
    let named = prop_oneof![
        "[a-z][a-z0-9_]{0,6}\\.[A-Za-z][A-Za-z0-9_-]{0,8}".prop_map(|id| Subject::app(
            &common::the_image_s(&atomos_app_id::app_unit(&id), "user")
        )
        .expect("an app")),
        "[a-z][a-z0-9-]{0,8}\\.service".prop_map(|name| {
            let installed = common::the_image_s(&name, "system")
                .installed()
                .expect("installed");
            Subject::service(&installed).expect("a service")
        }),
    ];
    let unit = ("(run-)?[a-z][a-z0-9-]{0,8}\\.service", proptest::bool::ANY).prop_filter_map(
        "a name read as an app's is no unit of the person's",
        |(name, transient)| unit_of(&name, transient),
    );
    prop_oneof![named, unit, any_fleeting(), any_scoped_app()]
}

/// An app told by a transient scope of its name (`systemd-run --user
/// --scope --unit=app-<id>-<n>.scope`): the app all the same, never
/// remembered ([`Subject::app`]).
fn any_scoped_app() -> impl Strategy<Value = Subject> {
    (
        "[a-z][a-z0-9_]{0,6}\\.[A-Za-z][A-Za-z0-9_]{0,8}",
        1_u32..100,
    )
        .prop_map(|(id, n)| {
            let scope = Unit {
                id: format!("app-{id}-{n}.scope"),
                load_state: LoadState::Loaded,
                active_state: ActiveState::Active,
                sub_state: "running".to_owned(),
                transient: true,
                fragment: String::new(),
                drop_ins: Vec::new(),
            };
            Subject::app(&scope).expect("an app's scope")
        })
}

/// The unit of the person's own named `name`, transient or not; `None`
/// where [`Subject::unit`] refuses the name as an app's or a terminal's
/// ([`Error::AppUnit`], decision 0274 point 3), a refusal
/// `a_unit_named_as_an_app_s_is_refused_as_a_unit_of_the_person_s` holds.
/// Told by the constructor's answer alone, never by a copy of its rule, so
/// that a generator of a unit's names draws only what the type takes,
/// whatever forms of an app's unit the rule comes to hold; any other
/// refusal fails the draw. That a name of no app's form is taken, `run-`
/// among them, the example below and `subject.rs`'s own tests hold.
fn unit_of(name: &str, transient: bool) -> Option<Subject> {
    match Subject::unit(name, transient) {
        Err(Error::AppUnit(_)) => None,
        unit => Some(unit.expect("a unit")),
    }
}

/// An app's ID of each form systemd takes (`xdg_app_id_is_valid`): a
/// D-Bus well-known name, its elements holding `-` and `_`, and an
/// executable's name without a dot, which may begin with a digit.
fn any_app_id() -> impl Strategy<Value = String> {
    prop_oneof![
        "[A-Za-z_-][A-Za-z0-9_-]{0,8}(\\.[A-Za-z_-][A-Za-z0-9_-]{0,8}){1,3}",
        "[A-Za-z0-9_-]{1,12}",
    ]
}

/// How a unit's name of systemd's convention for an app ends after the
/// app's ID: `.service`, an instance `@<RANDOM>.service`, or a scope's
/// `-<RANDOM>.scope`.
#[derive(Debug, Clone)]
enum Ending {
    /// `.service`.
    Service,
    /// `@<RANDOM>.service`.
    Instance(String),
    /// `-<RANDOM>.scope`.
    Scope(String),
}

/// A name `atomos_peer::unit` reads as an app's unit or a terminal's
/// shell's, of every form systemd's convention names an app's unit by
/// (`app-[<launcher>-]<AppID>[@<RANDOM>].service`,
/// `app-[<launcher>-]<AppID>-<RANDOM>.scope`; a launcher of no `-`, a
/// scope's `<RANDOM>` of no `-` and no `@`) and a terminal's shell's
/// unit, beside the app's ID the reader is to read from it (`None` for a
/// terminal's shell). The image's own unit and a person's instance come
/// from `atomos_peer::unit`'s own writers; every other form writes the ID
/// as the writer escapes it, or with any of its bytes escaped in either
/// case, as systemd's `unit_name_unescape` undoes them.
fn any_app_unit_name() -> impl Strategy<Value = (String, Option<String>)> {
    let ending = prop_oneof![
        Just(Ending::Service),
        "[A-Za-z0-9:_.@-]{1,8}".prop_map(Ending::Instance),
        "[A-Za-z0-9:_.]{1,8}".prop_map(Ending::Scope),
    ];
    let written = proptest::option::of(proptest::collection::vec(0_u8..3, 0..48));
    prop_oneof![
        any_app_id().prop_map(|id| (atomos_app_id::app_unit(&id), Some(id))),
        (any_app_id(), proptest::num::u32::ANY)
            .prop_map(|(id, uid)| (atomos_app_id::app_unit_for(&id, uid), Some(id))),
        (
            any_app_id(),
            written,
            proptest::option::of("[A-Za-z0-9:_.]{1,6}"),
            ending,
        )
            .prop_map(|(id, written, launcher, ending)| {
                let name = conventional(&id, written.as_deref(), launcher.as_deref(), &ending);
                (name, Some(id))
            }),
        "[0-9a-f]{32}"
            .prop_map(|digits| (format!("{}{digits}.service", unit::TERMINAL_PREFIX), None)),
    ]
}

/// The name systemd's convention gives the app `id`'s unit started by
/// `launcher`, where one is, ending as `ending` says: `app-`, the
/// launcher and a `-`, the ID as [`written_id`] writes it by `written`,
/// and the ending.
fn conventional(
    id: &str,
    written: Option<&[u8]>,
    launcher: Option<&str>,
    ending: &Ending,
) -> String {
    let launcher = launcher.map_or_else(String::new, |launcher| format!("{launcher}-"));
    let id = written_id(id, written);
    let ending = match ending {
        Ending::Service => ".service".to_owned(),
        Ending::Instance(random) => format!("@{random}.service"),
        Ending::Scope(random) => format!("-{random}.scope"),
    };
    format!("app-{launcher}{id}{ending}")
}

/// The app's ID `id` as a part of a unit's name: as `atomos_peer::unit`
/// writes it in the image's own unit's name (`app-<AppID>.service`) where
/// `written` is `None`; else each byte as itself, as `\x` and two
/// lowercase or two uppercase hexadecimal digits by `written`'s choice for
/// it (0, 1, 2; itself past its end), every `-` escaped, which would else
/// part the ID from a launcher.
fn written_id(id: &str, written: Option<&[u8]>) -> String {
    let Some(written) = written else {
        let mut own = atomos_app_id::app_unit(id);
        own.truncate(own.len().saturating_sub(".service".len()));
        return own.split_off("app-".len());
    };
    id.bytes()
        .enumerate()
        .map(
            |(index, byte)| match written.get(index).copied().unwrap_or(0) {
                0 if byte != b'-' => char::from(byte).to_string(),
                2 => format!("\\x{byte:02X}"),
                _ => format!("\\x{byte:02x}"),
            },
        )
        .collect()
}

/// Verifies: R22.35. Technique: partition. Oracle: specification.
///
/// The case the narrowing property drew on 2026-12-26, kept as its
/// regression case: proptest kept no seed of it, since the generator, not
/// the property, panicked. `app-mc3.service` names the app `mc3` by
/// systemd's convention (an executable's name for an ID), so it is refused
/// as a unit of the person's, transient or not, and [`unit_of`], by which
/// `any_subject` draws its units, leaves it out.
#[test]
fn the_app_s_unit_the_narrowing_property_drew_is_refused_and_left_out() {
    let name = "app-mc3.service";
    assert_eq!(atomos_app_id::app_named(name).as_deref(), Some("mc3"));
    for transient in [false, true] {
        assert_eq!(
            Subject::unit(name, transient),
            Err(Error::AppUnit(name.to_owned()))
        );
        assert_eq!(unit_of(name, transient), None, "transient: {transient}");
    }
    assert_eq!(
        unit_of("run-mc3.service", true).map(|unit| unit.to_string()),
        Some("transient:run-mc3.service".to_owned())
    );
}

/// Verifies: REQ-PERM-285. Technique: partition (a question the tables
/// leave to the person, the person present or not, and one the person
/// answered). Oracle: specification (permissionseverywhere section 5:
/// "never ask without presence").
///
/// One call decides and judges, outside the property that coverage leaves
/// out: what nothing answers is put to the person present as the question
/// decided, and refused at once with nobody present, saying why; what the
/// person answered "always" is the person's grant whatever the presence.
#[test]
fn a_verdict_puts_its_question_to_a_person_present_and_refuses_it_to_nobody() {
    let project = Table::read(b"", Origin::Project(Machine::WithPersons)).expect("a table");
    let mut person = Table::read(b"", Origin::Person).expect("a table");
    let mut once = Once::new();
    let containment = Containment::new();
    let maps = Key::new(
        Subject::app(&common::the_image_s(
            &atomos_app_id::app_unit("org.gnome.Maps"),
            "user",
        ))
        .expect("an app"),
        Resource::Location,
        None,
    )
    .expect("a key");
    let question = Question {
        key: maps.clone(),
        asked: Access::Whole,
    };
    let tables = Tables::new(&project, &person, &once, &containment).expect("tables");
    assert_eq!(
        verdict(tables, question.clone(), 1, Ok(present())),
        (
            Outcome::Ask,
            Verdict::ask(question.clone(), present(), "the person is asked")
        )
    );
    assert_eq!(
        verdict(tables, question.clone(), 1, Err(Absence::Ssh)),
        (
            Outcome::Ask,
            Verdict::refuse("nobody is present to be asked: the session is an SSH login")
        )
    );
    replied(
        &mut person,
        &mut once,
        maps,
        1,
        Reply::Always(Access::Whole),
    )
    .expect("kept");
    let tables = Tables::new(&project, &person, &once, &containment).expect("tables");
    assert_eq!(
        verdict(tables, question, 1, Err(Absence::Ssh)),
        (
            Outcome::Allowed(Access::Whole, Granter::Person),
            Verdict::allow(format!("granted {} by the person", Access::Whole))
        )
    );
}

/// A subject nothing names again but a unit made at a call: a session of
/// logind's, by its ID, or a terminal's tab, by its 128 bits.
fn any_fleeting() -> impl Strategy<Value = Subject> {
    prop_oneof![
        "[A-Za-z0-9]{1,8}".prop_map(|id| Subject::session(&id).expect("a session")),
        "[0-9a-f]{32}".prop_map(|tab| {
            Subject::terminal(&format!("{}{tab}.service", unit::TERMINAL_PREFIX))
                .expect("a terminal")
        }),
    ]
}

/// Why nobody is present to be asked: each clause of
/// `atomos_access::presence` that holds no data, failed.
fn any_absence() -> impl Strategy<Value = Absence> {
    let absences = [
        Absence::Stranger,
        Absence::Ssh,
        Absence::Remote,
        Absence::Unseated,
        Absence::Inactive,
        Absence::Locked,
        Absence::SwitchedAway,
        Absence::RemoteInput,
        Absence::Background,
        Absence::OwnInput,
        Absence::NoDialog,
    ];
    (0..absences.len()).prop_map(move |index| absences[index].clone())
}

fn any_resource() -> impl Strategy<Value = Resource> {
    (0..Resource::ALL.len()).prop_map(|index| Resource::ALL[index])
}

fn any_access() -> impl Strategy<Value = Access> {
    prop_oneof![Just(Access::Approximate), Just(Access::Whole)]
}

fn any_key() -> impl Strategy<Value = Key> {
    (
        any_subject(),
        any_resource(),
        "[a-z][a-z0-9]{0,5}\\.[A-Z][a-z]{0,5}",
    )
        .prop_map(|(subject, resource, object)| {
            let object = resource.per_object().then(|| {
                if resource == Resource::Secrets {
                    format!("app:{object}")
                } else {
                    object
                }
            });
            Key::new(subject, resource, object).expect("a key")
        })
}

fn any_answer() -> impl Strategy<Value = Answer> {
    (0..Answer::ALL.len()).prop_map(|index| Answer::ALL[index])
}

/// A table of `origin` with whatever of `grants` it takes.
fn table_of(origin: Origin, grants: Vec<(Key, Answer)>) -> Table {
    let mut table = Table::new(origin);
    for (key, answer) in grants {
        let _refused = set(&mut table, key, answer);
    }
    table
}

/// Holds `answer` for `key` in `table`, where its subject names itself
/// again and the table takes it.
fn set(table: &mut Table, key: Key, answer: Answer) -> Result<(), Refused> {
    table.set(Lasting::new(key)?, answer)
}

/// What `table` answers for `key`: nothing for a subject nothing names
/// again, which no table is asked by.
fn answer_of(table: &Table, key: &Key) -> Option<Answer> {
    Lasting::new(key.clone())
        .ok()
        .and_then(|lasting| table.answer(&lasting))
}

/// "Only this time" of whatever of `grants` a reply keeps.
fn once_of(grants: Vec<(Key, u64, Access)>) -> Once {
    let mut held = Once::new();
    let mut replies = Table::new(Origin::Person);
    for (key, instance, access) in grants {
        let _refused = replied(
            &mut replies,
            &mut held,
            key,
            instance,
            Reply::OnlyThisTime(access),
        );
    }
    held
}

/// The proof that the person is present: every clause of
/// `atomos_access::presence` met, the requester's window in front.
fn present() -> atomos_access::presence::Present {
    atomos_access::presence::presence(&Facts {
        requester: Requester {
            process: 7_u32,
            uid: 1000,
            session: 7,
            group: 7,
        },
        session: Some(Session {
            uid: 1000,
            class: "user",
            service: "atomos-login",
            remote: false,
            seated: true,
            active: true,
        }),
        screen: Some(Screen {
            locked: false,
            switched_away: false,
            remote_input: false,
        }),
        focus: Some(Focus::Client(7)),
        channel: Some(Channel::Dialog),
        dialog: Some(true),
    })
    .expect("present")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_table_written_reads_back_as_itself(
        grants in proptest::collection::vec((any_key(), any_answer()), 0..24),
        project in proptest::bool::ANY,
        machine in any_machine(),
    ) {
        let origin = if project { Origin::Project(machine) } else { Origin::Person };
        let table = table_of(origin, grants);
        let written = table.written();
        prop_assert_eq!(Table::read(written.as_bytes(), origin), Ok(table));
    }

    #[test]
    fn any_text_is_a_table_or_refused_and_what_reads_is_its_one_text(
        input in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
    ) {
        for origin in [
            Origin::Project(Machine::WithPersons),
            Origin::Project(Machine::WithoutPerson),
            Origin::Person,
        ] {
            if let Ok(table) = Table::read(&input, origin) {
                let written = table.written();
                prop_assert_eq!(written.as_bytes(), &input[..]);
            }
        }
    }

    #[test]
    fn a_table_s_line_altered_is_read_or_refused_never_misread(
        grants in proptest::collection::vec((any_key(), any_answer()), 1..8),
        at in proptest::num::usize::ANY,
        byte in proptest::num::u8::ANY,
    ) {
        let table = table_of(Origin::Person, grants);
        let mut text = table.written().into_bytes();
        let at = at % text.len().max(1);
        if let Some(place) = text.get_mut(at) {
            *place = byte;
        }
        if let Ok(read) = Table::read(&text, Origin::Person) {
            prop_assert_eq!(read.written().into_bytes(), text);
        }
    }

    #[test]
    fn nothing_is_granted_beyond_what_was_asked_or_by_the_project_to_the_person_s_own(
        project in proptest::collection::vec((any_key(), any_answer()), 0..12),
        machine in any_machine(),
        person in proptest::collection::vec((any_key(), any_answer()), 0..12),
        once in proptest::collection::vec((any_key(), 0_u64..3, any_access()), 0..6),
        key in any_key(),
        instance in 0_u64..3,
        asked in any_access(),
    ) {
        let project = table_of(Origin::Project(machine), project);
        let person = table_of(Origin::Person, person);
        let held = once_of(once);
        let containment = Containment::new();
        let tables =
            Tables::new(&project, &person, &held, &containment).expect("tables of their origins");
        let outcome = decide(tables, &key, instance, asked);
        match outcome {
            Outcome::Allowed(access, granter) => {
                prop_assert!(access <= key.resource().given(asked));
                prop_assert!(key.resource().coarsens() || access == Access::Whole);
                match granter {
                    Granter::Project => {
                        prop_assert!(!key.subject().consent_only());
                        prop_assert!(answer_of(&project, &key).is_some());
                        if machine == Machine::WithPersons {
                            prop_assert_eq!(key.subject().kind(), Kind::Service);
                            prop_assert!(!key.resource().senses());
                        }
                    }
                    Granter::Person => prop_assert!(key.subject().remembered()),
                    Granter::Held => {
                        prop_assert!(held.held(&key).is_some());
                    }
                }
            }
            Outcome::Once(access) => {
                prop_assert!(access <= key.resource().given(asked));
                prop_assert!(held.access(&key, instance).is_some());
            }
            Outcome::Refused(refusal) => {
                prop_assert!(refusal != Refusal::Contained);
            }
            Outcome::Ask => {
                prop_assert!(key.subject().asks_the_person());
                prop_assert_eq!(held.access(&key, instance), None);
                if key.subject().remembered() {
                    prop_assert_eq!(answer_of(&person, &key), None);
                }
            }
        }
        if !key.subject().asks_the_person() {
            prop_assert!(outcome != Outcome::Ask);
            prop_assert!(!matches!(
                outcome,
                Outcome::Allowed(_, Granter::Person | Granter::Held) | Outcome::Once(_)
            ));
        }
        if !key.subject().remembered()
            && let Outcome::Allowed(_, granter) = outcome
        {
            prop_assert_eq!(granter, Granter::Held);
        }
        if answer_of(&project, &key).is_none() && answer_of(&person, &key) == Some(Answer::Denied) {
            prop_assert_eq!(outcome, Outcome::Refused(Refusal::Denied));
        }
    }

    /// Verifies: REQ-PERM-285.
    ///
    /// For any tables and any containment, what the tables answer with the
    /// containment is never more than without it -- a refusal stays one, a
    /// question is never turned into a grant, a grant never widens -- and
    /// a pair it withdraws is refused (permissionseverywhere section 5's
    /// invariant `decide(S + N) <= decide(S)`, section 8).
    #[test]
    fn a_containment_never_widens_and_refuses_what_it_withdraws(
        project in proptest::collection::vec((any_key(), any_answer()), 0..8),
        machine in any_machine(),
        person in proptest::collection::vec((any_key(), any_answer()), 0..8),
        once in proptest::collection::vec((any_key(), 0_u64..3, any_access()), 0..6),
        withdrawn in proptest::collection::vec((any_subject(), any_resource()), 0..6),
        own in proptest::bool::ANY,
        key in any_key(),
        instance in 0_u64..3,
        asked in any_access(),
    ) {
        let project = table_of(Origin::Project(machine), project);
        let person = table_of(Origin::Person, person);
        let held = once_of(once);
        let mut containment = Containment::new();
        for (subject, resource) in withdrawn {
            let _new = containment.withdraw(&subject, resource);
        }
        if own {
            let _new = containment.withdraw(key.subject(), key.resource());
        }
        let none = Containment::new();
        let free = Tables::new(&project, &person, &held, &none).expect("tables of their origins");
        let contained =
            Tables::new(&project, &person, &held, &containment).expect("tables of their origins");
        let without = decide(free, &key, instance, asked);
        let with = decide(contained, &key, instance, asked);
        prop_assert!(with.grade() <= without.grade());
        if let (Some(with), Some(without)) = (with.access(), without.access()) {
            prop_assert!(with <= without);
        }
        if containment.withdraws(&key) {
            prop_assert_eq!(with, Outcome::Refused(Refusal::Contained));
        } else {
            prop_assert_eq!(with, without);
        }
    }

    /// Verifies: REQ-PERM-285.
    ///
    /// For any outcome -- of any tables, "only this time" and containment
    /// -- a question is put only where the person is present, and every other
    /// verdict is the outcome's grade whatever the presence or the absence
    /// (permissionseverywhere section 5: "never ask without presence").
    #[test]
    fn no_question_is_put_without_the_person_present(
        key in any_key(),
        project in proptest::collection::vec((any_key(), any_answer()), 0..6),
        machine in any_machine(),
        person in proptest::collection::vec((any_key(), any_answer()), 0..6),
        once in proptest::collection::vec((any_key(), 0_u64..2, any_access()), 0..4),
        withdrawn in proptest::collection::vec((any_subject(), any_resource()), 0..3),
        own in proptest::bool::ANY,
        instance in 0_u64..2,
        asked in any_access(),
        absence in proptest::option::of(any_absence()),
    ) {
        let project = table_of(Origin::Project(machine), project);
        let person = table_of(Origin::Person, person);
        let once = once_of(once);
        let mut containment = Containment::new();
        for (subject, resource) in withdrawn {
            let _new = containment.withdraw(&subject, resource);
        }
        if own {
            let _new = containment.withdraw(key.subject(), key.resource());
        }
        let tables =
            Tables::new(&project, &person, &once, &containment).expect("tables of their origins");
        let absent = absence.is_some();
        let presence = absence.map_or_else(|| Ok(present()), Err);
        let question = Question { key: key.clone(), asked };
        let (outcome, given) = verdict(tables, question, instance, presence);
        prop_assert_eq!(outcome, decide(tables, &key, instance, asked));
        if outcome == Outcome::Ask {
            let expected = if absent { Grade::Refuse } else { Grade::Ask };
            prop_assert_eq!(given.grade(), expected);
        } else {
            prop_assert_eq!(given.grade(), outcome.grade());
        }
    }

    /// Verifies: REQ-PERM-283.
    ///
    /// Whatever a project declares for a machine without a person, its
    /// table read for a machine with persons is refused where it holds a
    /// sensor's grant or anything of an app's, and is read where it holds a
    /// service's grant of what is no sensor alone; what a table of a
    /// machine with persons holds is that alone. The owner's rule that a
    /// project never sets or presupposes a person's privacy
    /// (D-20261222-2231) holds by what the table can hold at all.
    #[test]
    fn no_project_s_table_of_a_machine_with_persons_holds_a_person_s_privacy(
        grants in proptest::collection::vec((any_key(), any_answer()), 0..24),
    ) {
        let attended = Origin::Project(Machine::WithPersons);
        let declared = table_of(Origin::Project(Machine::WithoutPerson), grants);
        let private = declared
            .grants()
            .any(|(key, _)| key.subject().kind() != Kind::Service || key.resource().senses());
        match Table::read(declared.written().as_bytes(), attended) {
            Ok(read) => {
                prop_assert!(!private);
                prop_assert_eq!(read.written(), declared.written());
                for (key, answer) in read.grants() {
                    prop_assert_eq!(key.subject().kind(), Kind::Service);
                    prop_assert!(!key.resource().senses(), "{}", key);
                    prop_assert!(answer != Answer::Denied);
                }
            }
            Err(refused) => {
                prop_assert!(private, "{}", atomos_error::said(&refused));
                prop_assert!(
                    matches!(
                        refused,
                        atomos_permissions::table::Error::Refused {
                            source: Refused::Privacy { .. },
                            ..
                        }
                    ),
                    "{}",
                    atomos_error::said(&refused)
                );
            }
        }
    }

    /// Verifies: REQ-PERM-284.
    ///
    /// Whatever is answered, a person's table holds no answer of a session
    /// or a terminal's tab, nor of anything else nothing names again: no
    /// remembered "allow" can reach one.
    #[test]
    fn no_person_s_table_holds_what_nothing_names_again(
        grants in proptest::collection::vec((any_key(), any_answer()), 0..24),
        replies in proptest::collection::vec(
            (any_key(), prop_oneof![
                any_access().prop_map(Reply::Always),
                Just(Reply::Never),
            ]),
            0..12,
        ),
    ) {
        let mut person = table_of(Origin::Person, grants);
        let mut once = Once::new();
        for (key, reply) in replies {
            let _refused = replied(&mut person, &mut once, key, 0, reply);
        }
        for (key, _) in person.grants() {
            prop_assert!(key.subject().remembered(), "{}", key);
            prop_assert!(
                !matches!(key.subject().kind(), Kind::Session | Kind::Terminal | Kind::Transient),
                "{}",
                key
            );
        }
        let read = Table::read(person.written().as_bytes(), Origin::Person).expect("its one text");
        prop_assert_eq!(read, person);
    }

    #[test]
    fn a_reply_is_decided_as_it_was_given(
        key in any_key(),
        instance in 0_u64..3,
        reply in prop_oneof![
            any_access().prop_map(Reply::Always),
            any_access().prop_map(Reply::OnlyThisTime),
            Just(Reply::Never),
        ],
    ) {
        let project = Table::new(Origin::Project(Machine::WithPersons));
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let kept = replied(&mut person, &mut once, key.clone(), instance, reply);
        let said = match reply {
            Reply::Always(access) | Reply::OnlyThisTime(access) => {
                access == Access::Whole || key.resource().coarsens()
            }
            Reply::Never => true,
        };
        let keepable = key.subject().asks_the_person()
            && said
            && (key.subject().remembered() || !matches!(reply, Reply::Never));
        prop_assert_eq!(kept.is_ok(), keepable);
        let containment = Containment::new();
        let tables =
            Tables::new(&project, &person, &once, &containment).expect("tables of their origins");
        let outcome = decide(tables, &key, instance, Access::Whole);
        let expected = match (kept, reply) {
            (Err(_), _) if key.subject().asks_the_person() => Outcome::Ask,
            (Err(_), _) => Outcome::Refused(Refusal::Ungranted),
            (Ok(()), Reply::Never) => Outcome::Refused(Refusal::Denied),
            (Ok(()), Reply::Always(access)) if key.subject().remembered() => {
                Outcome::Allowed(access, Granter::Person)
            }
            (Ok(()), Reply::Always(access)) => Outcome::Allowed(access, Granter::Held),
            (Ok(()), Reply::OnlyThisTime(access)) => Outcome::Once(access),
        };
        prop_assert_eq!(outcome, expected);
        if matches!(reply, Reply::OnlyThisTime(_)) && keepable {
            prop_assert_eq!(decide(tables, &key, instance + 1, Access::Whole), Outcome::Ask);
        }
    }

    /// A narrowing is refused exactly where it would widen, undo the
    /// project's grant or reach a service, and then changes nothing;
    /// otherwise the key is narrowed as said in the person's table and in
    /// every instance's "only this time", and nothing else changes -- a
    /// "never" of a subject nothing names again ending its grants and
    /// saying so ([`Narrowed::Ended`]) --; it
    /// never widens what any instance is given, nor lifts a denial, nor
    /// undoes the project's grant; and "approximate" is written only of a
    /// resource that has an approximate form. The key's own answer, its
    /// grants to several instances beside other keys', and a project's
    /// table are drawn, a precise grant of the key in more than half the
    /// cases, and a resource without an approximate form at least as
    /// often as the location (narrowinghole).
    #[test]
    fn narrowing_holds_or_changes_nothing_and_never_widens(
        project in proptest::collection::vec((any_key(), any_answer()), 0..6),
        machine in any_machine(),
        person in proptest::collection::vec((any_key(), any_answer()), 0..12),
        key in prop_oneof![
            any_key(),
            any_key().prop_filter("a resource without an approximate form", |key| {
                !key.resource().coarsens()
            }),
            any_key().prop_map(|key| {
                Key::new(key.subject().clone(), Resource::Location, None).expect("a key")
            }),
        ],
        granted in proptest::option::weighted(0.5, any_answer()),
        answer in prop_oneof![Just(Some(Answer::Precise)), proptest::option::of(any_answer())],
        only_this_time in proptest::collection::vec(
            (proptest::bool::ANY, proptest::bool::ANY, any_key(), 0_u64..3, any_access()),
            0..6,
        ),
        to in 0_usize..3,
    ) {
        let mut project = table_of(Origin::Project(machine), project);
        if let Some(granted) = granted {
            let _refused = set(&mut project, key.clone(), granted);
        }
        let mut person = table_of(Origin::Person, person);
        if let Some(answer) = answer {
            let _refused = set(&mut person, key.clone(), answer);
        }
        let mut once = Once::new();
        let mut replies = Table::new(Origin::Person);
        for (own, lasting, other, instance, access) in only_this_time {
            let held = if own { key.clone() } else { other };
            // What nothing names again is also held while it lasts.
            let reply = if lasting && !held.subject().remembered() {
                Reply::Always(access)
            } else {
                Reply::OnlyThisTime(access)
            };
            let _refused = replied(&mut replies, &mut once, held, instance, reply);
        }
        let (person_before, once_before) = (person.clone(), once.clone());
        let none = Containment::new();
        let verdicts = |person: &Table, once: &Once| {
            let tables =
                Tables::new(&project, person, once, &none).expect("tables of their origins");
            (0..3).map(|instance| decide(tables, &key, instance, Access::Whole)).collect::<Vec<_>>()
        };
        let before = verdicts(&person, &once);
        let narrowing = match to {
            0 => Narrowing::Ask(key.clone()),
            1 => match Coarsenable::new(key.clone()) {
                Ok(coarsenable) => Narrowing::Approximate(coarsenable),
                Err(refused) => {
                    prop_assert!(!key.resource().coarsens());
                    prop_assert_eq!(
                        refused,
                        Refused::Answer { resource: key.resource(), answer: Answer::Approximate }
                    );
                    return Ok(());
                }
            },
            _ => Narrowing::Never(key.clone()),
        };
        let held = answer_of(&person_before, &key);
        let granted_once = once_before.held(&key).is_some()
            || once_before.grants().any(|(granted, _, _)| granted == &key);
        let refused = !key.subject().asks_the_person()
            || (!key.subject().consent_only() && answer_of(&project, &key).is_some())
            || match &narrowing {
                Narrowing::Ask(_) => held == Some(Answer::Denied),
                Narrowing::Approximate(_) => {
                    held == Some(Answer::Denied) || (held.is_none() && !granted_once)
                }
                Narrowing::Never(_) => false,
            };
        let ended = matches!(narrowing, Narrowing::Never(_)) && !key.subject().remembered();
        let result = narrowed(&project, &mut person, &mut once, narrowing.clone());
        let after = verdicts(&person, &once);
        prop_assert_eq!(result.is_err(), refused);
        if let Ok(outcome) = result {
            prop_assert_eq!(outcome, if ended { Narrowed::Ended } else { Narrowed::Kept });
            let mut expected = person_before.clone();
            match narrowing {
                Narrowing::Ask(_) => {
                    if let Ok(lasting) = Lasting::new(key.clone()) {
                        expected.remove(&lasting);
                    }
                }
                Narrowing::Approximate(_) => {
                    if held == Some(Answer::Precise) {
                        set(&mut expected, key.clone(), Answer::Approximate).expect("a location");
                    }
                }
                Narrowing::Never(_) => {
                    if key.subject().remembered() {
                        set(&mut expected, key.clone(), Answer::Denied).expect("a denial kept");
                    }
                }
            }
            prop_assert_eq!(&person, &expected);
            let approximate = matches!(narrowing, Narrowing::Approximate(_));
            let expected: Vec<(Key, u64, Access)> = once_before
                .grants()
                .filter_map(|(granted, instance, access)| match (granted == &key, approximate) {
                    (false, _) => Some((granted.clone(), instance, access)),
                    (true, true) => Some((granted.clone(), instance, Access::Approximate)),
                    (true, false) => None,
                })
                .collect();
            let kept: Vec<(Key, u64, Access)> = once
                .grants()
                .map(|(granted, instance, access)| (granted.clone(), instance, access))
                .collect();
            prop_assert_eq!(kept, expected);
            let expected: Vec<(Key, Access)> = once_before
                .holds()
                .filter_map(|(granted, access)| match (granted == &key, approximate) {
                    (false, _) => Some((granted.clone(), access)),
                    (true, true) => Some((granted.clone(), Access::Approximate)),
                    (true, false) => None,
                })
                .collect();
            let held: Vec<(Key, Access)> =
                once.holds().map(|(granted, access)| (granted.clone(), access)).collect();
            prop_assert_eq!(held, expected);
            if ended {
                prop_assert!(after.iter().all(|outcome| *outcome == Outcome::Ask));
            }
        } else {
            prop_assert_eq!(&person, &person_before);
            prop_assert_eq!(&once, &once_before);
        }
        for (was, is) in before.into_iter().zip(after) {
            match (was, is) {
                (Outcome::Refused(was), is) => prop_assert_eq!(is, Outcome::Refused(was)),
                (was, is) => {
                    prop_assert!(is.grade() <= was.grade());
                    if let (Some(was), Some(is)) = (was.access(), is.access()) {
                        prop_assert!(is <= was);
                    }
                }
            }
        }
    }

    #[test]
    fn a_history_keeps_seven_days_in_order_and_reads_back_as_itself(
        records in proptest::collection::vec((0_u64..4 * WINDOW, any_key(), any_access()), 0..64),
        now in 0_u64..5 * WINDOW,
    ) {
        let mut history = History::new();
        for (at, key, access) in records {
            history.push(Record::new(at, key, access), now);
        }
        let held = history.records();
        prop_assert!(held.len() <= RECORDS);
        prop_assert!(held.windows(2).all(|pair| pair[0].at() <= pair[1].at()));
        prop_assert!(held.iter().all(|record| record.at() <= now));
        prop_assert!(held.iter().all(|record| now - record.at() <= WINDOW));
        prop_assert_eq!(History::read(history.written().as_bytes()), Ok(history));
    }

    /// Verifies: R22.35. Technique: property. Oracle: specification.
    ///
    /// An app is told by its sandbox, never as a unit of the person's
    /// (decision 0274, point 3): every name of systemd's convention for an
    /// app's unit, written from the convention and read back to its app's
    /// ID by `atomos_peer::unit` so that the generator is held to the
    /// reader's forms, and every terminal's shell's unit, is refused as a
    /// unit and as a transient unit, saying the name. The cases
    /// `any_subject` leaves out ([`unit_of`]) are of these forms.
    #[test]
    fn a_unit_named_as_an_app_s_is_refused_as_a_unit_of_the_person_s(
        (name, id) in any_app_unit_name(),
    ) {
        match id {
            Some(id) => prop_assert_eq!(atomos_app_id::app_named(&name), Some(id)),
            None => prop_assert!(unit::is_terminal(&name), "{name}"),
        }
        for transient in [false, true] {
            prop_assert_eq!(Subject::unit(&name, transient), Err(Error::AppUnit(name.clone())));
        }
    }

    #[test]
    fn any_text_is_a_history_or_refused_and_what_reads_is_its_one_text(
        input in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
    ) {
        if let Ok(history) = History::read(&input) {
            let written = history.written();
            prop_assert_eq!(written.as_bytes(), &input[..]);
        }
    }
}
