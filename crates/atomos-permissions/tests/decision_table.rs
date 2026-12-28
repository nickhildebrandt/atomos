// SPDX-License-Identifier: Apache-2.0

//! The permission verdict judged whole: what the project's table, the
//! person's and "only this time" take, and the decision they come to, over
//! every combination of the machine, the subject's kind, the resource, the
//! project's grant, the person's answer, "only this time", what is asked
//! and which instance asks -- each rule held to an answer written from the
//! specification
//! (REQ-PERM-220 to REQ-PERM-231; decision 0274 and the owner's words of
//! 2026-12-22, ~22:29), never from the code.

use std::collections::BTreeSet;

use atomos_permissions::decision::{Reply, Source, Tables, Verdict, decide, replied};
use atomos_permissions::once::Once;
use atomos_permissions::resource::{Access, Resource};
use atomos_permissions::subject::{Kind, Subject};
use atomos_permissions::table::{Answer, Key, Machine, Origin, Refused, Table};
use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};
use atomos_testkit::decision_table::{Condition, judge_by};

/// The subjects, one of each kind, and an app told by a unit the image
/// did not install.
const SUBJECTS: [&str; 7] = [
    "app",
    "app not installed",
    "service",
    "unit",
    "transient",
    "program",
    "unlinked",
];

/// The resources, in [`Resource::ALL`]'s order (REQ-PERM-220).
const RESOURCES: [&str; 11] = [
    "location",
    "camera",
    "microphone",
    "screen",
    "background",
    "notifications",
    "bluetooth",
    "devices",
    "files",
    "secrets",
    "shortcuts",
];

/// No answer, or each answer, in [`Answer::ALL`]'s order.
const ANSWERS: [&str; 5] = ["none", "precise", "approximate", "allowed", "denied"];

/// The table's conditions.
const CONDITIONS: [Condition<'static>; 8] = [
    Condition {
        name: "machine",
        levels: &["with persons", "without a person"],
    },
    Condition {
        name: "subject",
        levels: &SUBJECTS,
    },
    Condition {
        name: "resource",
        levels: &RESOURCES,
    },
    Condition {
        name: "project",
        levels: &ANSWERS,
    },
    Condition {
        name: "person",
        levels: &ANSWERS,
    },
    Condition {
        name: "only this time",
        levels: &["none", "whole", "approximate"],
    },
    Condition {
        name: "asked",
        levels: &["whole", "approximate"],
    },
    Condition {
        name: "instance",
        levels: &["the one answered", "another"],
    },
];

/// Why a table, or "only this time", refuses what it is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    /// An answer the resource does not take.
    Answer,
    /// A subject the table's origin grants nothing.
    Subject,
    /// A subject not remembered.
    Unremembered,
    /// A person's privacy in the project's table of a machine with persons.
    Privacy,
    /// A denial in the project's table.
    Denial,
    /// Any other refusal, which no rule of this table should meet.
    Other,
}

/// What a rule comes to: what each of the three takes -- by the code,
/// refused for one reason (`R` a [`Why`]); by the specification, refused
/// for any of the reasons that apply (`R` a set of them) -- and the
/// verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Decided<R> {
    /// The project's grant, taken or refused; none where it grants
    /// nothing.
    project: Option<Result<(), R>>,
    /// The person's answer.
    person: Option<Result<(), R>>,
    /// "Only this time".
    once: Option<Result<(), R>>,
    /// The decision over what was taken.
    verdict: Verdict,
}

/// The reasons a requirement gives for a refusal.
type Reasons = BTreeSet<Why>;

/// What a rule names.
#[derive(Debug, Clone, Copy)]
struct Read {
    machine: Machine,
    kind: Kind,
    remembered: bool,
    resource: Resource,
    project: Option<Answer>,
    person: Option<Answer>,
    once: Option<Access>,
    asked: Access,
    /// The instance that asks: 1, which the person answered "only this
    /// time", or 2.
    instance: u64,
}

/// `rule` read by its conditions.
fn read(rule: &[usize]) -> Read {
    let answer = |level: usize| (level > 0).then(|| Answer::ALL[level - 1]);
    let kind = [
        Kind::App,
        Kind::App,
        Kind::Service,
        Kind::Unit,
        Kind::Transient,
        Kind::Program,
        Kind::Unlinked,
    ][rule[1]];
    let access = [Access::Whole, Access::Approximate];
    Read {
        machine: [Machine::WithPersons, Machine::WithoutPerson][rule[0]],
        kind,
        remembered: !matches!(rule[1], 1 | 4 | 6),
        resource: Resource::ALL[rule[2]],
        project: answer(rule[3]),
        person: answer(rule[4]),
        once: (rule[5] > 0).then(|| access[rule[5] - 1]),
        asked: access[rule[6]],
        instance: [1, 2][rule[7]],
    }
}

/// The subject of `rule`'s kind, as the service tells it.
fn subject(rule: &[usize]) -> Subject {
    let made = match rule[1] {
        0 => Subject::new(Kind::App, "org.example.Maps"),
        1 => Subject::app(&Unit {
            id: "app-org.example.Maps-1.scope".to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
        }),
        2 => Subject::new(Kind::Service, "atomos-alarms.service"),
        3 => Subject::unit("backup.service", false),
        4 => Subject::unit("run-u42.service", true),
        5 => Subject::executable(b"/usr/bin/maps"),
        _ => Subject::executable(b"/home/person/maps (deleted)"),
    };
    made.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The key of `subject`'s grant of `resource`, with an object where the
/// resource is granted per object.
fn key(subject: Subject, resource: Resource) -> Key {
    let object = match resource {
        Resource::Devices => Some("usb-1d6b-0002"),
        Resource::Files => Some("document-1"),
        Resource::Secrets => Some("app:org.example.Vault"),
        _ => None,
    };
    Key::new(subject, resource, object.map(str::to_owned))
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)))
}

/// What a refusal is.
fn why(refused: &Refused) -> Why {
    match refused {
        Refused::Answer { .. } => Why::Answer,
        Refused::Subject { .. } => Why::Subject,
        Refused::Unremembered(_) => Why::Unremembered,
        Refused::Privacy { .. } => Why::Privacy,
        Refused::Denial { .. } => Why::Denial,
        _ => Why::Other,
    }
}

/// What the code comes to for `rule`: the project's grant set in its
/// table, the person's answer in theirs, "only this time" as the person's
/// reply to instance 1 keeps it, and the decision for the instance that
/// asks over what they took.
fn verdict(rule: &[usize]) -> Decided<Why> {
    let read = read(rule);
    let key = key(subject(rule), read.resource);
    let mut project = Table::new(Origin::Project(read.machine));
    let mut person = Table::new(Origin::Person);
    let mut once = Once::new();
    let taken_project = read.project.map(|answer| {
        project
            .set(key.clone(), answer)
            .map_err(|refused| why(&refused))
    });
    let taken_person = read.person.map(|answer| {
        person
            .set(key.clone(), answer)
            .map_err(|refused| why(&refused))
    });
    // "Only this time" is kept by the person's reply alone: kept beside a
    // table of its own, so that the person's answer stays as set.
    let taken_once = read.once.map(|access| {
        let mut beside = Table::new(Origin::Person);
        replied(
            &mut beside,
            &mut once,
            key.clone(),
            1,
            Reply::OnlyThisTime(access),
        )
        .map_err(|refused| why(&refused))
    });
    let tables = Tables::new(&project, &person, &once)
        .unwrap_or_else(|misplaced| panic!("{}", atomos_error::said(&misplaced)));
    Decided {
        project: taken_project,
        person: taken_person,
        once: taken_once,
        verdict: decide(tables, &key, read.instance, read.asked),
    }
}

/// Whether the resource is a sensor: what the machine perceives of the
/// person and their surroundings (REQ-PERM-223: the location, a camera, a
/// microphone, the screen).
fn sensor(resource: Resource) -> bool {
    matches!(
        resource,
        Resource::Location | Resource::Camera | Resource::Microphone | Resource::Screen
    )
}

/// The reasons that apply where an answer does not fit its resource: the
/// location precise, approximate or denied, every other resource allowed
/// or denied (decision 0274 section 2: "for the location a
/// precise/approximate choice").
fn misfit(answer: Answer, resource: Resource) -> bool {
    match answer {
        Answer::Precise | Answer::Approximate => resource != Resource::Location,
        Answer::Allowed => resource == Resource::Location,
        Answer::Denied => false,
    }
}

/// What the project's table takes, or every reason a requirement gives to
/// refuse it: an answer that does not fit; a subject the person's
/// processes can change (REQ-PERM-224) -- a unit, a transient unit, a
/// program; a subject not named again, which no table holds
/// (REQ-PERM-226); on a machine with persons an app's anything or
/// anybody's sensor (REQ-PERM-223); a denial, as the project only grants
/// (decision 0274 section 2). Where REQ-PERM-223 meets a line the
/// project's table could otherwise hold, it is refused as a person's
/// privacy alone.
fn project_takes(read: Read, answer: Answer) -> Result<(), Reasons> {
    let mut why = Reasons::new();
    let misfits = misfit(answer, read.resource);
    let foreign = !matches!(read.kind, Kind::App | Kind::Service);
    let privacy =
        read.machine == Machine::WithPersons && (read.kind == Kind::App || sensor(read.resource));
    if misfits {
        why.insert(Why::Answer);
    }
    if foreign {
        why.insert(Why::Subject);
    }
    if !read.remembered {
        why.insert(Why::Unremembered);
    }
    if privacy {
        if !misfits && !foreign && read.remembered {
            return Err(Reasons::from([Why::Privacy]));
        }
        why.insert(Why::Privacy);
    }
    if answer == Answer::Denied {
        why.insert(Why::Denial);
    }
    if why.is_empty() { Ok(()) } else { Err(why) }
}

/// What the person's table takes, or every reason to refuse it: an answer
/// that does not fit; a service, which has no person to ask (REQ-PERM-230);
/// a subject not named again (REQ-PERM-226).
fn person_takes(read: Read, answer: Answer) -> Result<(), Reasons> {
    let mut why = Reasons::new();
    if misfit(answer, read.resource) {
        why.insert(Why::Answer);
    }
    if read.kind == Kind::Service {
        why.insert(Why::Subject);
    }
    if !read.remembered {
        why.insert(Why::Unremembered);
    }
    if why.is_empty() { Ok(()) } else { Err(why) }
}

/// What "only this time" takes, or every reason to refuse it
/// (REQ-PERM-226): a service, which is never asked; approximate of
/// anything but the location.
fn once_takes(read: Read, access: Access) -> Result<(), Reasons> {
    let mut why = Reasons::new();
    if read.kind == Kind::Service {
        why.insert(Why::Subject);
    }
    if access == Access::Approximate && read.resource != Resource::Location {
        why.insert(Why::Answer);
    }
    if why.is_empty() { Ok(()) } else { Err(why) }
}

/// The less of two accesses: approximate where either is.
fn least(one: Access, other: Access) -> Access {
    if one == Access::Approximate || other == Access::Approximate {
        Access::Approximate
    } else {
        Access::Whole
    }
}

/// What the specification answers `rule`. Each of the three takes what
/// its rules let it; then the decision (REQ-PERM-230, 231; decision 0274
/// point 5), the first that answers deciding: the project's grant of a
/// subject named again that is no unit or program of the person's; a
/// service denied; the person's answer of a subject named again; "only
/// this time", for the instance it was answered for alone (REQ-PERM-226);
/// else the person is asked. A grant gives no more than was asked
/// (REQ-PERM-231), and only the location has an approximate form (decision
/// 0274 section 2): any other is asked, and given, whole.
fn specification(rule: &[usize]) -> Decided<Reasons> {
    let read = read(rule);
    let project = read.project.map(|answer| project_takes(read, answer));
    let person = read.person.map(|answer| person_takes(read, answer));
    let once = read.once.map(|access| once_takes(read, access));
    let asked = if read.resource == Resource::Location {
        read.asked
    } else {
        Access::Whole
    };
    let given = |answer: Option<Answer>, source| match answer? {
        Answer::Denied => Some(Verdict::Denied),
        Answer::Approximate => Some(Verdict::Granted(least(Access::Approximate, asked), source)),
        Answer::Precise | Answer::Allowed => Some(Verdict::Granted(asked, source)),
    };
    let held = |answer: Option<Answer>, taken: &Option<Result<(), Reasons>>| {
        answer.filter(|_| *taken == Some(Ok(())))
    };
    let consent_only = matches!(
        read.kind,
        Kind::Unit | Kind::Transient | Kind::Program | Kind::Unlinked
    );
    let verdict = None
        .or_else(|| {
            (read.remembered && !consent_only)
                .then(|| given(held(read.project, &project), Source::Project))
                .flatten()
        })
        .or_else(|| (read.kind == Kind::Service).then_some(Verdict::Denied))
        .or_else(|| {
            read.remembered
                .then(|| given(held(read.person, &person), Source::Person))
                .flatten()
        })
        .or_else(|| {
            let access = read
                .once
                .filter(|_| once == Some(Ok(())) && read.instance == 1)?;
            Some(Verdict::Granted(least(access, asked), Source::Once))
        })
        .unwrap_or(Verdict::Ask);
    Decided {
        project,
        person,
        once,
        verdict,
    }
}

/// Whether the code's answer is one the specification allows: the same
/// verdict, and each of the three taken where it is taken, or refused for
/// one of the reasons a requirement gives.
fn allowed(answered: &Decided<Why>, expected: &Decided<Reasons>) -> bool {
    let taken = |answered: &Option<Result<(), Why>>, expected: &Option<Result<(), Reasons>>| match (
        answered, expected,
    ) {
        (None, None) | (Some(Ok(())), Some(Ok(()))) => true,
        (Some(Err(why)), Some(Err(reasons))) => reasons.contains(why),
        _ => false,
    };
    answered.verdict == expected.verdict
        && taken(&answered.project, &expected.project)
        && taken(&answered.person, &expected.person)
        && taken(&answered.once, &expected.once)
}

/// Verifies: REQ-PERM-223, REQ-PERM-224, REQ-PERM-226, REQ-PERM-230, REQ-PERM-231. Technique: decision-table, exhaustive. Oracle: specification.
/// What the project's table, the person's and "only this time" take, and
/// the decision over them, for every machine, every kind of subject, every
/// resource, every answer of the project and of the person, every "only
/// this time", every request and either instance: each rule as decision
/// 0274 and the owner's words of 2026-12-22, ~22:29, answer it -- a
/// refusal for one of the reasons a requirement gives -- and every
/// condition turning a pair of rules. The project's grant of an app, or of
/// a sensor, on a machine with persons is the class the table took before
/// it knew its machine.
#[test]
fn the_first_grant_that_answers_decides_and_no_project_grants_a_sensor_where_persons_are() {
    let judged = judge_by(&CONDITIONS, verdict, specification, allowed)
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 46_200);
    // Every condition turns a pair of rules, in the code's answer and
    // the specification's outcome both.
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}
