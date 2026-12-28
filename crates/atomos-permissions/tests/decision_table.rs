// SPDX-License-Identifier: Apache-2.0

//! The permission verdict judged whole: what the project's table, the
//! person's and the person's replies take, and the decision they come to,
//! over every combination of the machine, a containment, the subject's
//! kind, the resource, the project's grant, the person's answer, the
//! person's replies, what is asked and which instance asks -- each rule held
//! to an answer written from the specification
//! (REQ-PERM-220 to REQ-PERM-231, REQ-PERM-283 to REQ-PERM-285; decision
//! 0274 as amended 2026-12-28 and the owner's words of 2026-12-22,
//! ~22:29), never from the code.

mod common;

use std::collections::BTreeSet;

use atomos_permissions::containment::Containment;
use atomos_permissions::decision::{Granter, Outcome, Refusal, Reply, Tables, decide, replied};
use atomos_permissions::once::Once;
use atomos_permissions::resource::{Access, Resource};
use atomos_permissions::subject::{Kind, Subject};
use atomos_permissions::table::{Answer, Key, Lasting, Machine, Origin, Refused, Table};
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
    "session",
    "terminal",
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

/// The person's replies to the prompt, in the order they are given: none,
/// each reply alone, and "always" followed by "only this time".
const REPLIES: [&[Reply]; 7] = [
    &[],
    &[Reply::OnlyThisTime(Access::Whole)],
    &[Reply::OnlyThisTime(Access::Approximate)],
    &[Reply::Always(Access::Whole)],
    &[Reply::Always(Access::Approximate)],
    &[Reply::Never],
    &[
        Reply::Always(Access::Whole),
        Reply::OnlyThisTime(Access::Whole),
    ],
];

/// The table's conditions.
const CONDITIONS: [Condition<'static>; 9] = [
    Condition {
        name: "machine",
        levels: &["with persons", "without a person"],
    },
    Condition {
        name: "containment",
        levels: &[
            "none",
            "the subject's resource",
            "the subject's other resource",
        ],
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
        name: "reply",
        levels: &[
            "none",
            "only this time, whole",
            "only this time, approximate",
            "always, whole",
            "always, approximate",
            "never",
            "always, whole, then only this time, whole",
        ],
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

/// Why a table, or the person's reply, refuses what it is given.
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
/// outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Decided<R> {
    /// The project's grant, taken or refused; none where it grants
    /// nothing.
    project: Option<Result<(), R>>,
    /// The person's answer.
    person: Option<Result<(), R>>,
    /// The person's replies to the prompt, each taken or refused.
    replies: Vec<Result<(), R>>,
    /// The decision over what was taken.
    outcome: Outcome,
}

/// The reasons a requirement gives for a refusal.
type Reasons = BTreeSet<Why>;

/// What the containment of a rule withdraws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Withdrawn {
    /// Nothing.
    Nothing,
    /// The resource asked for, from the subject as its kind and name say
    /// it, however the asking instance was told.
    Asked,
    /// Another resource from the same subject.
    Other,
}

/// What a rule names.
#[derive(Debug, Clone, Copy)]
struct Read {
    machine: Machine,
    withdrawn: Withdrawn,
    kind: Kind,
    remembered: bool,
    resource: Resource,
    project: Option<Answer>,
    person: Option<Answer>,
    replies: &'static [Reply],
    asked: Access,
    /// The instance that asks: 1, which the person replied to, or 2.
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
        Kind::Session,
        Kind::Terminal,
    ][rule[2]];
    let access = [Access::Whole, Access::Approximate];
    Read {
        machine: [Machine::WithPersons, Machine::WithoutPerson][rule[0]],
        withdrawn: [Withdrawn::Nothing, Withdrawn::Asked, Withdrawn::Other][rule[1]],
        kind,
        remembered: !matches!(rule[2], 1 | 4 | 5 | 6),
        resource: Resource::ALL[rule[3]],
        project: answer(rule[4]),
        person: answer(rule[5]),
        replies: REPLIES[rule[6]],
        asked: access[rule[7]],
        instance: [1, 2][rule[8]],
    }
}

/// The subject of `rule`'s kind, as the service tells it.
fn subject(rule: &[usize]) -> Subject {
    let made = match rule[2] {
        0 => Subject::app(&common::the_image_s("app-org.example.Maps.service", "user")),
        1 => Subject::app(&Unit {
            id: "app-org.example.Maps-1.scope".to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
        }),
        2 => Subject::service(
            &common::the_image_s("atomos-alarms.service", "system")
                .installed()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
        3 => Subject::unit("backup.service", false),
        4 => Subject::unit("run-u42.service", true),
        5 => Subject::session("c4"),
        _ => Subject::terminal(&format!(
            "{}0123456789abcdef0123456789abcdef.service",
            atomos_peer::unit::TERMINAL_PREFIX
        )),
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

/// `answer` set for `key` in `table`, as a table is given a key: by what
/// names itself again alone.
fn set_by_lasting(table: &mut Table, key: &Key, answer: Answer) -> Result<(), Why> {
    Lasting::new(key.clone())
        .and_then(|lasting| table.set(lasting, answer))
        .map_err(|refused| why(&refused))
}

/// What the code comes to for `rule`: the project's grant set in its
/// table, the person's answer in theirs, the person's replies to instance
/// 1 kept by [`replied`] after it, what a containment withdraws, and the
/// decision for the instance that asks over what they took.
fn verdict(rule: &[usize]) -> Decided<Why> {
    let read = read(rule);
    let subject = subject(rule);
    let key = key(subject.clone(), read.resource);
    let mut project = Table::new(Origin::Project(read.machine));
    let mut person = Table::new(Origin::Person);
    let mut once = Once::new();
    let mut containment = Containment::new();
    // Withdrawn from the subject as its kind and name say it: what told
    // the asking instance does not matter.
    let named = subject.as_named();
    match read.withdrawn {
        Withdrawn::Nothing => {}
        Withdrawn::Asked => {
            containment.withdraw(&named, read.resource);
        }
        Withdrawn::Other => {
            containment.withdraw(&named, other(read.resource));
        }
    }
    let taken_project = read
        .project
        .map(|answer| set_by_lasting(&mut project, &key, answer));
    let taken_person = read
        .person
        .map(|answer| set_by_lasting(&mut person, &key, answer));
    let replies = read
        .replies
        .iter()
        .map(|reply| {
            replied(&mut person, &mut once, key.clone(), 1, *reply).map_err(|refused| why(&refused))
        })
        .collect();
    let tables = Tables::new(&project, &person, &once, &containment)
        .unwrap_or_else(|misplaced| panic!("{}", atomos_error::said(&misplaced)));
    Decided {
        project: taken_project,
        person: taken_person,
        replies,
        outcome: decide(tables, &key, read.instance, read.asked),
    }
}

/// A resource other than `resource`.
fn other(resource: Resource) -> Resource {
    if resource == Resource::Shortcuts {
        Resource::Location
    } else {
        Resource::Shortcuts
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
/// processes can change (REQ-PERM-224; decision 0274 as amended
/// 2026-12-28) -- a unit, a transient unit, a session, a terminal; a
/// subject that names itself again by nothing, which no table holds
/// (REQ-PERM-284); on a machine with persons an app's anything or
/// anybody's sensor (REQ-PERM-223, REQ-PERM-283); a denial, as the project
/// only grants (decision 0274 section 2). Where REQ-PERM-223 meets a line
/// the project's table could otherwise hold, it is refused as a person's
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
/// a subject that names itself again by nothing (REQ-PERM-284).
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

/// What the person's reply takes, or every reason to refuse it: a
/// service, which is never asked (REQ-PERM-230); approximate of anything
/// but the location (decision 0274 section 2); "never" of a subject that
/// names itself again by nothing, which keeps no answer (REQ-PERM-284;
/// decision 0274 as amended 2026-12-28).
fn reply_takes(read: Read, reply: Reply) -> Result<(), Reasons> {
    let mut why = Reasons::new();
    if read.kind == Kind::Service {
        why.insert(Why::Subject);
    }
    match reply {
        Reply::OnlyThisTime(Access::Approximate) | Reply::Always(Access::Approximate)
            if read.resource != Resource::Location =>
        {
            why.insert(Why::Answer);
        }
        Reply::Never if !read.remembered => {
            why.insert(Why::Unremembered);
        }
        _ => {}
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

/// What the person's table holds once the person's answer and then the
/// person's replies are kept, each where it is taken: "always" of a
/// subject named again as its answer -- the location precise or
/// approximate as replied, any other resource allowed --, "never" as a
/// denial, each in place of any before (decision 0274 section 2, as
/// amended 2026-12-28: the person's table keeps "always" for every
/// subject whose name names it again).
fn kept(
    read: Read,
    person: Option<&Result<(), Reasons>>,
    replies: &[Result<(), Reasons>],
) -> Option<Answer> {
    let mut answer = read.person.filter(|_| person == Some(&Ok(())));
    for (reply, taken) in read.replies.iter().zip(replies) {
        if taken.is_err() || !read.remembered {
            continue;
        }
        match reply {
            Reply::Always(Access::Whole) if read.resource == Resource::Location => {
                answer = Some(Answer::Precise);
            }
            Reply::Always(Access::Approximate) => answer = Some(Answer::Approximate),
            Reply::Always(Access::Whole) => answer = Some(Answer::Allowed),
            Reply::Never => answer = Some(Answer::Denied),
            Reply::OnlyThisTime(_) => {}
        }
    }
    answer
}

/// What the specification answers `rule`. Each of the three takes what
/// its rules let it; then the decision (REQ-PERM-285, REQ-PERM-230, 231;
/// decision 0274 point 5), the first that answers deciding: a
/// containment's withdrawal of the subject's resource; the project's grant
/// of a subject named again that is no unit, session or terminal of the
/// person's; a service refused; the person's answer of a subject named
/// again; the person's "always" of a subject nothing names again, held
/// while it lasts, for every instance (REQ-PERM-284); "only this time",
/// for the instance it was answered for alone (REQ-PERM-226); else the
/// person is asked. A grant gives no more than was asked (REQ-PERM-231),
/// and only the location has an approximate form (decision 0274 section
/// 2): any other is asked, and given, whole.
fn specification(rule: &[usize]) -> Decided<Reasons> {
    let read = read(rule);
    let project = read.project.map(|answer| project_takes(read, answer));
    let person = read.person.map(|answer| person_takes(read, answer));
    let replies: Vec<Result<(), Reasons>> = read
        .replies
        .iter()
        .map(|reply| reply_takes(read, *reply))
        .collect();
    let asked = if read.resource == Resource::Location {
        read.asked
    } else {
        Access::Whole
    };
    let given = |answer: Option<Answer>, granter| match answer? {
        Answer::Denied => Some(Outcome::Refused(Refusal::Denied)),
        Answer::Approximate => Some(Outcome::Allowed(least(Access::Approximate, asked), granter)),
        Answer::Precise | Answer::Allowed => Some(Outcome::Allowed(asked, granter)),
    };
    let consent_only = matches!(
        read.kind,
        Kind::Unit | Kind::Transient | Kind::Session | Kind::Terminal
    );
    let taken = |wanted: fn(&Reply) -> Option<Access>| {
        read.replies
            .iter()
            .zip(&replies)
            .filter(|(_, taken)| taken.is_ok())
            .find_map(|(reply, _)| wanted(reply))
    };
    let held = taken(|reply| match reply {
        Reply::Always(access) => Some(*access),
        _ => None,
    });
    let once = taken(|reply| match reply {
        Reply::OnlyThisTime(access) => Some(*access),
        _ => None,
    });
    let project_held = read.project.filter(|_| project == Some(Ok(())));
    let outcome = None
        .or_else(|| {
            (read.withdrawn == Withdrawn::Asked).then_some(Outcome::Refused(Refusal::Contained))
        })
        .or_else(|| {
            (read.remembered && !consent_only)
                .then(|| given(project_held, Granter::Project))
                .flatten()
        })
        .or_else(|| (read.kind == Kind::Service).then_some(Outcome::Refused(Refusal::Ungranted)))
        .or_else(|| {
            read.remembered
                .then(|| given(kept(read, person.as_ref(), &replies), Granter::Person))
                .flatten()
        })
        .or_else(|| {
            let access = held.filter(|_| !read.remembered)?;
            Some(Outcome::Allowed(least(access, asked), Granter::Held))
        })
        .or_else(|| {
            let access = once.filter(|_| read.instance == 1)?;
            Some(Outcome::Once(least(access, asked)))
        })
        .unwrap_or(Outcome::Ask);
    Decided {
        project,
        person,
        replies,
        outcome,
    }
}

/// Whether the code's answer is one the specification allows: the same
/// outcome, and each of the three taken where it is taken, or refused for
/// one of the reasons a requirement gives.
fn allowed(answered: &Decided<Why>, expected: &Decided<Reasons>) -> bool {
    let taken = |answered: Option<&Result<(), Why>>, expected: Option<&Result<(), Reasons>>| match (
        answered, expected,
    ) {
        (None, None) | (Some(Ok(())), Some(Ok(()))) => true,
        (Some(Err(why)), Some(Err(reasons))) => reasons.contains(why),
        _ => false,
    };
    answered.outcome == expected.outcome
        && taken(answered.project.as_ref(), expected.project.as_ref())
        && taken(answered.person.as_ref(), expected.person.as_ref())
        && answered.replies.len() == expected.replies.len()
        && answered
            .replies
            .iter()
            .zip(&expected.replies)
            .all(|(answered, expected)| taken(Some(answered), Some(expected)))
}

/// Verifies: REQ-PERM-223, REQ-PERM-224, REQ-PERM-226, REQ-PERM-230, REQ-PERM-231, REQ-PERM-283, REQ-PERM-284, REQ-PERM-285. Technique: decision-table, exhaustive. Oracle: specification.
/// What the project's table, the person's and the person's replies take,
/// and the decision over them, for every machine, a containment of the
/// subject's resource, of another or none, every kind of subject, every
/// resource, every answer of the project and of the person, every reply
/// and "always" followed by "only this time", every request and either
/// instance: each rule as decision 0274 and the owner's words of
/// 2026-12-22, ~22:29, answer it -- a refusal for one of the reasons a
/// requirement gives -- and every condition turning a pair of rules. The
/// project's grant of an app, or of a sensor, on a machine with persons is
/// the class the table took before it knew its machine.
#[test]
fn the_first_grant_that_answers_decides_and_no_project_grants_a_sensor_where_persons_are() {
    let judged = judge_by(&CONDITIONS, verdict, specification, allowed)
        .unwrap_or_else(|disagreement| panic!("{}", atomos_error::said(&disagreement)));
    assert_eq!(judged.rules(), 323_400);
    // Every condition turns a pair of rules, in the code's answer and
    // the specification's outcome both.
    if let Err(undecided) = judged.pairs() {
        panic!("{}", atomos_error::said(&undecided));
    }
}
