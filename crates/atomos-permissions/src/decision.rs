// SPDX-License-Identifier: Apache-2.0

//! Whether a subject may have a resource: the one decision every mediator
//! asks, and none makes itself (decision 0274, point 5).
//!
//! In this order, the first that answers deciding ([`decide`]):
//!
//! 1. **A containment on this machine** ([`Containment`]): what it
//!    withdraws is refused, whatever any table holds -- nothing passes it.
//! 2. **The project's grant**, told by identity: granted, with no prompt.
//!    On a machine with a declared person it is a service's alone, and
//!    never a sensor: the person at the machine alone allows an app
//!    anything and anybody a sensor (the owner, 2026-12-22, ~22:29), which
//!    the project's table cannot hold ([`crate::table::Machine`]). On a
//!    machine without a declared person it is what the project declares of
//!    its apps and services. The person's word does not undo it; the
//!    privacy page shows it as the project's.
//! 3. **A service of the image** the project did not grant: refused. A
//!    system service has no person to ask.
//! 4. **The person's answer kept**, for an app or a unit of the person's:
//!    granted as answered, or refused, and not asked again.
//! 5. **"Only this time"**, for the instance that asks.
//! 6. Otherwise the person is **asked** -- where the person is present, and
//!    refused at once where nobody is ([`verdict`]).
//!
//! Neither table answers for a subject that is not remembered
//! ([`crate::subject::Subject::remembered`]): an app told by a unit the
//! image did not install -- a transient scope a person named as the app --
//! has neither the project's grant of the app nor the person's, and is
//! asked "only this time"; so are a unit made at a call, a session and a
//! command in a terminal, which nothing names again.
//!
//! **The answers are ordered**, as every asker of atomos orders them
//! (`atomos_access::verdict::Grade`, decision 0297): refused, asked, only
//! this time, allowed. What the tables answer is an [`Outcome`]; the
//! person's presence, judged by `atomos_access::presence`, makes it the
//! verdict a mediator acts on and records ([`verdict`],
//! `atomos_access::record`) -- one verdict, one presence and one record
//! for every asker, never a second set here.
//!
//! What is granted is never more than what was asked: an approximate
//! request of a precise grant is given approximate; a resource that does
//! not coarsen is given whole or not at all. A unit, a session or a
//! terminal of the person's is never granted by the project
//! ([`crate::subject::Subject::consent_only`]), which the project's table
//! cannot hold anyway.
//!
//! The person's reply to the prompt ([`Reply`]) is kept by [`replied`]:
//! "always" and "never" in the person's table, "only this time" for the
//! instance alone -- every question offers both "allow once" and "allow
//! always" (the owner, 2026-12-28 ~03:20, D-20261228-0320-3), and "always"
//! is kept for every subject whose name names it again. A grant is taken
//! back by [`narrowed`] -- to being asked again, to never, or a precise
//! location to an approximate one --, which anybody of the person's may
//! ask, since it grants nothing; a denial is lifted, and an approximate
//! location made precise, only by the person's answer to the prompt. An
//! approximate grant is never widened by a precise request: the subject is
//! given the approximate position, and not asked.
//!
//! The person's word is kept as said, or refused with nothing changed:
//! "approximate" is said only of a resource that has an approximate form --
//! a narrowing to it takes a [`Coarsenable`] key, and an approximate reply
//! of any other resource is refused --, and a narrowing either holds
//! afterwards or is refused before it changes anything.

use atomos_access::presence::{Absence, Present};
use atomos_access::record::Source;
use atomos_access::verdict::{Grade, Verdict};

use crate::containment::Containment;
use crate::once::Once;
use crate::resource::Access;
use crate::table::{Answer, Coarsenable, Key, Lasting, Origin, Refused, Table};

/// What the tables answer a request, before the person's presence is
/// known; ordered as every asker's verdicts are ([`Outcome::grade`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Granted this much, kept by this granter.
    Allowed(Access, Granter),
    /// Granted this much while the asking instance runs: the person's
    /// "only this time".
    Once(Access),
    /// The person is to be asked.
    Ask,
    /// Refused, for this reason, and the person is not asked.
    Refused(Refusal),
}

/// Who granted what is kept: the one or the other of the two ways to grant
/// (decision 0274, point 2), and no third.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granter {
    /// The project, in the signed image.
    Project,
    /// The person, for as long as the person's table holds it.
    Person,
    /// The person, while the subject lasts: the second answer for what
    /// nothing names again -- "Allow while this tab is open" -- held in
    /// [`Once`], never written (D-20261228-0320-3; the coordinator's
    /// ruling of 2026-12-28).
    Held,
}

atomos_error::error! {
    /// Why a request is refused without asking anybody.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// A containment on this machine withdrew it.
        #[error("withdrawn on this machine by a containment")]
        Contained,
        /// A service of the image the project did not grant it: a system
        /// service has no person to ask.
        #[error("the project does not grant it to the service, and nobody is asked for a service")]
        Ungranted,
        /// The person said "Don't allow", and it is kept.
        #[error("the person does not allow it")]
        Denied,
    }
}

/// What the person is asked: whom, for what, and how much of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Who asks for what.
    pub key: Key,
    /// How much of it.
    pub asked: Access,
}

/// The person's reply to the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Granted this much, and remembered -- for a subject nothing names
    /// again, while it lasts.
    Always(Access),
    /// Granted this much, while this instance runs.
    OnlyThisTime(Access),
    /// Refused, and remembered.
    Never,
}

/// How the person narrows the grant of one key: back to being asked, to
/// approximate, or to never. Approximate is of a key whose resource has an
/// approximate form alone ([`Coarsenable`]): of a camera, a microphone or
/// the shortcuts no narrowing to it can be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Narrowing {
    /// Asked again at the next use.
    Ask(Key),
    /// The location coarsened: a precise grant, and every "only this time"
    /// of it, made approximate.
    Approximate(Coarsenable),
    /// Refused, and not asked again; of a subject nothing names again,
    /// which keeps no answer, its grants ended ([`Narrowed::Ended`]).
    Never(Key),
}

/// What a narrowing came to: what the privacy page says of it.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Narrowed {
    /// Narrowed as asked, and kept.
    Kept,
    /// "Never" of a subject nothing names again -- a unit whose name
    /// systemd made up, a session, a terminal's tab --: its grants ended at
    /// once, and since no answer of it can be remembered, it is asked again
    /// at its next use, not refused (decision 0274, point 6).
    Ended,
}

/// The tables a decision reads, each of its origin, and what a
/// containment withdraws on this machine.
#[derive(Debug, Clone, Copy)]
pub struct Tables<'a> {
    project: &'a Table,
    person: &'a Table,
    once: &'a Once,
    containment: &'a Containment,
}

atomos_error::error! {
    /// A table handed where one of the other origin belongs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Misplaced {
        /// A table not the project's, where the project's belongs.
        #[error("{0} was handed where the project's table belongs")]
        Project(Origin),
        /// A table not a person's, where a person's belongs.
        #[error("{0} was handed where a person's table belongs")]
        Person(Origin),
    }
}

atomos_error::error! {
    /// A change the person's table does not take.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The table refuses the answer.
        #[error("the person's table does not take it")]
        Refused(#[source] Refused),
        /// A table handed where one of the other origin belongs.
        #[error(transparent)]
        Misplaced(Misplaced),
        /// A narrowing of the project's grant, which the person's word does
        /// not undo.
        #[error("{0} is the project's grant, which the person's word does not undo")]
        Project(Key),
        /// A denial taken back to being asked, or made approximate, which
        /// widens it.
        #[error("{0} is denied, and a denial is lifted by the person's answer to the prompt alone")]
        Widening(Key),
        /// An approximate location where nothing is granted, which grants it.
        #[error(
            "{0} is granted nothing, and a grant is given by the person's answer to the prompt alone"
        )]
        Ungranted(Key),
    }
}

impl Outcome {
    /// How much it grants, as every asker's verdicts are ordered: refused,
    /// asked, only this time, allowed.
    #[must_use]
    pub fn grade(self) -> Grade {
        match self {
            Self::Allowed(..) => Grade::Allow,
            Self::Once(_) => Grade::Once,
            Self::Ask => Grade::Ask,
            Self::Refused(_) => Grade::Refuse,
        }
    }

    /// Where it came from, as the access record says it: the granter's; for
    /// the person's "only this time" an authorisation kept from the answer
    /// within its time, the instance's life (`Source::Temporary`); the
    /// refusal's; and for a question the resource's own default, which
    /// asks.
    #[must_use]
    pub fn source(self) -> Source {
        match self {
            Self::Allowed(_, granter) => granter.source(),
            Self::Once(_) => Source::Temporary,
            Self::Ask => Source::Default,
            Self::Refused(refusal) => refusal.source(),
        }
    }

    /// How much of the resource it gives: nothing, unless it grants.
    #[must_use]
    pub fn access(self) -> Option<Access> {
        match self {
            Self::Allowed(access, _) | Self::Once(access) => Some(access),
            Self::Ask | Self::Refused(_) => None,
        }
    }
}

impl Granter {
    /// The access record's source of what it granted.
    #[must_use]
    pub fn source(self) -> Source {
        match self {
            Self::Project => Source::Project,
            Self::Person => Source::Person,
            Self::Held => Source::Temporary,
        }
    }

    /// The word the verdict's reason says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Person => "person",
            Self::Held => "person while it lasts",
        }
    }
}

impl Refusal {
    /// The access record's source of the refusal: a containment is the
    /// project's administrators', a service's silence the resource's own
    /// default, a denial the person's.
    #[must_use]
    pub fn source(self) -> Source {
        match self {
            Self::Contained => Source::Project,
            Self::Ungranted => Source::Default,
            Self::Denied => Source::Person,
        }
    }
}

impl Narrowing {
    /// The key it narrows.
    #[must_use]
    pub fn key(&self) -> &Key {
        match self {
            Self::Ask(key) | Self::Never(key) => key,
            Self::Approximate(coarsenable) => coarsenable.key(),
        }
    }
}

impl<'a> Tables<'a> {
    /// The project's table, from the signed image; the person's whose
    /// session asks; "only this time", the service's memory; and what a
    /// containment withdraws on this machine.
    ///
    /// # Errors
    ///
    /// [`Misplaced`] for a table of the other origin in either place.
    pub fn new(
        project: &'a Table,
        person: &'a Table,
        once: &'a Once,
        containment: &'a Containment,
    ) -> Result<Self, Misplaced> {
        placed(project, person)?;
        Ok(Self {
            project,
            person,
            once,
            containment,
        })
    }
}

/// Whether `project` is the project's table and `person` a person's.
fn placed(project: &Table, person: &Table) -> Result<(), Misplaced> {
    if !matches!(project.origin(), Origin::Project(_)) {
        return Err(Misplaced::Project(project.origin()));
    }
    if person.origin() != Origin::Person {
        return Err(Misplaced::Person(person.origin()));
    }
    Ok(())
}

/// What the tables answer instance `instance` of `key`'s subject asking
/// for `asked` of `key`'s resource.
#[must_use]
pub fn decide(tables: Tables<'_>, key: &Key, instance: u64, asked: Access) -> Outcome {
    if tables.containment.withdraws(key) {
        return Outcome::Refused(Refusal::Contained);
    }
    let asked = key.resource().given(asked);
    let given = |answer: Answer, granter| {
        answer
            .access()
            .map_or(Outcome::Refused(Refusal::Denied), |access| {
                Outcome::Allowed(access.min(asked), granter)
            })
    };
    // The tables are asked by what names itself again alone (`Lasting`).
    let lasting = if key.subject().remembered() {
        Lasting::new(key.clone()).ok()
    } else {
        None
    };
    if let Some(lasting) = &lasting
        && !key.subject().consent_only()
        && let Some(answer) = tables.project.answer(lasting)
    {
        return given(answer, Granter::Project);
    }
    if !key.subject().asks_the_person() {
        return Outcome::Refused(Refusal::Ungranted);
    }
    if let Some(lasting) = &lasting
        && let Some(answer) = tables.person.answer(lasting)
    {
        return given(answer, Granter::Person);
    }
    if let Some(access) = tables.once.held(key) {
        return Outcome::Allowed(access.min(asked), Granter::Held);
    }
    match tables.once.access(key, instance) {
        Some(access) => Outcome::Once(access.min(asked)),
        None => Outcome::Ask,
    }
}

/// What the tables answer `question`, asked by instance `instance` of its
/// key's subject, and its verdict, the person's `presence` known: the
/// outcome, whose source the access record writes, and the verdict every
/// asker gives (`atomos_access::verdict`). One call decides and judges, so
/// that the question a verdict puts is the one decided.
#[must_use]
pub fn verdict(
    tables: Tables<'_>,
    question: Question,
    instance: u64,
    presence: Result<Present, Absence>,
) -> (Outcome, Verdict<Question>) {
    let outcome = decide(tables, &question.key, instance, question.asked);
    (outcome, judged(outcome, question, presence))
}

/// The verdict of `outcome`, decided for `question`, the person's
/// `presence` known: a question is put to a person present alone, and is a
/// refusal at once where nobody is -- never queued, never a hang
/// (permissionseverywhere section 6) --; the rest is the tables' answer as
/// every asker's verdict.
fn judged(
    outcome: Outcome,
    question: Question,
    presence: Result<Present, Absence>,
) -> Verdict<Question> {
    match outcome {
        Outcome::Allowed(access, granter) => {
            Verdict::allow(format!("granted {access} by the {}", granter.word()))
        }
        Outcome::Once(access) => Verdict::once(format!("granted {access} only this time")),
        Outcome::Refused(refusal) => Verdict::refuse(atomos_error::said(&refusal)),
        Outcome::Ask => match presence {
            Ok(present) => Verdict::ask(question, present, "the person is asked"),
            Err(absence) => Verdict::refuse(format!(
                "nobody is present to be asked: {}",
                atomos_error::said(&absence)
            )),
        },
    }
}

/// Keeps the person's `reply` to the prompt for instance `instance` of
/// `key`'s subject: "always" and "never" in `person`, "only this time" in
/// `once`; for a subject nothing names again, the second answer -- "Allow
/// while this tab is open" -- in `once` while the subject lasts.
///
/// # Errors
///
/// [`Refused`] for a subject the person grants nothing -- a service --,
/// which is never asked, for "never" of a subject nothing names again,
/// which keeps no answer, and for an approximate reply of a
/// resource given whole or not at all, which the prompt never offers: each
/// is refused with nothing kept.
pub fn replied(
    person: &mut Table,
    once: &mut Once,
    key: Key,
    instance: u64,
    reply: Reply,
) -> Result<(), Refused> {
    if !Origin::Person.takes(key.subject()) {
        return Err(Refused::Subject {
            subject: key.subject().clone(),
            origin: Origin::Person,
        });
    }
    if let Reply::Always(Access::Approximate) | Reply::OnlyThisTime(Access::Approximate) = reply
        && !Answer::Approximate.fits(key.resource())
    {
        return Err(Refused::Answer {
            resource: key.resource(),
            answer: Answer::Approximate,
        });
    }
    match reply {
        Reply::Always(access) if key.subject().remembered() => {
            let answer = Answer::giving(key.resource(), access);
            person.set(Lasting::new(key)?, answer)
        }
        Reply::Always(access) => {
            once.hold(key, access);
            Ok(())
        }
        Reply::OnlyThisTime(access) => {
            once.allow(key, instance, access);
            Ok(())
        }
        Reply::Never => person.set(Lasting::new(key)?, Answer::Denied),
    }
}

/// Narrows what the person granted `narrowing`'s key -- the person took
/// it back in Settings, or in the quick settings --: afterwards the
/// narrowing holds, or it is refused and nothing changed.
///
/// - **Ask**: the person's answer forgotten, and every "only this time" of
///   the key ended.
/// - **Approximate**: a precise location made approximate, and every "only
///   this time" of it too.
/// - **Never**: denied and remembered, and every "only this time" ended.
///   A subject nothing names again -- a unit whose name systemd made up, a
///   session, a terminal's tab -- keeps no answer: its grants end at once,
///   and [`Narrowed::Ended`] says that it is asked again at its next use,
///   so that the page never tells the person "never" where it means "ask".
///
/// Every other narrowing that is not refused is [`Narrowed::Kept`].
///
/// # Errors
///
/// [`Error::Misplaced`] for a table of the other origin in either place;
/// [`Error::Refused`] for a subject the person's table does not take -- a
/// service, which the project alone grants; [`Error::Project`] for what
/// the project grants, which the person's word does not undo;
/// [`Error::Widening`] for a denial taken back to being asked or made
/// approximate, and [`Error::Ungranted`] for an approximate location where
/// nothing is granted, which only the person's answer to the prompt gives.
pub fn narrowed(
    project: &Table,
    person: &mut Table,
    once: &mut Once,
    narrowing: Narrowing,
) -> Result<Narrowed, Error> {
    placed(project, person).map_err(Error::Misplaced)?;
    let key = narrowing.key();
    if !Origin::Person.takes(key.subject()) {
        return Err(Error::Refused(Refused::Subject {
            subject: key.subject().clone(),
            origin: Origin::Person,
        }));
    }
    // What nothing names again is narrowed in what [`Once`] holds of it
    // alone: the tables are asked and changed by what names itself again
    // (`Lasting`), never by an instance that does not.
    let lasting = Lasting::new(key.clone()).ok();
    if let Some(lasting) = &lasting
        && !key.subject().consent_only()
        && project.answer(lasting).is_some()
    {
        return Err(Error::Project(key.clone()));
    }
    let held = lasting.as_ref().and_then(|lasting| person.answer(lasting));
    match narrowing {
        Narrowing::Ask(key) => {
            if held == Some(Answer::Denied) {
                return Err(Error::Widening(key));
            }
            if let Some(lasting) = &lasting {
                person.remove(lasting);
            }
            once.revoke(&key);
        }
        Narrowing::Approximate(coarsenable) => {
            let granted = once.held(coarsenable.key()).is_some()
                || once.grants().any(|(key, _, _)| key == coarsenable.key());
            match held {
                Some(Answer::Denied) => return Err(Error::Widening(coarsenable.into_key())),
                None if !granted => {
                    return Err(Error::Ungranted(coarsenable.into_key()));
                }
                Some(_) | None => {}
            }
            person.coarsen(&coarsenable);
            once.coarsen(&coarsenable);
        }
        Narrowing::Never(key) => {
            once.revoke(&key);
            match Lasting::new(key) {
                Ok(lasting) => person.deny(lasting),
                Err(_) => return Ok(Narrowed::Ended),
            }
        }
    }
    Ok(Narrowed::Kept)
}

#[cfg(test)]
mod tests {

    use atomos_access::record::Source;
    use atomos_access::verdict::{Answer as Verdicted, Grade};

    use super::{
        Error, Granter, Misplaced, Narrowed, Narrowing, Outcome, Question, Refusal, Reply, Tables,
        decide, judged, narrowed, replied,
    };
    use crate::containment::Containment;
    use crate::once::Once;
    use crate::resource::{Access, Resource};
    use crate::subject::Subject;
    use crate::table::{Answer, Coarsenable, Key, Lasting, Machine, Origin, Refused, Table};

    /// What no containment withdraws.
    static NONE: Containment = Containment::new();

    /// `key`, whose subject names itself again.
    fn lasting(key: &Key) -> Lasting {
        Lasting::new(key.clone()).unwrap()
    }

    fn key(subject: &str, resource: Resource) -> Key {
        Key::new(Subject::read(subject).unwrap(), resource, None).unwrap()
    }

    fn approximate(key: &Key) -> Narrowing {
        Narrowing::Approximate(Coarsenable::new(key.clone()).unwrap())
    }

    /// A machine with a declared person: the project grants a service what
    /// is no sensor, and nothing else.
    const ATTENDED: &str = "service:atomos-alarms.service notifications allowed\n";

    /// A machine without a declared person -- its accounts service accounts
    /// alone, a kiosk's among them: the project declares what its programs
    /// reach.
    const UNATTENDED: &str = "app:org.example.Kiosk location approximate\n\
                              service:doorbell.service location precise\n\
                              service:doorbell.service camera allowed\n";

    fn project() -> Table {
        Table::read(ATTENDED.as_bytes(), Origin::Project(Machine::WithPersons)).unwrap()
    }

    fn unattended() -> Table {
        Table::read(
            UNATTENDED.as_bytes(),
            Origin::Project(Machine::WithoutPerson),
        )
        .unwrap()
    }

    fn decided(person: &Table, once: &Once, key: &Key, asked: Access) -> Outcome {
        decide(
            Tables::new(&project(), person, once, &NONE).unwrap(),
            key,
            1,
            asked,
        )
    }

    /// `key`'s verdict on a machine without a person.
    fn declared(person: &Table, key: &Key, asked: Access) -> Outcome {
        let project = unattended();
        let once = Once::new();
        decide(
            Tables::new(&project, person, &once, &NONE).unwrap(),
            key,
            1,
            asked,
        )
    }

    #[test]
    fn a_service_the_project_grants_has_it_without_a_prompt() {
        let person = Table::new(Origin::Person);
        let alarms = key("service:atomos-alarms.service", Resource::Notifications);
        assert_eq!(
            decided(&person, &Once::new(), &alarms, Access::Whole),
            Outcome::Allowed(Access::Whole, Granter::Project)
        );
        let doorbell = key("service:doorbell.service", Resource::Camera);
        assert_eq!(
            declared(&person, &doorbell, Access::Whole),
            Outcome::Allowed(Access::Whole, Granter::Project)
        );
    }

    /// Requirement: on a machine with persons no service has a sensor and
    /// no app anything the person did not allow, whatever a project wrote
    /// (the owner, 2026-12-22, ~22:29). Technique: the sensors of a service
    /// and an app, on a machine with persons. Oracle: his words.
    #[test]
    fn on_a_machine_with_persons_a_sensor_is_never_the_project_s_grant() {
        let person = Table::new(Origin::Person);
        for resource in [Resource::Location, Resource::Camera, Resource::Microphone] {
            let service = key("service:atomos-forecasts.service", resource);
            assert_eq!(
                decided(&person, &Once::new(), &service, Access::Whole),
                Outcome::Refused(Refusal::Ungranted)
            );
            let app = key("app:org.example.Conference", resource);
            assert_eq!(
                decided(&person, &Once::new(), &app, Access::Whole),
                Outcome::Ask
            );
        }
    }

    #[test]
    fn a_service_the_project_does_not_grant_is_denied_and_never_asked() {
        let person = Table::new(Origin::Person);
        for (subject, resource) in [
            ("service:atomos-forecasts.service", Resource::Camera),
            ("service:other.service", Resource::Location),
        ] {
            assert_eq!(
                decided(
                    &person,
                    &Once::new(),
                    &key(subject, resource),
                    Access::Whole
                ),
                Outcome::Refused(Refusal::Ungranted)
            );
        }
    }

    #[test]
    fn the_project_s_grant_holds_whatever_the_person_said() {
        let mut person = Table::new(Origin::Person);
        let kiosk = key("app:org.example.Kiosk", Resource::Location);
        person.set(lasting(&kiosk), Answer::Denied).unwrap();
        assert_eq!(
            declared(&person, &kiosk, Access::Whole),
            Outcome::Allowed(Access::Approximate, Granter::Project)
        );
    }

    #[test]
    fn nothing_is_granted_beyond_what_was_asked() {
        let person = Table::new(Origin::Person);
        let doorbell = key("service:doorbell.service", Resource::Location);
        assert_eq!(
            declared(&person, &doorbell, Access::Approximate),
            Outcome::Allowed(Access::Approximate, Granter::Project)
        );
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        once.allow(maps.clone(), 1, Access::Whole);
        assert_eq!(
            decided(&person, &once, &maps, Access::Approximate),
            Outcome::Once(Access::Approximate)
        );
    }

    #[test]
    fn an_app_nobody_granted_is_asked() {
        let person = Table::new(Origin::Person);
        assert_eq!(
            decided(
                &person,
                &Once::new(),
                &key("app:org.gnome.Maps", Resource::Location),
                Access::Whole
            ),
            Outcome::Ask
        );
    }

    #[test]
    fn the_person_s_answer_is_kept_and_not_asked_again() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        replied(
            &mut person,
            &mut once,
            maps.clone(),
            1,
            Reply::Always(Access::Approximate),
        )
        .unwrap();
        assert_eq!(person.answer(&lasting(&maps)), Some(Answer::Approximate));
        assert_eq!(
            decided(&person, &once, &maps, Access::Whole),
            Outcome::Allowed(Access::Approximate, Granter::Person)
        );
        let camera = key("app:org.gnome.Maps", Resource::Camera);
        replied(&mut person, &mut once, camera.clone(), 1, Reply::Never).unwrap();
        assert_eq!(
            decided(&person, &once, &camera, Access::Whole),
            Outcome::Refused(Refusal::Denied)
        );
        let microphone = key("app:org.gnome.Maps", Resource::Microphone);
        replied(
            &mut person,
            &mut once,
            microphone.clone(),
            1,
            Reply::Always(Access::Whole),
        )
        .unwrap();
        assert_eq!(person.answer(&lasting(&microphone)), Some(Answer::Allowed));
    }

    #[test]
    fn only_this_time_holds_for_the_instance_and_is_never_written() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let camera = key("app:org.gnome.Snapshot", Resource::Camera);
        replied(
            &mut person,
            &mut once,
            camera.clone(),
            1,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        assert!(person.is_empty());
        let project = project();
        let tables = Tables::new(&project, &person, &once, &NONE).unwrap();
        assert_eq!(
            decide(tables, &camera, 1, Access::Whole),
            Outcome::Once(Access::Whole)
        );
        assert_eq!(decide(tables, &camera, 2, Access::Whole), Outcome::Ask);
    }

    #[test]
    fn a_unit_a_session_or_a_terminal_of_the_person_s_is_asked_like_an_app() {
        let person = Table::new(Origin::Person);
        for subject in [
            "unit:backup.service",
            "session:c4",
            "terminal:0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(
                decided(
                    &person,
                    &Once::new(),
                    &key(subject, Resource::Microphone),
                    Access::Whole
                ),
                Outcome::Ask
            );
        }
    }

    #[test]
    fn a_service_is_never_asked_so_no_reply_is_kept_for_it() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let forecasts = key("service:atomos-forecasts.service", Resource::Camera);
        assert_eq!(
            replied(
                &mut person,
                &mut once,
                forecasts.clone(),
                1,
                Reply::OnlyThisTime(Access::Whole)
            ),
            Err(Refused::Subject {
                subject: forecasts.subject().clone(),
                origin: Origin::Person
            })
        );
        assert_eq!(once.grants().count(), 0);
    }

    #[test]
    fn tables_of_the_wrong_origin_are_refused() {
        let project = project();
        let person = Table::new(Origin::Person);
        let once = Once::new();
        assert_eq!(
            Tables::new(&person, &person, &once, &NONE).unwrap_err(),
            Misplaced::Project(Origin::Person)
        );
        assert_eq!(
            Tables::new(&person, &person, &once, &NONE)
                .unwrap_err()
                .to_string(),
            "a person's table was handed where the project's table belongs"
        );
        let error = Tables::new(&project, &project, &once, &NONE).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the project's table of a machine with persons was handed where a person's table \
             belongs"
        );
    }

    #[test]
    fn a_resource_that_does_not_coarsen_is_given_whole_or_not_at_all() {
        let mut person = Table::new(Origin::Person);
        let camera = key("app:org.gnome.Snapshot", Resource::Camera);
        person.set(lasting(&camera), Answer::Allowed).unwrap();
        assert_eq!(
            decided(&person, &Once::new(), &camera, Access::Approximate),
            Outcome::Allowed(Access::Whole, Granter::Person)
        );
    }

    #[test]
    fn a_grant_taken_back_is_asked_again_and_ends_only_this_time() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        person.set(lasting(&maps), Answer::Precise).unwrap();
        once.allow(maps.clone(), 3, Access::Whole);
        assert_eq!(
            narrowed(
                &project(),
                &mut person,
                &mut once,
                Narrowing::Ask(maps.clone()),
            ),
            Ok(Narrowed::Kept)
        );
        assert_eq!(person.answer(&lasting(&maps)), None);
        assert_eq!(once.access(&maps, 3), None);
        assert_eq!(decided(&person, &once, &maps, Access::Whole), Outcome::Ask);
        once.allow(maps.clone(), 3, Access::Whole);
        assert_eq!(
            narrowed(
                &project(),
                &mut person,
                &mut once,
                Narrowing::Never(maps.clone()),
            ),
            Ok(Narrowed::Kept)
        );
        assert_eq!(person.answer(&lasting(&maps)), Some(Answer::Denied));
        assert_eq!(once.access(&maps, 3), None);
        assert_eq!(
            decided(&person, &once, &maps, Access::Whole),
            Outcome::Refused(Refusal::Denied)
        );
    }

    #[test]
    fn a_denial_is_lifted_only_through_the_prompt() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        person.set(lasting(&maps), Answer::Denied).unwrap();
        once.allow(maps.clone(), 3, Access::Whole);
        let error = narrowed(
            &project(),
            &mut person,
            &mut once,
            Narrowing::Ask(maps.clone()),
        )
        .unwrap_err();
        assert_eq!(error, Error::Widening(maps.clone()));
        assert_eq!(
            error.to_string(),
            "app:org.gnome.Maps location is denied, and a denial is lifted by the person's answer \
             to the prompt alone"
        );
        assert_eq!(person.answer(&lasting(&maps)), Some(Answer::Denied));
        assert_eq!(once.access(&maps, 3), Some(Access::Whole));
        replied(
            &mut person,
            &mut once,
            maps.clone(),
            1,
            Reply::Always(Access::Approximate),
        )
        .unwrap();
        assert_eq!(person.answer(&lasting(&maps)), Some(Answer::Approximate));
    }

    /// Requirement: the person's word reaches no service, whose grant is the
    /// project's alone; narrowing it is refused whatever is asked, with
    /// nothing changed. Technique: each narrowing of a service's grant.
    /// Oracle: decision 0274, point 2.
    #[test]
    fn a_service_is_never_narrowed_by_the_person() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let forecasts = key("service:atomos-forecasts.service", Resource::Location);
        for narrowing in [
            Narrowing::Ask(forecasts.clone()),
            approximate(&forecasts),
            Narrowing::Never(forecasts.clone()),
        ] {
            let error = narrowed(&project(), &mut person, &mut once, narrowing).unwrap_err();
            assert_eq!(
                atomos_error::said(&error),
                "the person's table does not take it: service:atomos-forecasts.service is \
                 granted nothing in a person's table"
            );
        }
        assert!(person.is_empty());
    }

    /// Requirement: the person's word does not undo the project's grant
    /// (decision 0274, point 2), so a narrowing of it is refused, never a
    /// success after which the program keeps what it had. Technique: each
    /// narrowing of an app the project of a machine without a person
    /// grants. Oracle: the decision before and after.
    #[test]
    fn the_project_s_grant_is_never_narrowed_by_the_person() {
        let project = unattended();
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let kiosk = key("app:org.example.Kiosk", Resource::Location);
        for narrowing in [
            Narrowing::Ask(kiosk.clone()),
            approximate(&kiosk),
            Narrowing::Never(kiosk.clone()),
        ] {
            let error = narrowed(&project, &mut person, &mut once, narrowing).unwrap_err();
            assert_eq!(error, Error::Project(kiosk.clone()));
            assert_eq!(
                error.to_string(),
                "app:org.example.Kiosk location is the project's grant, which the person's word \
                 does not undo"
            );
        }
        assert!(person.is_empty());
        assert_eq!(
            declared(&person, &kiosk, Access::Whole),
            Outcome::Allowed(Access::Approximate, Granter::Project)
        );
    }

    /// Requirement: a narrowing changes the person's table alone; handed a
    /// table of the other origin it is refused, and nothing changes.
    /// Technique: the project's table where the person's belongs, and the
    /// person's where the project's belongs. Oracle: the tables before.
    #[test]
    fn a_narrowing_handed_a_table_of_the_other_origin_changes_nothing() {
        let mut project = unattended();
        let mut once = Once::new();
        let kiosk = key("app:org.example.Kiosk", Resource::Location);
        once.allow(kiosk.clone(), 1, Access::Whole);
        let (project_before, once_before) = (project.clone(), once.clone());
        let misplaced = narrowed(
            &unattended(),
            &mut project,
            &mut once,
            Narrowing::Ask(kiosk.clone()),
        );
        assert_eq!(
            misplaced,
            Err(Error::Misplaced(Misplaced::Person(Origin::Project(
                Machine::WithoutPerson
            ))))
        );
        let mut person = Table::new(Origin::Person);
        assert_eq!(
            narrowed(
                &Table::new(Origin::Person),
                &mut person,
                &mut once,
                approximate(&kiosk)
            ),
            Err(Error::Misplaced(Misplaced::Project(Origin::Person)))
        );
        assert_eq!(
            misplaced.unwrap_err().to_string(),
            "the project's table of a machine without a person was handed where a person's table \
             belongs"
        );
        assert_eq!((project, once), (project_before, once_before));
        assert!(person.is_empty());
    }

    /// Verifies: REQ-PERM-284. Technique: state transition. Oracle:
    /// specification -- the coordinator's ruling 3 (a) of 2026-12-28: a
    /// transient unit's second answer lasts while it does, kept in no
    /// table; "never" keeps nothing of a subject nothing names again.
    #[test]
    fn a_transient_unit_is_granted_while_it_lasts_and_never_for_good() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let run = key("transient:backup.service", Resource::Microphone);
        assert_eq!(
            replied(
                &mut person,
                &mut once,
                run.clone(),
                1,
                Reply::Always(Access::Whole)
            ),
            Ok(())
        );
        assert_eq!(once.held(&run), Some(Access::Whole));
        assert!(person.is_empty());
        assert_eq!(
            replied(&mut person, &mut once, run.clone(), 1, Reply::Never),
            Err(Refused::Unremembered(run.subject().clone()))
        );
        assert!(person.is_empty());
        replied(
            &mut person,
            &mut once,
            run.clone(),
            1,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        assert_eq!(once.access(&run, 1), Some(Access::Whole));
    }

    #[test]
    fn a_precise_location_is_made_approximate_without_a_prompt() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        person.set(lasting(&maps), Answer::Precise).unwrap();
        once.allow(maps.clone(), 3, Access::Whole);
        assert_eq!(
            narrowed(&project(), &mut person, &mut once, approximate(&maps)),
            Ok(Narrowed::Kept)
        );
        assert_eq!(person.answer(&lasting(&maps)), Some(Answer::Approximate));
        assert_eq!(once.access(&maps, 3), Some(Access::Approximate));
        assert_eq!(
            narrowed(&project(), &mut person, &mut once, approximate(&maps)),
            Ok(Narrowed::Kept)
        );
        assert_eq!(person.answer(&lasting(&maps)), Some(Answer::Approximate));
        assert_eq!(
            decided(&person, &once, &maps, Access::Whole),
            Outcome::Allowed(Access::Approximate, Granter::Person)
        );
    }

    /// Requirement: a location granted only this time is made approximate
    /// for the instances that hold it, and is not taken away whole
    /// (narrowinghole: before, it was ended and the narrowing refused).
    /// Technique: an instance's precise grant narrowed. Oracle: what the
    /// person asked, approximate.
    #[test]
    fn a_location_granted_only_this_time_is_made_approximate_and_kept() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        replied(
            &mut person,
            &mut once,
            maps.clone(),
            1,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        assert_eq!(
            narrowed(&project(), &mut person, &mut once, approximate(&maps)),
            Ok(Narrowed::Kept)
        );
        assert!(person.is_empty());
        assert_eq!(
            decided(&person, &once, &maps, Access::Whole),
            Outcome::Once(Access::Approximate)
        );
    }

    /// Requirement: an approximate narrowing where a denial or nothing is
    /// held is refused, and changes nothing: neither the person's table
    /// nor another's "only this time". Technique: nothing held, nothing
    /// held but another app's grant, a denial with a shadowed grant of an
    /// instance. Oracle: the tables before.
    #[test]
    fn approximate_never_grants_what_was_not_granted() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        let ungranted = narrowed(&project(), &mut person, &mut once, approximate(&maps));
        assert_eq!(ungranted, Err(Error::Ungranted(maps.clone())));
        assert_eq!(
            ungranted.unwrap_err().to_string(),
            "app:org.gnome.Maps location is granted nothing, and a grant is given by the \
             person's answer to the prompt alone"
        );
        assert_eq!(person.answer(&lasting(&maps)), None);
        let other = key("app:org.example.Chat", Resource::Location);
        once.allow(other.clone(), 1, Access::Whole);
        assert_eq!(
            narrowed(&project(), &mut person, &mut once, approximate(&maps)),
            Err(Error::Ungranted(maps.clone()))
        );
        assert_eq!(once.access(&other, 1), Some(Access::Whole));
        person.set(lasting(&maps), Answer::Denied).unwrap();
        once.allow(maps.clone(), 1, Access::Whole);
        let (person_before, once_before) = (person.clone(), once.clone());
        assert_eq!(
            narrowed(&project(), &mut person, &mut once, approximate(&maps)),
            Err(Error::Widening(maps.clone()))
        );
        assert_eq!((person, once), (person_before, once_before));
    }

    /// Requirement: a narrowing to approximate exists only for a resource
    /// that has an approximate form, and what can be written of one that
    /// has none holds (narrowinghole: a program allowed the shortcuts,
    /// narrowed to approximate, was refused only after its "only this
    /// time" had ended, and nothing read the refusal). Technique: the
    /// found case. Oracle: [`Resource::coarsens`].
    #[test]
    fn a_resource_without_an_approximate_form_cannot_be_narrowed_to_one() {
        let shortcuts = key("unit:recorder.service", Resource::Shortcuts);
        assert_eq!(
            Coarsenable::new(shortcuts.clone()),
            Err(Refused::Answer {
                resource: Resource::Shortcuts,
                answer: Answer::Approximate
            })
        );
        for (narrowing, verdict) in [
            (Narrowing::Ask(shortcuts.clone()), Outcome::Ask),
            (
                Narrowing::Never(shortcuts.clone()),
                Outcome::Refused(Refusal::Denied),
            ),
        ] {
            let mut person = Table::new(Origin::Person);
            let mut once = Once::new();
            person.set(lasting(&shortcuts), Answer::Allowed).unwrap();
            once.allow(shortcuts.clone(), 0, Access::Whole);
            assert_eq!(
                narrowed(&project(), &mut person, &mut once, narrowing),
                Ok(Narrowed::Kept)
            );
            assert_eq!(once.access(&shortcuts, 0), None);
            assert_eq!(decided(&person, &once, &shortcuts, Access::Whole), verdict);
        }
    }

    /// Requirement: the person's reply is kept as said; "approximate" of a
    /// resource given whole or not at all is refused with nothing kept,
    /// never kept as the whole resource. Technique: an approximate reply,
    /// always and only this time, of each resource without an approximate
    /// form. Oracle: [`Resource::coarsens`].
    #[test]
    fn an_approximate_reply_of_a_resource_without_one_is_refused_and_nothing_kept() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        for resource in Resource::ALL
            .into_iter()
            .filter(|resource| !resource.coarsens())
        {
            let object = resource
                .per_object()
                .then(|| "app:org.example.Wallet".to_owned());
            let key = Key::new(
                Subject::read("app:org.gnome.Snapshot").unwrap(),
                resource,
                object,
            )
            .unwrap();
            for reply in [
                Reply::Always(Access::Approximate),
                Reply::OnlyThisTime(Access::Approximate),
            ] {
                assert_eq!(
                    replied(&mut person, &mut once, key.clone(), 1, reply),
                    Err(Refused::Answer {
                        resource,
                        answer: Answer::Approximate
                    })
                );
            }
        }
        assert!(person.is_empty());
        assert_eq!(once.grants().count(), 0);
    }

    /// Requirement: what nothing names again keeps no answer, so it is
    /// narrowed in its "only this time" alone: made approximate by
    /// "approximate", ended by "ask" and by "never" -- at once, as decision
    /// 0274 point 6 asks of every grant taken back --, "never" saying that
    /// it means asked again ([`Narrowed::Ended`]), never "kept". Technique:
    /// each narrowing of a terminal's grant of an instance.
    /// Oracle: the coordinator's ruling of 2026-12-24 on narrowinghole.
    #[test]
    fn what_nothing_names_again_is_narrowed_in_its_only_this_time_alone() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let unremembered = key(
            "terminal:0123456789abcdef0123456789abcdef",
            Resource::Location,
        );
        once.allow(unremembered.clone(), 1, Access::Whole);
        assert_eq!(
            narrowed(
                &project(),
                &mut person,
                &mut once,
                approximate(&unremembered)
            ),
            Ok(Narrowed::Kept)
        );
        assert_eq!(once.access(&unremembered, 1), Some(Access::Approximate));
        assert_eq!(
            narrowed(
                &project(),
                &mut person,
                &mut once,
                Narrowing::Ask(unremembered.clone())
            ),
            Ok(Narrowed::Kept)
        );
        assert_eq!(once.access(&unremembered, 1), None);
        once.allow(unremembered.clone(), 1, Access::Whole);
        once.allow(unremembered.clone(), 2, Access::Approximate);
        assert_eq!(
            narrowed(
                &project(),
                &mut person,
                &mut once,
                Narrowing::Never(unremembered.clone())
            ),
            Ok(Narrowed::Ended)
        );
        assert_eq!(once.grants().count(), 0);
        assert_eq!(person.len(), 0);
        assert_eq!(
            decided(&person, &once, &unremembered, Access::Whole),
            Outcome::Ask
        );
        let transient = key("transient:run-r1.service", Resource::Microphone);
        once.allow(transient.clone(), 1, Access::Whole);
        assert_eq!(
            narrowed(
                &project(),
                &mut person,
                &mut once,
                Narrowing::Never(transient.clone())
            ),
            Ok(Narrowed::Ended)
        );
        assert_eq!(once.access(&transient, 1), None);
        assert_eq!(person.len(), 0);
    }

    /// Verifies: REQ-PERM-284. Technique: state transition of a session's
    /// answers -- only this time, while it lasts, the session's end.
    /// Oracle: the coordinator's ruling of 2026-12-28 on
    /// D-20261228-0320-3: both answers are offered everywhere, and where
    /// nothing lasting names the asker the second lasts as long as the
    /// session or tab.
    ///
    /// A session is offered both answers: "only this time" holds for its
    /// instance, the second for the whole session until it ends, and
    /// neither is written in the person's table.
    #[test]
    fn a_session_is_granted_while_it_lasts_and_never_for_good() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let unremembered = key("session:c4", Resource::Microphone);
        replied(
            &mut person,
            &mut once,
            unremembered.clone(),
            1,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        assert_eq!(
            decided(&person, &once, &unremembered, Access::Whole),
            Outcome::Once(Access::Whole)
        );
        let project = project();
        let tables = Tables::new(&project, &person, &once, &NONE).unwrap();
        assert_eq!(
            decide(tables, &unremembered, 2, Access::Whole),
            Outcome::Ask
        );
        assert_eq!(
            replied(
                &mut person,
                &mut once,
                unremembered.clone(),
                2,
                Reply::Always(Access::Whole)
            ),
            Ok(())
        );
        assert_eq!(person.len(), 0);
        for instance in [2, 3] {
            let tables = Tables::new(&project, &person, &once, &NONE).unwrap();
            assert_eq!(
                decide(tables, &unremembered, instance, Access::Whole),
                Outcome::Allowed(Access::Whole, Granter::Held)
            );
        }
        assert_eq!(once.ended(unremembered.subject()), 2);
        let tables = Tables::new(&project, &person, &once, &NONE).unwrap();
        assert_eq!(
            decide(tables, &unremembered, 3, Access::Whole),
            Outcome::Ask
        );
    }

    /// The unit `id` as its manager describes it: the image's where
    /// `installed`, else made at a call.
    fn unit(id: &str, installed: bool) -> atomos_systemd_client::unit::Unit {
        atomos_systemd_client::unit::Unit {
            id: id.to_owned(),
            load_state: atomos_systemd_client::unit::LoadState::Loaded,
            active_state: atomos_systemd_client::unit::ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: !installed,
            fragment: if installed {
                format!("/usr/lib/systemd/user/{id}")
            } else {
                String::new()
            },
            drop_ins: Vec::new(),
        }
    }

    /// Verifies: R22.35. Technique: breaker. Oracle: specification --
    /// decision 0274 as the review of decision 0227's amendment rules it: a
    /// remembered grant holds only for an app's unit as the image installed
    /// it; the scope a person makes with `systemd-run --user --scope
    /// --slice=app.slice --unit=app-org.example.Maps-1` is asked for itself,
    /// granted this time or while it lasts, never given what the person
    /// granted Maps for good, nor what the project declared of an app.
    #[test]
    fn a_transient_unit_named_as_an_app_is_asked_for_itself() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = Subject::app(&unit("app-org.example.Maps.service", true)).unwrap();
        assert_eq!(maps, Subject::read("app:org.example.Maps").unwrap());
        let granted = Key::new(maps, Resource::Location, None).unwrap();
        replied(
            &mut person,
            &mut once,
            granted.clone(),
            1,
            Reply::Always(Access::Whole),
        )
        .unwrap();
        assert_eq!(
            decided(&person, &once, &granted, Access::Whole),
            Outcome::Allowed(Access::Whole, Granter::Person)
        );
        let scope = Subject::app(&unit("app-org.example.Maps-1.scope", false)).unwrap();
        assert_eq!(scope.to_string(), "app:org.example.Maps");
        assert!(!scope.remembered());
        let asking = Key::new(scope, Resource::Location, None).unwrap();
        assert_eq!(
            decided(&person, &once, &asking, Access::Whole),
            Outcome::Ask
        );
        replied(
            &mut person,
            &mut once,
            asking.clone(),
            2,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        let project = project();
        let tables = Tables::new(&project, &person, &once, &NONE).unwrap();
        assert_eq!(
            decide(tables, &asking, 2, Access::Whole),
            Outcome::Once(Access::Whole)
        );
        assert_eq!(decide(tables, &asking, 3, Access::Whole), Outcome::Ask);
        // The scope's second answer lasts while the scope does, and is
        // never the app's: the person's table keeps the app's one grant.
        assert_eq!(
            replied(
                &mut person,
                &mut once,
                asking.clone(),
                2,
                Reply::Always(Access::Approximate)
            ),
            Ok(())
        );
        assert_eq!(person.len(), 1);
        let tables = Tables::new(&project, &person, &once, &NONE).unwrap();
        assert_eq!(
            decide(tables, &asking, 3, Access::Whole),
            Outcome::Allowed(Access::Approximate, Granter::Held)
        );
        assert_eq!(
            decide(tables, &granted, 3, Access::Whole),
            Outcome::Allowed(Access::Whole, Granter::Person)
        );
        // What the project declares of an app on a machine without a
        // person is not a scope's of its name either.
        let kiosk = Subject::app(&unit("app-org.example.Kiosk-1.scope", false)).unwrap();
        let kiosk = Key::new(kiosk, Resource::Location, None).unwrap();
        assert_eq!(declared(&person, &kiosk, Access::Whole), Outcome::Ask);
        let installed = Subject::app(&unit("app-org.example.Kiosk.service", true)).unwrap();
        let installed = Key::new(installed, Resource::Location, None).unwrap();
        assert_eq!(
            declared(&person, &installed, Access::Whole),
            Outcome::Allowed(Access::Approximate, Granter::Project)
        );
    }

    /// The proof that the person is present: every clause of
    /// `atomos_access::presence` met, the requester's window in front.
    fn present() -> atomos_access::presence::Present {
        use atomos_access::presence::{
            Channel, Facts, Focus, Requester, Screen, Session, presence,
        };
        presence(&Facts {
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
        .unwrap()
    }

    /// Verifies: REQ-PERM-283. Technique: breaker -- the same table read for each machine. Oracle:
    /// his words.
    ///
    /// The fixture of a machine without a person -- an app and a service granted the location and
    /// the camera by the project -- is a build error on a machine with persons, saying why (the
    /// owner, 2026-12-22 ~22:31, D-20261222-2231: a project never sets or presupposes a person's
    /// privacy).
    #[test]
    fn the_table_declared_for_a_machine_without_a_person_is_refused_on_one_with_persons() {
        assert_eq!(unattended().len(), 3);
        let refused = Table::read(UNATTENDED.as_bytes(), Origin::Project(Machine::WithPersons));
        assert_eq!(
            refused,
            Err(crate::table::Error::Refused {
                line: 1,
                source: Refused::Privacy {
                    subject: Subject::read("app:org.example.Kiosk").unwrap(),
                    resource: Resource::Location,
                }
            })
        );
        assert_eq!(
            atomos_error::said(&refused.unwrap_err()),
            "line 1: app:org.example.Kiosk location is the person's privacy, which the person \
             at the machine alone allows: no project grants or denies it on a machine with persons"
        );
    }

    /// Verifies: REQ-PERM-283. Technique: partition over who uses the machine -- persons who log
    /// in; a kiosk without login, its app; no login at all, a service that declares a camera; the
    /// last two are a machine without a person --, every resource and both origins, for an app and
    /// a service, one grant each, read and decided. Oracle: his words -- the grant is the granter's
    /// where the granter may give it; else the table refuses it, and the app is asked, the service
    /// refused.
    ///
    /// Who uses the machine says who grants what (the owner, 2026-12-22, ~22:29 and ~22:31;
    /// decision 0274 as amended 2026-12-28): on a machine without a person the project grants its
    /// apps and services anything; on one with persons it grants a service what is no sensor and
    /// nothing else, and the person at it alone grants an app; a person grants no service.
    #[test]
    fn who_uses_the_machine_says_who_grants_what() {
        let empty_project = |machine| Table::new(Origin::Project(machine));
        let empty_person = Table::new(Origin::Person);
        let once = Once::new();
        for machine in [Machine::WithPersons, Machine::WithoutPerson] {
            for resource in Resource::ALL {
                let object = match resource {
                    Resource::Secrets => Some("app:c.d"),
                    _ if resource.per_object() => Some("d1"),
                    _ => None,
                };
                let answer = if resource.coarsens() {
                    Answer::Precise
                } else {
                    Answer::Allowed
                };
                for (subject, app) in [("app:org.example.Chat", true), ("service:a.service", false)]
                {
                    let key = Key::new(
                        Subject::read(subject).unwrap(),
                        resource,
                        object.map(str::to_owned),
                    )
                    .unwrap();
                    let line = match object {
                        Some(object) => {
                            format!("{subject} {resource} {} {object}\n", answer.word())
                        }
                        None => format!("{subject} {resource} {}\n", answer.word()),
                    };
                    let unasked = if app {
                        Outcome::Ask
                    } else {
                        Outcome::Refused(Refusal::Ungranted)
                    };
                    let project_grants = match machine {
                        Machine::WithoutPerson => true,
                        Machine::WithPersons => !app && !resource.senses(),
                    };
                    let origin = Origin::Project(machine);
                    match Table::read(line.as_bytes(), origin) {
                        Ok(project) => {
                            assert!(project_grants, "{machine:?} {line}");
                            let tables = Tables::new(&project, &empty_person, &once, &NONE);
                            assert_eq!(
                                decide(tables.unwrap(), &key, 1, Access::Whole),
                                Outcome::Allowed(Access::Whole, Granter::Project),
                                "{machine:?} {line}"
                            );
                        }
                        Err(refused) => {
                            assert!(!project_grants, "{machine:?} {line}");
                            assert_eq!(
                                refused,
                                crate::table::Error::Refused {
                                    line: 1,
                                    source: Refused::Privacy {
                                        subject: key.subject().clone(),
                                        resource,
                                    }
                                },
                                "{machine:?} {line}"
                            );
                            let project = empty_project(machine);
                            let tables = Tables::new(&project, &empty_person, &once, &NONE);
                            assert_eq!(
                                decide(tables.unwrap(), &key, 1, Access::Whole),
                                unasked,
                                "{machine:?} {line}"
                            );
                        }
                    }
                    let project = empty_project(machine);
                    match Table::read(line.as_bytes(), Origin::Person) {
                        Ok(person) => {
                            assert!(app, "{line}");
                            let tables = Tables::new(&project, &person, &once, &NONE);
                            assert_eq!(
                                decide(tables.unwrap(), &key, 1, Access::Whole),
                                Outcome::Allowed(Access::Whole, Granter::Person),
                                "{line}"
                            );
                        }
                        Err(refused) => {
                            assert!(!app, "{line}");
                            assert_eq!(
                                refused,
                                crate::table::Error::Refused {
                                    line: 1,
                                    source: Refused::Subject {
                                        subject: key.subject().clone(),
                                        origin: Origin::Person,
                                    }
                                },
                                "{line}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Verifies: REQ-PERM-285. Technique: each way a key is granted, contained and not. Oracle: the
    /// decision's first step.
    ///
    /// A containment withdraws a pair whatever any table holds -- the project's grant, the
    /// person's, an instance's "only this time" -- and no question is put for it
    /// (permissionseverywhere section 8: forced refusals, never a removed grant).
    #[test]
    fn a_containment_refuses_what_every_table_grants() {
        let project = unattended();
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let doorbell = key("service:doorbell.service", Resource::Camera);
        let maps = key("app:org.gnome.Maps", Resource::Location);
        let snapshot = key("app:org.gnome.Snapshot", Resource::Camera);
        let chat = key("app:org.example.Chat", Resource::Microphone);
        person.set(lasting(&maps), Answer::Precise).unwrap();
        once.allow(snapshot.clone(), 1, Access::Whole);
        let mut containment = Containment::new();
        let before: Vec<Outcome> = [&doorbell, &maps, &snapshot, &chat]
            .into_iter()
            .map(|key| {
                let tables = Tables::new(&project, &person, &once, &containment).unwrap();
                decide(tables, key, 1, Access::Whole)
            })
            .collect();
        assert_eq!(
            before,
            [
                Outcome::Allowed(Access::Whole, Granter::Project),
                Outcome::Allowed(Access::Whole, Granter::Person),
                Outcome::Once(Access::Whole),
                Outcome::Ask,
            ]
        );
        for key in [&doorbell, &maps, &snapshot, &chat] {
            assert!(containment.withdraw(key.subject(), key.resource()));
            let tables = Tables::new(&project, &person, &once, &containment).unwrap();
            assert_eq!(
                decide(tables, key, 1, Access::Whole),
                Outcome::Refused(Refusal::Contained),
                "{key}"
            );
        }
    }

    /// Verifies: REQ-PERM-285. Technique: every outcome. Oracle: the grades' order and the record's
    /// sources.
    ///
    /// The outcomes are ordered as every asker's verdicts -- refused, asked, only this time,
    /// allowed -- and each says its source and what it gives as the access record writes them
    /// (decision 0297, `atomos_access`).
    #[test]
    fn each_outcome_has_its_grade_its_source_and_what_it_gives() {
        for (outcome, grade, source, access) in [
            (
                Outcome::Allowed(Access::Approximate, Granter::Project),
                Grade::Allow,
                Source::Project,
                Some(Access::Approximate),
            ),
            (
                Outcome::Allowed(Access::Whole, Granter::Person),
                Grade::Allow,
                Source::Person,
                Some(Access::Whole),
            ),
            (
                Outcome::Allowed(Access::Approximate, Granter::Held),
                Grade::Allow,
                Source::Temporary,
                Some(Access::Approximate),
            ),
            (
                Outcome::Once(Access::Whole),
                Grade::Once,
                Source::Temporary,
                Some(Access::Whole),
            ),
            (Outcome::Ask, Grade::Ask, Source::Default, None),
            (
                Outcome::Refused(Refusal::Contained),
                Grade::Refuse,
                Source::Project,
                None,
            ),
            (
                Outcome::Refused(Refusal::Ungranted),
                Grade::Refuse,
                Source::Default,
                None,
            ),
            (
                Outcome::Refused(Refusal::Denied),
                Grade::Refuse,
                Source::Person,
                None,
            ),
        ] {
            assert_eq!(outcome.grade(), grade, "{outcome:?}");
            assert_eq!(outcome.source(), source, "{outcome:?}");
            assert_eq!(outcome.access(), access, "{outcome:?}");
        }
    }

    /// Verifies: REQ-PERM-285. Technique: every outcome, the person present and absent. Oracle:
    /// `atomos_access::verdict`'s answers.
    ///
    /// A question is put to a person present alone, and is refused at once where nobody is, saying
    /// why; every other outcome is its verdict whatever the presence (permissionseverywhere section
    /// 6; decision 0297).
    #[test]
    fn a_verdict_asks_only_a_person_present() {
        let maps = key("app:org.gnome.Maps", Resource::Location);
        let question = || Question {
            key: maps.clone(),
            asked: Access::Approximate,
        };
        let asked = judged(Outcome::Ask, question(), Ok(present()));
        assert_eq!(asked.grade(), Grade::Ask);
        assert_eq!(asked.reason(), "the person is asked");
        let Verdicted::Ask { form, .. } = asked.answer() else {
            panic!("no question: {asked:?}");
        };
        assert_eq!(form, &question());
        let nobody = judged(
            Outcome::Ask,
            question(),
            Err(atomos_access::presence::Absence::Locked),
        );
        assert_eq!(nobody.grade(), Grade::Refuse);
        assert_eq!(
            nobody.reason(),
            "nobody is present to be asked: the screen is locked"
        );
        for (outcome, grade, reason) in [
            (
                Outcome::Allowed(Access::Whole, Granter::Project),
                Grade::Allow,
                "granted whole by the project",
            ),
            (
                Outcome::Allowed(Access::Approximate, Granter::Person),
                Grade::Allow,
                "granted approximate by the person",
            ),
            (
                Outcome::Allowed(Access::Whole, Granter::Held),
                Grade::Allow,
                "granted whole by the person while it lasts",
            ),
            (
                Outcome::Once(Access::Whole),
                Grade::Once,
                "granted whole only this time",
            ),
            (
                Outcome::Refused(Refusal::Contained),
                Grade::Refuse,
                "withdrawn on this machine by a containment",
            ),
            (
                Outcome::Refused(Refusal::Ungranted),
                Grade::Refuse,
                "the project does not grant it to the service, and nobody is asked for a service",
            ),
            (
                Outcome::Refused(Refusal::Denied),
                Grade::Refuse,
                "the person does not allow it",
            ),
        ] {
            for presence in [Ok(present()), Err(atomos_access::presence::Absence::Ssh)] {
                let given = judged(outcome, question(), presence);
                assert_eq!((given.grade(), given.reason()), (grade, reason));
            }
        }
    }

    /// Verifies: REQ-PERM-284. Technique: partition over the subjects the person is asked for.
    /// Oracle: his words, the coordinator's ruling of 2026-12-28 and [`Subject::remembered`].
    ///
    /// Every permission question offers allow once and allow always (the owner, 2026-12-28 03:20,
    /// D-20261228-0320-3), and the person's table keeps "always" for every subject whose name names
    /// it again -- an app, and a unit of the person's too --; for a transient unit, a session or a
    /// terminal's tab, which nothing names again, the second answer lasts as long as the subject
    /// and the table keeps nothing (decision 0274 as amended 2026-12-28).
    #[test]
    fn always_is_kept_for_every_subject_named_again() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        for (subject, kept) in [
            ("app:org.gnome.Snapshot", true),
            ("unit:recorder.service", true),
            ("transient:run-u7.service", false),
            ("session:c4", false),
            ("terminal:0123456789abcdef0123456789abcdef", false),
        ] {
            let camera = key(subject, Resource::Camera);
            let reply = replied(
                &mut person,
                &mut once,
                camera.clone(),
                1,
                Reply::Always(Access::Whole),
            );
            assert_eq!(reply, Ok(()), "{subject}");
            let expected = if kept {
                Outcome::Allowed(Access::Whole, Granter::Person)
            } else {
                Outcome::Allowed(Access::Whole, Granter::Held)
            };
            assert_eq!(
                decided(&person, &once, &camera, Access::Whole),
                expected,
                "{subject}"
            );
        }
        assert_eq!(person.len(), 2);
        assert_eq!(once.holds().count(), 3);
    }
}
