// SPDX-License-Identifier: Apache-2.0

//! Whether a subject may have a resource: the one decision every mediator
//! asks, and none makes itself (decision 0274, point 5).
//!
//! In this order, the first that answers deciding:
//!
//! 1. **The project's grant**, told by identity: granted, with no prompt.
//!    On a machine with a declared person it is a service's alone, and
//!    never a sensor: the person at the machine alone allows an app
//!    anything and anybody a sensor (the owner, 2026-12-22, ~22:29), which
//!    the project's table cannot hold ([`crate::table::Machine`]). On a
//!    machine without a declared person it is what the project declares of
//!    its apps and services. The
//!    person's word does not undo it; the privacy page shows it as the
//!    project's.
//! 2. **A service of the image** the project did not grant: denied. A
//!    system service has no person to ask.
//! 3. **The person's answer**, for an app, a unit or a program: granted as
//!    answered, or denied, and not asked again.
//!
//! Neither table answers for a subject that is not remembered
//! ([`crate::subject::Subject::remembered`]): an app told by a unit the
//! image did not install -- a transient scope a person named as the app --
//! has neither the project's grant of the app nor the person's, and is
//! asked "only this time".
//! 4. **"Only this time"**, for the instance that asks.
//! 5. Otherwise the person is **asked**.
//!
//! What is granted is never more than what was asked: an approximate
//! request of a precise grant is given approximate; a resource that does
//! not coarsen is given whole or not at all. A unit or a program of the
//! person's is never granted by the project
//! ([`crate::subject::Subject::consent_only`]), which the project's table
//! cannot hold anyway.
//!
//! The person's reply to the prompt ([`Reply`]) is kept by [`replied`]:
//! "always" and "never" in the person's table, "only this time" for the
//! instance alone. A grant is taken back by [`narrowed`] -- to being asked
//! again, to never, or a precise location to an approximate one --, which
//! anybody of the person's may ask, since it grants nothing; a denial is
//! lifted, and an approximate location made precise, only by the person's
//! answer to the prompt. An approximate grant is never widened by a precise
//! request: the subject is given the approximate position, and not asked.

use crate::once::Once;
use crate::resource::Access;
use crate::table::{Answer, Key, Origin, Refused, Table};

/// What is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Given, this much, by this.
    Granted(Access, Source),
    /// Refused, and the person is not asked.
    Denied,
    /// The person is to be asked.
    Ask,
}

/// What granted it: what the privacy page and the journal say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The project, in the signed image.
    Project,
    /// The person, for as long as the person's table holds it.
    Person,
    /// The person, for this instance alone.
    Once,
}

/// The person's reply to the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Granted this much, and remembered.
    Always(Access),
    /// Granted this much, while this instance runs.
    OnlyThisTime(Access),
    /// Refused, and remembered.
    Never,
}

/// How the person narrows a grant: back to being asked, or never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Narrowing {
    /// Asked again at the next use.
    Ask,
    /// The location coarsened: a precise grant made approximate.
    Approximate,
    /// Refused, and not asked again.
    Never,
}

/// The tables a decision reads, each of its origin.
#[derive(Debug, Clone, Copy)]
pub struct Tables<'a> {
    project: &'a Table,
    person: &'a Table,
    once: &'a Once,
}

/// A table handed where one of the other origin belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Misplaced {
    /// A table not the project's, where the project's belongs.
    #[error("{0} was handed where the project's table belongs")]
    Project(Origin),
    /// A table not a person's, where a person's belongs.
    #[error("{0} was handed where a person's table belongs")]
    Person(Origin),
}

/// A change the person's table does not take.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The table refuses the answer.
    #[error("the person's table does not take it")]
    Refused(#[source] Refused),
    /// A denial taken back, which widens it.
    #[error("{0} is denied, and a denial is lifted by the person's answer to the prompt alone")]
    Widening(Key),
}

impl<'a> Tables<'a> {
    /// The project's table, from the signed image; the person's whose
    /// session asks; and "only this time", the service's memory.
    ///
    /// # Errors
    ///
    /// [`Misplaced`] for a table of the other origin in either place.
    pub fn new(project: &'a Table, person: &'a Table, once: &'a Once) -> Result<Self, Misplaced> {
        if !matches!(project.origin(), Origin::Project(_)) {
            return Err(Misplaced::Project(project.origin()));
        }
        if person.origin() != Origin::Person {
            return Err(Misplaced::Person(person.origin()));
        }
        Ok(Self {
            project,
            person,
            once,
        })
    }
}

/// Whether instance `instance` of `key`'s subject may have `asked` of
/// `key`'s resource.
#[must_use]
pub fn decide(tables: Tables<'_>, key: &Key, instance: u64, asked: Access) -> Verdict {
    let asked = key.resource().given(asked);
    let given = |answer: Answer, source| {
        answer.access().map_or(Verdict::Denied, |access| {
            Verdict::Granted(access.min(asked), source)
        })
    };
    let remembered = key.subject().remembered();
    if remembered
        && !key.subject().consent_only()
        && let Some(answer) = tables.project.answer(key)
    {
        return given(answer, Source::Project);
    }
    if !key.subject().asks_the_person() {
        return Verdict::Denied;
    }
    if remembered && let Some(answer) = tables.person.answer(key) {
        return given(answer, Source::Person);
    }
    match tables.once.access(key, instance) {
        Some(access) => Verdict::Granted(access.min(asked), Source::Once),
        None => Verdict::Ask,
    }
}

/// Keeps the person's `reply` to the prompt for instance `instance` of
/// `key`'s subject: "always" and "never" in `person`, "only this time" in
/// `once`.
///
/// # Errors
///
/// [`Refused`] for a subject the person grants nothing -- a service --,
/// which is never asked.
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
    match reply {
        Reply::Always(access) => {
            let answer = Answer::giving(key.resource(), access);
            person.set(key, answer)
        }
        Reply::OnlyThisTime(access) => {
            once.allow(key, instance, access);
            Ok(())
        }
        Reply::Never => person.set(key, Answer::Denied),
    }
}

/// Ends every "only this time" of `key` at once, and narrows what the
/// person granted it to `to` -- the person took it back in Settings, or in
/// the quick settings. A subject nothing names again -- a unit whose name
/// systemd made up, an unlinked program -- keeps no answer: its "only this
/// time" ends, which is all there is to take back.
///
/// # Errors
///
/// [`Error::Widening`] for a denial taken back to being asked, and for an
/// approximate location asked for where nothing was granted, which only the
/// person's answer to the prompt does; [`Error::Refused`] for a subject the
/// person's table does not take, and an approximate grant of a resource
/// that does not coarsen.
pub fn narrowed(person: &mut Table, once: &mut Once, key: Key, to: Narrowing) -> Result<(), Error> {
    once.revoke(&key);
    if !key.subject().remembered() {
        return Ok(());
    }
    let held = person.answer(&key);
    match to {
        Narrowing::Ask if held == Some(Answer::Denied) => Err(Error::Widening(key)),
        Narrowing::Ask => {
            person.remove(&key);
            Ok(())
        }
        Narrowing::Approximate if !Answer::Approximate.fits(key.resource()) => {
            Err(Error::Refused(Refused::Answer {
                resource: key.resource(),
                answer: Answer::Approximate,
            }))
        }
        Narrowing::Approximate => match held {
            Some(Answer::Precise) => person.set(key, Answer::Approximate).map_err(Error::Refused),
            Some(Answer::Approximate | Answer::Denied) => Ok(()),
            Some(Answer::Allowed) | None => Err(Error::Widening(key)),
        },
        Narrowing::Never => person.set(key, Answer::Denied).map_err(Error::Refused),
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::{
        Error, Misplaced, Narrowing, Reply, Source, Tables, Verdict, decide, narrowed, replied,
    };
    use crate::once::Once;
    use crate::resource::{Access, Resource};
    use crate::subject::Subject;
    use crate::table::{Answer, Key, Machine, Origin, Refused, Table};

    fn key(subject: &str, resource: Resource) -> Key {
        Key::new(Subject::from_str(subject).unwrap(), resource, None).unwrap()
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

    fn decided(person: &Table, once: &Once, key: &Key, asked: Access) -> Verdict {
        decide(
            Tables::new(&project(), person, once).unwrap(),
            key,
            1,
            asked,
        )
    }

    /// `key`'s verdict on a machine without a person.
    fn declared(person: &Table, key: &Key, asked: Access) -> Verdict {
        let project = unattended();
        let once = Once::new();
        decide(Tables::new(&project, person, &once).unwrap(), key, 1, asked)
    }

    #[test]
    fn a_service_the_project_grants_has_it_without_a_prompt() {
        let person = Table::new(Origin::Person);
        let alarms = key("service:atomos-alarms.service", Resource::Notifications);
        assert_eq!(
            decided(&person, &Once::new(), &alarms, Access::Whole),
            Verdict::Granted(Access::Whole, Source::Project)
        );
        let doorbell = key("service:doorbell.service", Resource::Camera);
        assert_eq!(
            declared(&person, &doorbell, Access::Whole),
            Verdict::Granted(Access::Whole, Source::Project)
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
                Verdict::Denied
            );
            let app = key("app:org.example.Conference", resource);
            assert_eq!(
                decided(&person, &Once::new(), &app, Access::Whole),
                Verdict::Ask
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
                Verdict::Denied
            );
        }
    }

    #[test]
    fn the_project_s_grant_holds_whatever_the_person_said() {
        let mut person = Table::new(Origin::Person);
        let kiosk = key("app:org.example.Kiosk", Resource::Location);
        person.set(kiosk.clone(), Answer::Denied).unwrap();
        assert_eq!(
            declared(&person, &kiosk, Access::Whole),
            Verdict::Granted(Access::Approximate, Source::Project)
        );
    }

    #[test]
    fn nothing_is_granted_beyond_what_was_asked() {
        let person = Table::new(Origin::Person);
        let doorbell = key("service:doorbell.service", Resource::Location);
        assert_eq!(
            declared(&person, &doorbell, Access::Approximate),
            Verdict::Granted(Access::Approximate, Source::Project)
        );
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        once.allow(maps.clone(), 1, Access::Whole);
        assert_eq!(
            decided(&person, &once, &maps, Access::Approximate),
            Verdict::Granted(Access::Approximate, Source::Once)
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
            Verdict::Ask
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
        assert_eq!(person.answer(&maps), Some(Answer::Approximate));
        assert_eq!(
            decided(&person, &once, &maps, Access::Whole),
            Verdict::Granted(Access::Approximate, Source::Person)
        );
        let camera = key("app:org.gnome.Maps", Resource::Camera);
        replied(&mut person, &mut once, camera.clone(), 1, Reply::Never).unwrap();
        assert_eq!(
            decided(&person, &once, &camera, Access::Whole),
            Verdict::Denied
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
        assert_eq!(person.answer(&microphone), Some(Answer::Allowed));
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
        let tables = Tables::new(&project, &person, &once).unwrap();
        assert_eq!(
            decide(tables, &camera, 1, Access::Whole),
            Verdict::Granted(Access::Whole, Source::Once)
        );
        assert_eq!(decide(tables, &camera, 2, Access::Whole), Verdict::Ask);
    }

    #[test]
    fn a_unit_or_a_program_of_the_person_s_is_asked_like_an_app() {
        let person = Table::new(Origin::Person);
        for subject in ["unit:backup.service", "program:/usr/bin/ffmpeg"] {
            assert_eq!(
                decided(
                    &person,
                    &Once::new(),
                    &key(subject, Resource::Microphone),
                    Access::Whole
                ),
                Verdict::Ask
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
            Tables::new(&person, &person, &once).unwrap_err(),
            Misplaced::Project(Origin::Person)
        );
        assert_eq!(
            Tables::new(&person, &person, &once)
                .unwrap_err()
                .to_string(),
            "a person's table was handed where the project's table belongs"
        );
        let error = Tables::new(&project, &project, &once).unwrap_err();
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
        person.set(camera.clone(), Answer::Allowed).unwrap();
        assert_eq!(
            decided(&person, &Once::new(), &camera, Access::Approximate),
            Verdict::Granted(Access::Whole, Source::Person)
        );
    }

    #[test]
    fn a_grant_taken_back_is_asked_again_and_ends_only_this_time() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        person.set(maps.clone(), Answer::Precise).unwrap();
        once.allow(maps.clone(), 3, Access::Whole);
        narrowed(&mut person, &mut once, maps.clone(), Narrowing::Ask).unwrap();
        assert_eq!(person.answer(&maps), None);
        assert_eq!(once.access(&maps, 3), None);
        narrowed(&mut person, &mut once, maps.clone(), Narrowing::Never).unwrap();
        assert_eq!(person.answer(&maps), Some(Answer::Denied));
    }

    #[test]
    fn a_denial_is_lifted_only_through_the_prompt() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        person.set(maps.clone(), Answer::Denied).unwrap();
        let error = narrowed(&mut person, &mut once, maps.clone(), Narrowing::Ask).unwrap_err();
        assert_eq!(error, Error::Widening(maps.clone()));
        assert_eq!(person.answer(&maps), Some(Answer::Denied));
        replied(
            &mut person,
            &mut once,
            maps.clone(),
            1,
            Reply::Always(Access::Approximate),
        )
        .unwrap();
        assert_eq!(person.answer(&maps), Some(Answer::Approximate));
    }

    #[test]
    fn a_service_is_never_narrowed_by_the_person() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let forecasts = key("service:atomos-forecasts.service", Resource::Location);
        let error = narrowed(&mut person, &mut once, forecasts, Narrowing::Never).unwrap_err();
        assert_eq!(
            atomos_error::said(&error),
            "the person's table does not take it: service:atomos-forecasts.service is granted \
             nothing in a person's table"
        );
    }

    #[test]
    fn a_transient_unit_is_granted_only_this_time() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let run = key("transient:backup.service", Resource::Microphone);
        assert!(
            replied(
                &mut person,
                &mut once,
                run.clone(),
                1,
                Reply::Always(Access::Whole)
            )
            .is_err()
        );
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
        person.set(maps.clone(), Answer::Precise).unwrap();
        narrowed(&mut person, &mut once, maps.clone(), Narrowing::Approximate).unwrap();
        assert_eq!(person.answer(&maps), Some(Answer::Approximate));
        narrowed(&mut person, &mut once, maps.clone(), Narrowing::Approximate).unwrap();
        assert_eq!(person.answer(&maps), Some(Answer::Approximate));
        assert_eq!(
            decided(&person, &once, &maps, Access::Whole),
            Verdict::Granted(Access::Approximate, Source::Person)
        );
    }

    #[test]
    fn approximate_never_grants_what_was_not_granted() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = key("app:org.gnome.Maps", Resource::Location);
        assert_eq!(
            narrowed(&mut person, &mut once, maps.clone(), Narrowing::Approximate),
            Err(Error::Widening(maps.clone()))
        );
        assert_eq!(person.answer(&maps), None);
        person.set(maps.clone(), Answer::Denied).unwrap();
        narrowed(&mut person, &mut once, maps.clone(), Narrowing::Approximate).unwrap();
        assert_eq!(person.answer(&maps), Some(Answer::Denied));
        let camera = key("app:org.gnome.Snapshot", Resource::Camera);
        person.set(camera.clone(), Answer::Allowed).unwrap();
        assert_eq!(
            narrowed(
                &mut person,
                &mut once,
                camera.clone(),
                Narrowing::Approximate
            ),
            Err(Error::Refused(Refused::Answer {
                resource: Resource::Camera,
                answer: Answer::Approximate
            }))
        );
        assert_eq!(person.answer(&camera), Some(Answer::Allowed));
    }

    #[test]
    fn taking_back_what_nothing_names_again_succeeds_once_its_grant_ends() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let unlinked = Key::new(
            Subject::executable(b"/usr/bin/rec (deleted)").unwrap(),
            Resource::Microphone,
            None,
        )
        .unwrap();
        for to in [Narrowing::Never, Narrowing::Ask, Narrowing::Approximate] {
            once.allow(unlinked.clone(), 1, Access::Whole);
            assert_eq!(
                narrowed(&mut person, &mut once, unlinked.clone(), to),
                Ok(())
            );
            assert_eq!(once.access(&unlinked, 1), None);
        }
        assert_eq!(person.len(), 0);
    }

    #[test]
    fn a_deleted_executable_is_asked_each_time_and_never_granted_for_good() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let unlinked = Key::new(
            Subject::executable(b"/memfd:rec (deleted)").unwrap(),
            Resource::Microphone,
            None,
        )
        .unwrap();
        assert_eq!(
            replied(
                &mut person,
                &mut once,
                unlinked.clone(),
                1,
                Reply::Always(Access::Whole)
            ),
            Err(Refused::Unremembered(unlinked.subject().clone()))
        );
        replied(
            &mut person,
            &mut once,
            unlinked.clone(),
            1,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        assert_eq!(person.len(), 0);
        assert_eq!(
            decided(&person, &once, &unlinked, Access::Whole),
            Verdict::Granted(Access::Whole, Source::Once)
        );
        let project = project();
        let tables = Tables::new(&project, &person, &once).unwrap();
        assert_eq!(decide(tables, &unlinked, 2, Access::Whole), Verdict::Ask);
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
    /// --slice=app.slice --unit=app-org.example.Maps-1` is Maps asked "only
    /// this time", never given what the person granted Maps for good, nor
    /// what the project declared of an app.
    #[test]
    fn a_transient_unit_named_as_an_app_is_asked_only_this_time() {
        let mut person = Table::new(Origin::Person);
        let mut once = Once::new();
        let maps = Subject::app(&unit("app-org.example.Maps.service", true)).unwrap();
        assert_eq!(maps, Subject::from_str("app:org.example.Maps").unwrap());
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
            Verdict::Granted(Access::Whole, Source::Person)
        );
        let scope = Subject::app(&unit("app-org.example.Maps-1.scope", false)).unwrap();
        assert_eq!(scope.to_string(), "app:org.example.Maps");
        assert!(!scope.remembered());
        let asking = Key::new(scope, Resource::Location, None).unwrap();
        assert_eq!(
            decided(&person, &once, &asking, Access::Whole),
            Verdict::Ask
        );
        assert_eq!(
            replied(
                &mut person,
                &mut once,
                asking.clone(),
                2,
                Reply::Always(Access::Whole)
            ),
            Err(Refused::Unremembered(asking.subject().clone()))
        );
        assert_eq!(person.len(), 1);
        replied(
            &mut person,
            &mut once,
            asking.clone(),
            2,
            Reply::OnlyThisTime(Access::Whole),
        )
        .unwrap();
        let project = project();
        let tables = Tables::new(&project, &person, &once).unwrap();
        assert_eq!(
            decide(tables, &asking, 2, Access::Whole),
            Verdict::Granted(Access::Whole, Source::Once)
        );
        assert_eq!(decide(tables, &asking, 3, Access::Whole), Verdict::Ask);
        // What the project declares of an app on a machine without a
        // person is not a scope's of its name either.
        let kiosk = Subject::app(&unit("app-org.example.Kiosk-1.scope", false)).unwrap();
        let kiosk = Key::new(kiosk, Resource::Location, None).unwrap();
        assert_eq!(declared(&person, &kiosk, Access::Whole), Verdict::Ask);
        let installed = Subject::app(&unit("app-org.example.Kiosk.service", true)).unwrap();
        let installed = Key::new(installed, Resource::Location, None).unwrap();
        assert_eq!(
            declared(&person, &installed, Access::Whole),
            Verdict::Granted(Access::Approximate, Source::Project)
        );
    }
}
