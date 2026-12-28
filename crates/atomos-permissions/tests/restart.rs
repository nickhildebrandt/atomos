// SPDX-License-Identifier: Apache-2.0

//! The permission service's life across a restart, through the crate's
//! public interface alone (decision 0274, points 4 to 7): the project's and
//! the person's tables read, a decision asked, the person's reply kept,
//! both tables and the history written and read again as a new start reads
//! them -- and every decision the same after, but "only this time", which
//! a restart ends.

mod common;

use atomos_permissions::containment::Containment;
use atomos_permissions::decision::{
    Granter, Narrowed, Narrowing, Outcome, Refusal, Reply, Tables, decide, narrowed, replied,
};
use atomos_permissions::history::{History, Record};
use atomos_permissions::once::Once;
use atomos_permissions::resource::{Access, Resource};
use atomos_permissions::subject::Subject;
use atomos_permissions::table::{Coarsenable, Key, Machine, Origin, Table};

/// The app `id`, told by its own unit as the image installs it.
fn app(id: &str) -> Subject {
    Subject::app(&common::the_image_s(&format!("app-{id}.service"), "user")).expect("an app")
}

/// The image's service `name`, told by its system unit.
fn service(name: &str) -> Subject {
    let installed = common::the_image_s(name, "system")
        .installed()
        .expect("as the image installed it");
    Subject::service(&installed).expect("a service")
}

/// What the build writes into the image of a machine with persons: what the
/// project grants the image's services that is no person's privacy.
const PROJECT: &str = "service:atomos-alarms.service notifications allowed\n";

/// The project's table of a machine with persons, as a start reads it.
fn project() -> Table {
    Table::read(PROJECT.as_bytes(), Origin::Project(Machine::WithPersons))
        .expect("the project's table")
}

/// The second the first run's uses begin.
const USED: u64 = 1_766_400_030;

/// The keys the first run is asked for, in the order it is asked.
fn asked() -> [Key; 5] {
    let unit = |name: &str| Subject::unit(name, false).expect("a unit");
    let terminal = |tab: &str| {
        Subject::terminal(&format!(
            "{}{tab}.service",
            atomos_peer::unit::TERMINAL_PREFIX
        ))
        .expect("a terminal")
    };
    let key = |subject, resource, object: Option<&str>| {
        Key::new(subject, resource, object.map(str::to_owned)).expect("a key")
    };
    [
        key(app("org.gnome.Maps"), Resource::Location, None),
        key(app("org.gnome.Snapshot"), Resource::Camera, None),
        key(unit("recorder.service"), Resource::Microphone, None),
        key(
            terminal("0123456789abcdef0123456789abcdef"),
            Resource::Microphone,
            None,
        ),
        key(
            app("org.example.Mail"),
            Resource::Secrets,
            Some("app:org.example.Wallet"),
        ),
    ]
}

/// The image's alarm service's key, which the project grants.
fn alarms() -> Key {
    Key::new(
        service("atomos-alarms.service"),
        Resource::Notifications,
        None,
    )
    .expect("a key")
}

/// The image's forecast service's location, which on a machine with
/// persons no project grants (the owner, 2026-12-22, ~22:29) and nobody is
/// asked for.
fn forecasts() -> Key {
    Key::new(
        service("atomos-forecasts.service"),
        Resource::Location,
        None,
    )
    .expect("a key")
}

/// `key`'s verdict for instance 1 asking for all of it.
fn decided(project: &Table, person: &Table, once: &Once, key: &Key) -> Outcome {
    let containment = Containment::new();
    let tables = Tables::new(project, person, once, &containment).expect("tables of their origins");
    decide(tables, key, 1, Access::Whole)
}

/// The first run: every key asked, the person's replies kept -- always,
/// never, always, only this time, only this time --, each use granted
/// recorded, and Maps narrowed to an approximate location in Settings.
fn first_run(project: &Table) -> (Table, Once, History) {
    let mut person = Table::read(b"", Origin::Person).expect("a person's first table");
    let mut once = Once::new();
    let mut history = History::new();
    let replies = [
        Reply::Always(Access::Whole),
        Reply::Never,
        Reply::Always(Access::Whole),
        Reply::OnlyThisTime(Access::Whole),
        Reply::OnlyThisTime(Access::Whole),
    ];
    for (key, reply) in asked().into_iter().zip(replies) {
        assert_eq!(
            decided(project, &person, &once, &key),
            Outcome::Ask,
            "{key}"
        );
        replied(&mut person, &mut once, key.clone(), 1, reply).expect("a reply kept");
        if let Some(access) = decided(project, &person, &once, &key).access() {
            history.push(Record::new(USED, key, access), USED);
        }
    }
    let [maps, ..] = asked();
    let maps = Coarsenable::new(maps).expect("the location has an approximate form");
    assert_eq!(
        narrowed(
            project,
            &mut person,
            &mut once,
            Narrowing::Approximate(maps)
        ),
        Ok(Narrowed::Kept),
        "a precise location made approximate"
    );
    (person, once, history)
}

#[test]
fn what_the_person_answered_is_decided_alike_after_a_restart() {
    let project = project();
    let (person, once, _) = first_run(&project);
    let [maps, snapshot, recorder, terminal, wallet] = asked();
    let kept = [&maps, &snapshot, &recorder, &alarms(), &forecasts()];
    let before: Vec<Outcome> = kept
        .iter()
        .map(|key| decided(&project, &person, &once, key))
        .collect();
    assert_eq!(
        before,
        [
            Outcome::Allowed(Access::Approximate, Granter::Person),
            Outcome::Refused(Refusal::Denied),
            Outcome::Allowed(Access::Whole, Granter::Person),
            Outcome::Allowed(Access::Whole, Granter::Project),
            Outcome::Refused(Refusal::Ungranted),
        ]
    );
    // The tab's second answer lasts while the tab does, held and never
    // written: a restart of the service forgets it with every instance.
    let (mut written, mut held) = (person.clone(), once.clone());
    replied(
        &mut written,
        &mut held,
        terminal.clone(),
        2,
        Reply::Always(Access::Whole),
    )
    .expect("held while the tab lasts");
    assert_eq!(
        decided(&project, &written, &held, &terminal),
        Outcome::Allowed(Access::Whole, Granter::Held)
    );
    assert_eq!(written.written(), person.written());
    let person = Table::read(person.written().as_bytes(), Origin::Person).expect("read again");
    let restarted = Once::new();
    let after: Vec<Outcome> = kept
        .iter()
        .map(|key| decided(&project, &person, &restarted, key))
        .collect();
    assert_eq!(after, before);
    for ended in [&terminal, &wallet] {
        assert_eq!(
            decided(&project, &person, &restarted, ended),
            Outcome::Ask,
            "{ended}"
        );
    }
}

#[test]
fn the_person_s_table_and_history_are_written_as_their_one_text() {
    let (person, _, history) = first_run(&project());
    assert_eq!(
        person.written(),
        "app:org.gnome.Maps location approximate\n\
         app:org.gnome.Snapshot camera denied\n\
         unit:recorder.service microphone allowed\n"
    );
    let history = History::read(history.written().as_bytes()).expect("read again");
    let uses: Vec<(u64, u32, String)> = history
        .records()
        .iter()
        .map(|record| (record.at(), record.count(), record.key().to_string()))
        .collect();
    let minute = USED - USED % 60;
    assert_eq!(
        uses,
        [
            (minute, 1, "app:org.gnome.Maps location".to_owned()),
            (minute, 1, "unit:recorder.service microphone".to_owned()),
            (
                minute,
                1,
                "terminal:0123456789abcdef0123456789abcdef microphone".to_owned()
            ),
            (
                minute,
                1,
                "app:org.example.Mail secrets of app:org.example.Wallet".to_owned()
            ),
        ]
    );
}

/// Requirement: a build that grants a sensor, or anything of an app's, on a
/// machine with persons fails, saying why (the owner, 2026-12-22, ~22:29
/// and ~22:31). Technique: the project's table as the build would write
/// it, read as a start reads it. Oracle: his words -- the person at the
/// machine alone allows them, and no project sets a person's privacy.
#[test]
fn a_build_granting_a_person_s_privacy_on_a_machine_with_persons_is_refused() {
    let attended = Origin::Project(Machine::WithPersons);
    for (written, said) in [
        (
            "app:org.gnome.Weather location approximate\n",
            "line 1: app:org.gnome.Weather location is the person's privacy",
        ),
        (
            "service:atomos-forecasts.service location precise\n",
            "line 1: service:atomos-forecasts.service location is the person's privacy",
        ),
    ] {
        let error = Table::read(written.as_bytes(), attended).expect_err(written);
        let whole = atomos_error::said(&error);
        assert!(whole.starts_with(said), "{whole}");
        let unattended = Origin::Project(Machine::WithoutPerson);
        assert!(
            Table::read(written.as_bytes(), unattended).is_ok(),
            "{written}"
        );
    }
}
