// SPDX-License-Identifier: Apache-2.0

//! The permission service's life across a restart, through the crate's
//! public interface alone (decision 0274, points 4 to 7): the project's and
//! the person's tables read, a decision asked, the person's reply kept,
//! both tables and the history written and read again as a new start reads
//! them -- and every decision the same after, but "only this time", which
//! a restart ends.

use atomos_permissions::decision::{
    Narrowing, Reply, Source, Tables, Verdict, decide, narrowed, replied,
};
use atomos_permissions::history::{History, Record};
use atomos_permissions::once::Once;
use atomos_permissions::resource::{Access, Resource};
use atomos_permissions::subject::Subject;
use atomos_permissions::table::{Key, Origin, Table};

/// What the build writes into the image.
const PROJECT: &str = "app:org.gnome.Weather location approximate\n\
                       service:atomos-forecasts.service location precise\n";

/// The second the first run's uses begin.
const USED: u64 = 1_766_400_030;

/// The keys the first run is asked for, in the order it is asked.
fn asked() -> [Key; 5] {
    let program = |path: &[u8]| Subject::executable(path).expect("a program");
    let app = |id: &str| format!("app:{id}").parse::<Subject>().expect("an app");
    let key = |subject, resource, object: Option<&str>| {
        Key::new(subject, resource, object.map(str::to_owned)).expect("a key")
    };
    [
        key(app("org.gnome.Maps"), Resource::Location, None),
        key(app("org.gnome.Snapshot"), Resource::Camera, None),
        key(
            program("/home/ana/T\u{e9}l\u{e9}chargements/rec".as_bytes()),
            Resource::Microphone,
            None,
        ),
        key(program(b"/memfd:rec (deleted)"), Resource::Microphone, None),
        key(
            app("org.example.Mail"),
            Resource::Secrets,
            Some("app:org.example.Wallet"),
        ),
    ]
}

/// The image's forecast service's key.
fn forecasts() -> Key {
    let service = "service:atomos-forecasts.service"
        .parse()
        .expect("a service");
    Key::new(service, Resource::Location, None).expect("a key")
}

/// `key`'s verdict for instance 1 asking for all of it.
fn decided(project: &Table, person: &Table, once: &Once, key: &Key) -> Verdict {
    let tables = Tables::new(project, person, once).expect("tables of their origins");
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
            Verdict::Ask,
            "{key}"
        );
        replied(&mut person, &mut once, key.clone(), 1, reply).expect("a reply kept");
        if let Verdict::Granted(access, _) = decided(project, &person, &once, &key) {
            history.push(Record::new(USED, key, access), USED);
        }
    }
    let [maps, ..] = asked();
    narrowed(&mut person, &mut once, maps, Narrowing::Approximate)
        .expect("a precise location made approximate");
    (person, once, history)
}

#[test]
fn what_the_person_answered_is_decided_alike_after_a_restart() {
    let project = Table::read(PROJECT.as_bytes(), Origin::Project).expect("the project's table");
    let (person, once, _) = first_run(&project);
    let [maps, snapshot, recorder, unlinked, wallet] = asked();
    let kept = [&maps, &snapshot, &recorder, &forecasts()];
    let before: Vec<Verdict> = kept
        .iter()
        .map(|key| decided(&project, &person, &once, key))
        .collect();
    assert_eq!(
        before,
        [
            Verdict::Granted(Access::Approximate, Source::Person),
            Verdict::Denied,
            Verdict::Granted(Access::Whole, Source::Person),
            Verdict::Granted(Access::Whole, Source::Project),
        ]
    );
    let person = Table::read(person.written().as_bytes(), Origin::Person).expect("read again");
    let restarted = Once::new();
    let after: Vec<Verdict> = kept
        .iter()
        .map(|key| decided(&project, &person, &restarted, key))
        .collect();
    assert_eq!(after, before);
    for ended in [&unlinked, &wallet] {
        assert_eq!(
            decided(&project, &person, &restarted, ended),
            Verdict::Ask,
            "{ended}"
        );
    }
}

#[test]
fn the_person_s_table_and_history_are_written_as_their_one_text() {
    let project = Table::read(PROJECT.as_bytes(), Origin::Project).expect("the project's table");
    let (person, _, history) = first_run(&project);
    assert_eq!(
        person.written(),
        "app:org.gnome.Maps location approximate\n\
         app:org.gnome.Snapshot camera denied\n\
         program:/home/ana/T\\xc3\\xa9l\\xc3\\xa9chargements/rec microphone allowed\n"
    );
    let history = History::read(history.written().as_bytes()).expect("read again");
    let uses: Vec<(u64, u32, String)> = history
        .records()
        .iter()
        .map(|record| (record.at(), record.count(), record.key().to_string()))
        .collect();
    let minute = USED - USED % 60;
    let program = "program:/home/ana/T\\xc3\\xa9l\\xc3\\xa9chargements/rec microphone";
    assert_eq!(
        uses,
        [
            (minute, 1, "app:org.gnome.Maps location".to_owned()),
            (minute, 1, program.to_owned()),
            (
                minute,
                1,
                "unlinked:/memfd:rec\\x20(deleted) microphone".to_owned()
            ),
            (
                minute,
                1,
                "app:org.example.Mail secrets of app:org.example.Wallet".to_owned()
            ),
        ]
    );
}
