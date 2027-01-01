// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's search as it answers before its index is walked, on the
//! display's session bus: every folder not held, so that Files walks each
//! folder it searches, beneath the home too (roadmap M22.54); a folder
//! named [`UNASKED`] refused, as a service that cannot be asked, so that
//! Files says it searched nothing (clarity round 57); and one named
//! [`INDEXED`] held, nothing found in it, so that Files says what such an
//! answer leaves unnamed (roadmap M22.834). The service
//! itself is `atomos-search`'s, a program no test of Files may link (§5d
//! rule 4); its answers to Files are held equal to the walk's by its own
//! tests (`atomos-search`'s `tests/files.rs`), and Files' reading of a held
//! answer by the unit tests of its model's `engine` and by
//! `atomos-search`'s own tests, which serve the service behind it.

use std::sync::OnceLock;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::LIMITS_EXCEEDED;
use atomos_search_interface::find::{self, Found};
use atomos_search_interface::{FIND, NAME};
use atomos_testkit::bus::SESSION_BUS;
use atomos_testkit::timeout::Timeout;

use super::said;

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// The name of a folder whose search the stand-in refuses.
pub(super) const UNASKED: &str = "unasked";

/// The name of a folder the stand-in holds, whose search finds nothing.
pub(super) const INDEXED: &str = "indexed";

/// The stand-in started, once for the tests' process: it owns the
/// service's name on the display's session bus and answers every `Find`
/// on a thread of its own, until the process ends.
pub(super) fn not_walked() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        let address = std::env::var(SESSION_BUS).unwrap_or_else(|error| panic!("{}", said(&error)));
        let mut connection = Connection::open(&address, Timeout::Start.duration())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let owned = connection
            .request_name(NAME, DO_NOT_QUEUE, Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(owned, 1, "the search's name is the stand-in's");
        std::thread::Builder::new()
            .name("atomos-search-stand-in".to_owned())
            .spawn(move || answering(&mut connection))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    });
}

/// Answers each `Find` on `connection` as an index not walked yet: not
/// held; refuses one of a folder named [`UNASKED`]; and answers one of a
/// folder named [`INDEXED`] as held, whole, with nothing found. Waits on
/// the connection alone, each wait bounded; ends where the bus is gone.
fn answering(connection: &mut Connection) {
    loop {
        match connection.receive(Timeout::Answer.duration()) {
            Ok(Some(call))
                if call.kind() == Kind::MethodCall
                    && call.member().map(AsRef::as_ref) == Some(FIND) =>
            {
                let asked = find::read(call.body().unwrap_or(&[]))
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                let answer = if asked.folder.ends_with(&format!("/{UNASKED}")) {
                    Message::error(&call, LIMITS_EXCEEDED, "refused by the stand-in")
                        .unwrap_or_else(|error| panic!("{}", said(&error)))
                } else {
                    let found = if asked.folder.ends_with(&format!("/{INDEXED}")) {
                        Found::Held {
                            found: Vec::new(),
                            complete: true,
                            closed: Vec::new(),
                        }
                    } else {
                        Found::Unheld
                    };
                    find::answer(&call, &found).unwrap_or_else(|error| panic!("{}", said(&error)))
                };
                if connection
                    .send(&answer, Timeout::Answer.duration())
                    .is_err()
                {
                    return;
                }
            }
            Ok(_) => {}
            Err(_) => return,
        }
    }
}
