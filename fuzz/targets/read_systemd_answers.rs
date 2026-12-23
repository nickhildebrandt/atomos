// SPDX-License-Identifier: Apache-2.0

//! systemd's manager's answers and signals as atomos-systemd-client reads
//! them (§7: every parser boundary): what a manager -- or whatever holds
//! its name on a person's bus -- sends a caller. The first byte chooses the
//! reading: an answer of one of the client's methods, a job's end, a
//! service's main process's end, or a unit's object path; the rest is the
//! message, or the path. Anything is read or refused, never a panic; a
//! unit's object read names its unit, which named again is the same.

use std::os::fd::OwnedFd;

use atomos_dbus::message::Message;
use atomos_systemd_client::manager::{self, JobRemoved, Mode};
use atomos_systemd_client::service::{self, MainEnded};
use atomos_systemd_client::unit::{self, UnitPath};
use atomos_systemd_client::{Answer, timer};

/// The sender the signals are believed from.
const MANAGER: &str = ":1.1";

/// How the answer `call` asks for reads `message`: read, or refused.
fn answered<A>(
    call: Result<atomos_systemd_client::Call<A>, atomos_systemd_client::Error>,
    message: &Message,
) {
    let (_, reading): (Message, Answer<A>) = call.expect("a call of fixed names").into_parts();
    let _ = reading.read(message);
}

/// A descriptor to hand `GetUnitByPIDFD`: never read, only carried.
fn descriptor() -> OwnedFd {
    std::fs::File::open("/dev/null")
        .expect("/dev/null opens")
        .into()
}

/// One run: the first byte the reading, the rest its input.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    if choice % 16 == 15 {
        let Ok(text) = std::str::from_utf8(rest) else {
            return;
        };
        if let Some(name) = UnitPath::read(text).and_then(|path| path.name()) {
            assert_eq!(
                UnitPath::of(&name).name().as_deref(),
                Some(name.as_str()),
                "a unit's object names its unit"
            );
        }
        return;
    }
    let Ok(message) = Message::read(rest) else {
        return;
    };
    let path = UnitPath::of("a.service");
    match choice % 16 {
        0 => answered(manager::unit("a.service"), &message),
        1 => answered(manager::unit_of_process(descriptor()), &message),
        2 => answered(manager::start_unit("a.service", Mode::Replace), &message),
        3 => answered(manager::freeze_unit("a.service"), &message),
        4 => answered(manager::units_by_patterns(&[], &["a*"]), &message),
        5 => answered(manager::owner(), &message),
        6 => answered(manager::virtualisation(), &message),
        7 => answered(unit::described(&path), &message),
        8 => answered(unit::ACTIVE_STATE.of(&path), &message),
        9 => answered(service::MAIN_PID.of(&path), &message),
        10 => answered(service::EXEC_MAIN_CODE.of(&path), &message),
        11 => answered(timer::NEXT_ELAPSE_REALTIME.of(&path), &message),
        12 => {
            let _ = JobRemoved::read(&message, MANAGER);
        }
        13 => {
            let _ = MainEnded::read(&message, MANAGER);
        }
        _ => answered(manager::stop_unit("a.service", Mode::Replace), &message),
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_systemd_answers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
