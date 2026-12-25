// SPDX-License-Identifier: Apache-2.0

//! `atomos-reflect`: the reflector of multicast DNS and SSDP (decision
//! 0284), one instance for each, `atomos-reflect@mdns.service` and
//! `atomos-reflect@ssdp.service`. Its arguments: the protocol, `mdns` or
//! `ssdp`, and the table's path, which its unit names
//! (`/usr/lib/atomos/reflect/table.json`).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use atomos_error::said;
use atomos_event_loop::Signals;
use atomos_journal::Priority;
use atomos_journal::message::reflect::{REFLECTOR_NOT_STARTED, REFLECTOR_WORDS_REFUSED};
use atomos_journal::notify::Systemd;
use atomos_reflect::serving::{Protocol, Reflecting, Settings, on_one_line};
use atomos_reflect::table;
use atomos_syscall_process::process::Signal;

fn main() -> ExitCode {
    // Which atomos made it (decision 0068), or what it reflects.
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    let journal = &mut atomos_journal::Process;
    let (Some(protocol), Some(path)) = (
        words.first().and_then(|word| Protocol::named(word)),
        words.get(1).filter(|_| words.len() == 2),
    ) else {
        atomos_journal::say(
            Priority::Error,
            &REFLECTOR_WORDS_REFUSED,
            on_one_line(format_args!(
                "it takes two arguments, mdns or ssdp and the table's path, or --version, and \
                 was given: {}",
                words.join(" ")
            )),
        );
        return ExitCode::from(2);
    };
    // The signals are blocked first, before anything could miss one.
    let started = Signals::new(&[Signal::TERM, Signal::INT])
        .map_err(failed("the signals could not be waited for"))
        .and_then(|signals| {
            std::fs::read(path)
                .map_err(failed("the table cannot be read"))
                .and_then(|bytes| table::read(&bytes).map_err(failed("the table is refused")))
                .map(|table| (signals, table))
        })
        .and_then(|(signals, table)| {
            Reflecting::open(Settings::of(protocol), table, journal)
                .map_err(failed("a network's socket could not be opened"))
                .map(|reflecting| (signals, reflecting))
        });
    match started {
        Ok((signals, reflecting)) => {
            ExitCode::from(reflecting.serve(signals, &mut Systemd::of_the_process(), journal))
        }
        Err(text) => {
            atomos_journal::say(Priority::Error, &REFLECTOR_NOT_STARTED, on_one_line(text));
            ExitCode::FAILURE
        }
    }
}

/// What a failure of `what` is said as: `what`, and the error whole.
fn failed<E: std::error::Error>(what: &'static str) -> impl FnOnce(E) -> String {
    move |error| format!("{what}: {}", said(&error))
}
