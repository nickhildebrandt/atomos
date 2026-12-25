// SPDX-License-Identifier: GPL-3.0-or-later

//! The options of a Console shell's `Open`, as the host's service reads
//! them (`atomos_console_host::shell::Request`; §7: every parser
//! boundary): a call any program of the person's may send the service on
//! the session bus, read before the service asks who sent it. Any bytes
//! are read as a message and its first value as the options: read or
//! refused, never a panic; a request read keeps the interface's bounds --
//! a directory that is an absolute path, a command of no more than
//! `MAX_ARGUMENTS` arguments -- and its options written again read as the
//! same request.
//!
//! Checksums: none.

use atomos_console_host::shell::{MAX_ARGUMENTS, Request};
use atomos_console_model::interface;
use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

/// One run: the bytes as a call, its first value as the options.
fn exercise(data: &[u8]) {
    let Ok(message) = Message::read(data) else {
        return;
    };
    let Ok(body) = message.body() else {
        return;
    };
    let Ok(request) = Request::read(body.first()) else {
        return;
    };
    if let Some(directory) = &request.directory {
        assert!(directory.is_absolute(), "{directory:?}");
    }
    assert!(request.command.len() <= MAX_ARGUMENTS);
    let written = options(&request);
    assert_eq!(Request::read(Some(&written)), Ok(request));
}

/// The options that ask for `request`, `a{sv}`.
fn options(request: &Request) -> Value {
    let variant = |value: Value| Value::Variant(Box::new(value));
    let mut entries = Vec::new();
    if let Some(directory) = &request.directory {
        let directory = directory.to_str().expect("a directory read from a string");
        entries.push((interface::DIRECTORY.into(), variant(directory.into())));
    }
    if !request.command.is_empty() {
        let arguments = request
            .command
            .iter()
            .map(|argument| argument.as_str().into())
            .collect();
        let command = Array::new(Type::String, arguments).expect("as");
        entries.push((interface::COMMAND.into(), variant(Value::Array(command))));
    }
    if let Some(version) = request.terminal_version {
        entries.push((interface::TERMINAL_VERSION.into(), variant(version.into())));
    }
    entries.push((
        interface::FLOW_CONTROL.into(),
        variant(request.flow_control.into()),
    ));
    Value::Array(Array::dictionary(Type::String, Type::Variant, entries).expect("a{sv}"))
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
        eprintln!("read_console_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
