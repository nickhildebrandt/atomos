// SPDX-License-Identifier: Apache-2.0

//! What the test harness reads of the descriptors memcheck lists open,
//! its answer to `v.info open_fds` through `vgdb` (§7: every parser
//! boundary): each descriptor's number, kind, what it is open on and the
//! frames of the stack that opened it, and the head's count held to the
//! entries, by which `atomos_testkit::retained` judges the descriptors a
//! program keeps of work it repeats.
//!
//! The input is the text, as `vgdb` hands it over. Nothing panics. A text
//! reads the same with a line of `vgdb`'s own before it and after it, and
//! with every mark naming another process: a list is read by its lines'
//! words, never by who said them or what was said around them.

use atomos_testkit::retained::descriptors::read;

/// One run: read the input as a list of open descriptors, and again as the
/// same list said around and by another process.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read_once = read(text);
    let around = format!("sending command v.info open_fds to pid 42\n{text}\nvgdb: done\n");
    match (&read_once, read(&around)) {
        (Ok(listed), Ok(again)) => assert_eq!(listed, &again, "said around"),
        (Err(_), Err(_)) => {}
        (once, again) => panic!("{once:?} read, said around, as {again:?}"),
    }
    let other: String = text
        .split_inclusive('\n')
        .map(|line| match marked(line) {
            Some(rest) => format!("==42=={rest}"),
            None => line.to_owned(),
        })
        .collect();
    match (&read_once, read(&other)) {
        (Ok(listed), Ok(again)) => assert_eq!(listed, &again, "said by another process"),
        (Err(_), Err(_)) => {}
        (once, again) => panic!("{once:?} read, said by another process, as {again:?}"),
    }
}

/// What a line says after memcheck's mark, `==<pid>==`, where it has one.
fn marked(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("==")?;
    let (pid, said) = rest.split_once("==")?;
    (!pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit())).then_some(said)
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
        eprintln!("read_open_descriptors: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
