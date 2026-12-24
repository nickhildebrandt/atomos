// SPDX-License-Identifier: Apache-2.0

//! What the test harness reads of a leak search memcheck answers through
//! `vgdb` (§7: every parser boundary): each loss record's figures, the
//! kind of its blocks and the frames of its stack, and the summary's
//! figures added up, by which `atomos_testkit::retained` judges what a
//! program keeps of work it repeats.
//!
//! The input is the text, as `vgdb` hands it over. Nothing panics. A text
//! reads the same with a line of `vgdb`'s own -- no memcheck's mark --
//! before it and after it, and with every mark naming another process:
//! a search is read by its lines' words, never by who said them or what
//! was said around them.

use atomos_testkit::retained::read;

/// One run: read the input as a leak search, and again as the same search
/// said around and by another process.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read_once = read(text);
    let around = format!("sending command leak_check full reachable changed\n{text}\nvgdb: done\n");
    match (&read_once, read(&around)) {
        (Ok(census), Ok(again)) => assert_eq!(census, &again, "said around"),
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
        (Ok(census), Ok(again)) => assert_eq!(census, &again, "said by another process"),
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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_leak_search: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
